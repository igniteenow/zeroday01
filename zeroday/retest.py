"""Retest / regression — replay every confirmed finding, track lifecycle.

Phase 5 of the Beat-ARTEX roadmap. ``zeroday replay <id>`` re-tests one
finding; retest re-tests *all confirmed findings* in a hunt report (the
precision gate decides what "confirmed" means — leads and hardening are
never retested as vulnerabilities), reusing the exact replay engine
(:mod:`zeroday.replay`): same scope gate, same approval gate for
non-loopback targets, same evidence-quote verdicts. Scope is never
widened: the retest origin is the report target, or the operator-named
``--target`` origin the stored paths are rebased onto.

Verdicts (per finding):

* ``still-vulnerable`` — replay ``still-reproducible``: proof came back.
* ``fixed`` — target answers normally, proof gone.
* ``changed`` — surface moved (404/5xx/unrelated): no honest call.
* ``error`` — replay could not run (scope/approval/transport/no HTTP
  evidence). Never silently reported as fixed.

Lifecycle, persisted across runs in ``~/.zeroday/retest/state.json``
(override: ``ZERODAY_RETEST_STATE`` or ``--state``), keyed by the
finding's stable ID:

    confirmed --fixed--> fixed --still-vulnerable--> regressed
    regressed --fixed--> fixed        (and round again)
    changed / error never move the lifecycle.

A ``fixed -> still-vulnerable`` flip is a **regression** and is flagged
loudly in the feed, the report, and the exit code. Each run also records
a best-effort fact in the dual graph (``~/.zeroday/graph.db``) when the
graph is enabled; the JSON state file is the lifecycle source of truth.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .findings import Finding, redact_text, redact_url
from .replay import load_report, replay_finding

VERDICTS = ("still-vulnerable", "fixed", "changed", "error")
STATES = ("confirmed", "fixed", "regressed")
_VERDICT_MAP = {"still-reproducible": "still-vulnerable",
                "fixed": "fixed", "changed": "changed", "error": "error"}
_HISTORY_CAP = 50


def default_state_path() -> Path:
    env = os.environ.get("ZERODAY_RETEST_STATE")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".zeroday" / "retest" / "state.json"


def is_confirmed(finding: Finding) -> bool:
    """The gate's word, not the module's: classification when present,
    else the validation gate re-classifies the stored finding."""
    cls = (getattr(finding, "classification", "") or "").lower()
    if cls:
        return cls == "confirmed"
    from .validation import classify
    return classify(finding) == "confirmed"


def confirmed_findings(findings) -> list[Finding]:
    rows = [f if isinstance(f, Finding) else Finding.from_dict(f)
            for f in (findings or [])]
    return [f for f in rows if is_confirmed(f)]


# --------------------------------------------------------------------- state

class RetestState:
    """Persisted finding lifecycle: confirmed -> fixed -> regressed."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path).expanduser() if path else default_state_path()
        self.data: dict = {"version": 1, "findings": {}}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("findings"), dict):
                self.data = raw
        except Exception:
            pass  # missing/corrupt state starts fresh; never blocks retest

    def get(self, stable_id: str) -> dict | None:
        row = self.data["findings"].get(stable_id)
        return row if isinstance(row, dict) else None

    def state_of(self, stable_id: str) -> str:
        row = self.get(stable_id)
        state = (row or {}).get("state")
        return state if state in STATES else "confirmed"

    def record(self, finding: Finding, verdict: str, *, target: str = "",
               report: str = "", at: float | None = None) -> dict:
        """Apply one verdict; return the transition record.

        ``changed``/``error`` are recorded in history but never move the
        lifecycle — an unreachable target is not a fix.
        """
        now = time.time() if at is None else at
        sid = finding.stable_id or finding.compute_stable_id()
        prev = self.state_of(sid)
        regressed = prev == "fixed" and verdict == "still-vulnerable"
        if verdict == "fixed":
            new = "fixed"
        elif verdict == "still-vulnerable":
            new = "regressed" if prev in ("fixed", "regressed") else "confirmed"
        else:
            new = prev
        row = self.get(sid) or {
            "stable_id": sid, "first_seen": now, "history": []}
        row.update({
            "title": redact_text(finding.title),
            "severity": finding.severity,
            "category": finding.category,
            "endpoint": redact_url(finding.endpoint),
            "state": new,
            "last_verdict": verdict,
            "last_target": redact_url(target),
            "last_report": report,
            "last_seen": now,
            "regressions": int(row.get("regressions") or 0)
            + (1 if regressed else 0),
        })
        hist = row.setdefault("history", [])
        hist.append({"at": now, "verdict": verdict,
                     "previous_state": prev, "state": new,
                     "regression": regressed,
                     "target": redact_url(target), "report": report})
        del hist[:-_HISTORY_CAP]
        self.data["findings"][sid] = row
        return {"previous_state": prev, "state": new,
                "regression": regressed}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        tmp.replace(self.path)


# --------------------------------------------------------------------- run

@dataclass
class RetestEntry:
    finding_id: str
    title: str
    severity: str
    verdict: str                     # still-vulnerable|fixed|changed|error
    previous_state: str = "confirmed"
    state: str = "confirmed"         # lifecycle after this run
    regression: bool = False
    url: str = ""
    stored_status: int | None = None
    new_status: int | None = None
    quote_present: bool | None = None
    diff: list[str] = field(default_factory=list)
    error: str = ""

    def as_dict(self) -> dict:
        return {
            "finding_id": self.finding_id, "title": redact_text(self.title),
            "severity": self.severity, "verdict": self.verdict,
            "previous_state": self.previous_state, "state": self.state,
            "regression": self.regression, "url": redact_url(self.url),
            "stored_status": self.stored_status,
            "new_status": self.new_status,
            "quote_present": self.quote_present,
            "diff": self.diff, "error": self.error,
        }


@dataclass
class RetestReport:
    report_path: str = ""
    report_target: str = ""
    target: str = ""                 # effective origin retested
    generated: str = ""
    entries: list[RetestEntry] = field(default_factory=list)
    skipped_unconfirmed: int = 0
    state_path: str = ""
    paths: dict = field(default_factory=dict)
    feed: list[str] = field(default_factory=list)

    @property
    def counts(self) -> dict:
        out = {v: 0 for v in VERDICTS}
        for e in self.entries:
            out[e.verdict] = out.get(e.verdict, 0) + 1
        out["regressed"] = sum(1 for e in self.entries if e.regression)
        out["total"] = len(self.entries)
        return out

    @property
    def exit_code(self) -> int:
        """0 all fixed/none · 1 still-vulnerable or regressed ·
        2 changed/error present (no honest all-clear)."""
        c = self.counts
        if c["still-vulnerable"]:
            return 1
        if c["changed"] or c["error"]:
            return 2
        return 0

    def summary_line(self) -> str:
        c = self.counts
        return (f"retest: {c['total']} confirmed finding(s) · "
                f"still-vulnerable={c['still-vulnerable']} "
                f"fixed={c['fixed']} changed={c['changed']} "
                f"error={c['error']} regressed={c['regressed']}")

    def as_dict(self) -> dict:
        return {
            "kind": "zeroday-retest",
            "generated": self.generated,
            "report": self.report_path,
            "report_target": redact_url(self.report_target),
            "target": redact_url(self.target),
            "counts": self.counts,
            "skipped_unconfirmed": self.skipped_unconfirmed,
            "state_path": self.state_path,
            "findings": [e.as_dict() for e in self.entries],
        }

    def render_markdown(self) -> str:
        c = self.counts
        lines = [
            f"# zeroday retest — {redact_url(self.target)}",
            "",
            f"- Source report: `{self.report_path}`",
            f"- Report target: `{redact_url(self.report_target)}`",
            f"- Retested origin: `{redact_url(self.target)}`",
            f"- Generated: {self.generated}",
            f"- Lifecycle state: `{self.state_path}`",
            "",
            "## Summary",
            "",
            f"**{c['total']} confirmed finding(s) retested** — "
            f"{c['still-vulnerable']} still-vulnerable · {c['fixed']} fixed · "
            f"{c['changed']} changed · {c['error']} error · "
            f"{c['regressed']} regression(s) "
            f"({self.skipped_unconfirmed} lead/hardening finding(s) not "
            "retested — only confirmed findings carry a lifecycle).",
            "",
            "| Finding | Severity | Verdict | Lifecycle | Status |",
            "|---|---|---|---|---|",
        ]
        for e in self.entries:
            life = (f"{e.previous_state} → {e.state}"
                    + (" ⚠ REGRESSION" if e.regression else ""))
            lines.append(
                f"| `{e.finding_id}` {redact_text(e.title)} | {e.severity} "
                f"| **{e.verdict}** | {life} "
                f"| {e.stored_status} → {e.new_status} |")
        lines += ["", "## Detail", ""]
        for e in self.entries:
            lines.append(f"### {e.finding_id} — {redact_text(e.title)}")
            lines.append("")
            lines.append(f"- Verdict: **{e.verdict}** "
                         f"(lifecycle {e.previous_state} → {e.state}"
                         + (", ⚠ regression: was fixed, is back"
                            if e.regression else "") + ")")
            lines.append(f"- URL: `{redact_url(e.url)}`")
            if e.error:
                lines.append(f"- Error: {e.error}")
            for d in e.diff[:8]:
                lines.append(f"- {d}")
            lines.append("")
        lines.append(
            "_Verdicts reuse the replay engine: still-vulnerable means the "
            "stored evidence proof reproduced; fixed means the target "
            "answered normally with the proof gone; changed/error make no "
            "honest fixed call and never move the lifecycle._")
        return "\n".join(lines) + "\n"

    def render(self) -> str:
        lines = [self.summary_line()]
        for e in self.entries:
            mark = {"still-vulnerable": "🔴", "fixed": "🟢",
                    "changed": "🟡", "error": "⚪"}.get(e.verdict, "▸")
            reg = " ⚠ REGRESSION (was fixed)" if e.regression else ""
            lines.append(
                f"{mark} {e.finding_id} [{e.severity}] {e.title} — "
                f"{e.verdict} (lifecycle {e.previous_state} → {e.state}){reg}")
            if e.error:
                lines.append(f"    error: {e.error}")
        if self.paths:
            lines.append("retest reports: " + ", ".join(
                f"{k}={v}" for k, v in self.paths.items()))
        return "\n".join(lines)


def _origin(url: str) -> str:
    raw = url if "://" in (url or "") else "http://" + (url or "")
    s = urlsplit(raw)
    return f"{s.scheme}://{s.netloc}" if s.netloc else (url or "")


def _graph_record(report: RetestReport, graph_db=None) -> None:
    """Best-effort dual-graph fact per retest; never fails the retest."""
    try:
        from .graph import DualGraph, graph_enabled
        if not graph_enabled():
            return
        graph = DualGraph(graph_db)
        try:
            for e in report.entries:
                graph.record_fact(
                    f"retest {e.finding_id}: {e.verdict} "
                    f"({e.previous_state} -> {e.state})",
                    anchor=f"host:{urlsplit(report.target).hostname or ''}",
                    status=e.state,
                    detail={"stable_id": e.finding_id, "verdict": e.verdict,
                            "regression": e.regression,
                            "target": redact_url(report.target)},
                    dedupe_key=f"retest:{e.finding_id}:{report.generated}")
        finally:
            graph.close()
    except Exception:
        pass


def retest_findings(findings, *, report_target: str = "",
                    target_base: str | None = None, approved: bool = False,
                    report_path: str = "", out_dir: str | None = None,
                    state_path: str | Path | None = None,
                    timeout: float = 10.0, on_event=None, client=None,
                    write_reports: bool = True, graph_db=None) -> RetestReport:
    """Replay every confirmed finding; persist lifecycle; write reports."""
    rows = [f if isinstance(f, Finding) else Finding.from_dict(f)
            for f in (findings or [])]
    confirmed = [f for f in rows if is_confirmed(f)]
    effective = _origin(target_base or report_target or
                        (confirmed[0].evidence.url if confirmed else ""))
    report = RetestReport(
        report_path=report_path, report_target=report_target or "",
        target=effective,
        generated=datetime.now(timezone.utc).isoformat(),
        skipped_unconfirmed=len(rows) - len(confirmed))
    state = RetestState(state_path)
    report.state_path = str(state.path)

    def emit(text: str, **kw) -> None:
        report.feed.append(text)
        if on_event is not None:
            try:
                on_event({"type": "retest", "text": text, **kw})
            except Exception:
                pass

    emit(f"↻ retest: {len(confirmed)} confirmed finding(s) against "
         f"{redact_url(effective)}"
         + (f" ({report.skipped_unconfirmed} lead/hardening skipped)"
            if report.skipped_unconfirmed else ""))
    for finding in confirmed:
        result = replay_finding(
            finding, target_base=target_base,
            report_target=report_target or None, approved=approved,
            timeout=timeout, client=client,
            on_event=lambda ev: emit(ev.get("text", ""),
                                     finding_id=ev.get("finding_id", "")))
        verdict = _VERDICT_MAP.get(result.verdict, "error")
        transition = state.record(
            finding, verdict, target=effective, report=report_path)
        entry = RetestEntry(
            finding_id=result.finding_id, title=finding.title,
            severity=finding.severity, verdict=verdict,
            previous_state=transition["previous_state"],
            state=transition["state"],
            regression=transition["regression"], url=result.url,
            stored_status=result.stored_status,
            new_status=result.new_status,
            quote_present=result.quote_present, diff=result.diff,
            error=result.error)
        report.entries.append(entry)
        mark = {"still-vulnerable": "🔴", "fixed": "🟢",
                "changed": "🟡", "error": "⚪"}[verdict]
        emit(f"{mark} retest {entry.finding_id}: {verdict} "
             f"(lifecycle {entry.previous_state} → {entry.state})"
             + (" ⚠ REGRESSION — was fixed, proof is back"
                if entry.regression else ""),
             finding_id=entry.finding_id, verdict=verdict)
    try:
        state.save()
    except OSError as e:
        emit(f"↻ retest state not saved: {e}")
    emit(f"↻ {report.summary_line()}")
    if write_reports:
        out = Path(out_dir or "./reports/retest")
        out.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        base = out / f"zeroday-retest-{stamp}"
        # Same-second reruns (CI/scheduler) must not clobber each other.
        n = 1
        while base.with_suffix(".json").exists():
            n += 1
            base = out / f"zeroday-retest-{stamp}-{n}"
        json_path = base.with_suffix(".json")
        md_path = base.with_suffix(".md")
        json_path.write_text(json.dumps(report.as_dict(), indent=2),
                             encoding="utf-8")
        md_path.write_text(report.render_markdown(), encoding="utf-8")
        report.paths = {"json": str(json_path), "markdown": str(md_path)}
        emit(f"↻ retest reports: {json_path} · {md_path}")
    _graph_record(report, graph_db=graph_db)
    return report


def run_retest(report_path: str, **kw) -> RetestReport:
    """Retest a hunt report JSON file (all confirmed findings)."""
    data = load_report(report_path)
    return retest_findings(
        data.get("findings") or [],
        report_target=str(data.get("target") or ""),
        report_path=str(report_path), **kw)
