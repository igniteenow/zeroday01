"""Finding replay — re-send the stored payload, diff, verdict.

A confirmed finding is a claim about a request/response pair. Replay makes
that claim re-testable at any time (after a patch, in a review, in CI):
the exact payload request stored in the evidence bundle is re-sent —
scope-gated, approval-gated for non-loopback — and the fresh response is
diffed against the stored one.

Verdicts:
* ``still-reproducible`` — the evidence quote (or header proof) is present
  again: the bug still demonstrates.
* ``fixed`` — the target answers normally but the proof is gone.
* ``changed`` — something materially different happened (endpoint gone,
  5xx, unrelated body): no honest fixed/reproducible call is possible.
* ``error`` — replay could not run (scope refusal, no approval, transport
  failure, non-HTTP evidence). Never silently reported as fixed.
"""
from __future__ import annotations

import difflib
import glob
import json
import os
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from .findings import REDACTED, Finding, redact_headers, redact_text, redact_url
from .scope import Scope

VERDICTS = ("still-reproducible", "fixed", "changed", "error")


@dataclass
class ReplayResult:
    finding_id: str
    title: str
    verdict: str
    url: str = ""
    stored_status: int | None = None
    new_status: int | None = None
    quote: str = ""
    quote_present: bool | None = None
    diff: list[str] = field(default_factory=list)
    error: str = ""
    feed: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "finding_id": self.finding_id, "title": self.title,
            "verdict": self.verdict, "url": redact_url(self.url),
            "stored_status": self.stored_status,
            "new_status": self.new_status,
            "quote": redact_text(self.quote),
            "quote_present": self.quote_present,
            "diff": self.diff, "error": self.error,
        }

    def render(self) -> str:
        lines = [f"Replay {self.finding_id} — {self.title}",
                 f"  {self.url}",
                 f"  verdict: {self.verdict}"]
        if self.error:
            lines.append(f"  error: {self.error}")
        lines += [f"  {d}" for d in self.diff]
        return "\n".join(lines)


def is_loopback_url(url: str) -> bool:
    host = (urlsplit(url or "").hostname or "").lower()
    return host in ("localhost", "::1") or host.startswith("127.")


def load_report(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or "findings" not in data:
        raise ValueError(f"{path} is not a zeroday report JSON (no findings)")
    return data


def find_latest_report(search_dirs: list[str] | None = None) -> str | None:
    """Newest zeroday-*.json report under the usual report folders."""
    dirs = search_dirs or [".", "reports", "reports/agent-chat",
                           "reports/scheduled", "reports/deck"]
    candidates: list[str] = []
    for d in dirs:
        candidates += glob.glob(os.path.join(d, "zeroday-*.json"))
        candidates += glob.glob(os.path.join(d, "*.json"))
    candidates = [c for c in dict.fromkeys(candidates)
                  if "transcript" not in os.path.basename(c)]
    if not candidates:
        return None
    return max(candidates, key=lambda c: os.path.getmtime(c))


def resolve_finding(findings: list, selector: str) -> tuple[Finding | None, int]:
    """Resolve ``selector`` to (finding, 1-based position).

    Accepts a stable ID (``ZD-…``, prefix/case-insensitive), the numeric
    report ``id``, or a 1-based position in the findings list — so both
    ``zeroday replay ZD-abc123…`` and chat ``replay finding 3`` work.
    """
    sel = str(selector or "").strip()
    rows: list[Finding] = [f if isinstance(f, Finding) else Finding.from_dict(f)
                           for f in (findings or [])]
    if not sel:
        return None, 0
    for i, f in enumerate(rows, 1):
        if sel.lower() == (f.stable_id or "").lower():
            return f, i
    # Unique stable-id prefix (ZD-abc1) is enough for a human to type.
    prefix = [i for i, f in enumerate(rows, 1)
              if (f.stable_id or "").lower().startswith(sel.lower())]
    if len(prefix) == 1 and len(sel) >= 6:
        return rows[prefix[0] - 1], prefix[0]
    if sel.isdigit():
        n = int(sel)
        for i, f in enumerate(rows, 1):
            if f.id == n:
                return f, i
        if 1 <= n <= len(rows):
            return rows[n - 1], n
    return None, 0


def _rebase(url: str, target_base: str | None) -> str:
    """Move a stored URL onto a new origin (patched deployment / staging),
    keeping path+query. Scope is then built from the new origin."""
    if not target_base:
        return url
    base = target_base if "://" in target_base else "http://" + target_base
    b, u = urlsplit(base), urlsplit(url)
    return urlunsplit((b.scheme, b.netloc, u.path or "/", u.query, ""))


def _similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a[:4000], b[:4000]).ratio()


def _diff_lines(finding: Finding, new_status, new_body: str,
                new_headers: dict) -> list[str]:
    ev = finding.evidence
    lines = [f"status: {ev.status} -> {new_status}",
             f"body: {len(ev.response_body or '')} -> {len(new_body or '')} chars, "
             f"similarity {_similarity(ev.response_body or '', new_body or ''):.2f}"]
    if finding.evidence_quote:
        present = finding.evidence_quote in (new_body or "")
        lines.append(f"evidence quote {'present' if present else 'ABSENT'}: "
                     f"{redact_text(finding.evidence_quote)[:120]!r}")
    stored_loc = (ev.response_headers or {}).get("Location") or \
        (ev.response_headers or {}).get("location")
    if stored_loc:
        lines.append(f"Location: {stored_loc} -> "
                     f"{new_headers.get('Location') or new_headers.get('location') or '(none)'}")
    diff = list(difflib.unified_diff(
        redact_text(ev.response_body or "").splitlines()[:60],
        redact_text(new_body or "").splitlines()[:60],
        fromfile="stored", tofile="replay", lineterm="", n=1))
    if diff:
        lines.append("body diff (first lines):")
        lines += [f"    {d[:160]}" for d in diff[:24]]
    return lines


def _verdict(finding: Finding, new_status, new_body: str,
             new_headers: dict) -> tuple[str, bool | None]:
    ev = finding.evidence
    quote = finding.evidence_quote or ""
    quote_present = (quote in (new_body or "")) if quote else None
    if quote_present:
        return "still-reproducible", True
    stored_loc = (ev.response_headers or {}).get("Location") or \
        (ev.response_headers or {}).get("location")
    new_loc = new_headers.get("Location") or new_headers.get("location")
    if stored_loc and new_loc == stored_loc:
        return "still-reproducible", quote_present
    if quote:
        # Proof gone. Fixed only when the target answers like a working
        # app; a 404/5xx means the surface moved — that is "changed".
        if new_status is not None and new_status < 400:
            return "fixed", False
        if stored_loc and new_status is not None and new_status < 500 \
                and new_loc != stored_loc:
            return "fixed", False
        return "changed", False
    # No quote (header/status proof): compare status + body shape.
    if stored_loc:
        if new_status is not None and new_status < 500:
            return "fixed", None
        return "changed", None
    sim = _similarity(ev.response_body or "", new_body or "")
    if new_status == ev.status and sim >= 0.8:
        return "still-reproducible", None
    if new_status is not None and new_status < 400 and sim < 0.5:
        return "changed", None
    return "changed", None


def replay_finding(finding: Finding, *, target_base: str | None = None,
                   report_target: str | None = None, approved: bool = False,
                   scope=None,
                   timeout: float = 10.0, on_event=None,
                   client=None) -> ReplayResult:
    """Re-send the stored payload request and verdict the response.

    Scope: built from ``target_base`` (rebase) or the report target /
    stored origin — replay can never widen beyond that origin, and the
    resolved-address egress check runs before the dial. Non-loopback
    replay requires ``approved=True`` (CLI prompt / chat approval gate).
    """
    ev = finding.evidence
    result = ReplayResult(finding_id=finding.stable_id or str(finding.id),
                          title=finding.title, verdict="error",
                          stored_status=ev.status if ev else None,
                          quote=finding.evidence_quote or "")

    def emit(text: str) -> None:
        result.feed.append(text)
        if on_event is not None:
            try:
                on_event({"type": "replay", "text": text,
                          "finding_id": result.finding_id})
            except Exception:
                pass

    if ev is None or not ev.url or not ev.method \
            or ev.method.upper() in ("INTERNAL", "BROWSER"):
        result.error = "finding has no replayable HTTP payload evidence"
        emit(f"↻ replay {result.finding_id}: {result.error}")
        return result
    url = _rebase(ev.url, target_base)
    result.url = redact_url(url)
    emit(f"↻ replay {result.finding_id} ({finding.title}) -> "
         f"{ev.method.upper()} {result.url}")

    scope_origin = target_base or report_target or url
    try:
        # Session scope (exact-host) wins; never re-widen via from_target.
        scope = scope or Scope.from_target(scope_origin)
    except ValueError as e:
        result.error = f"unparseable scope origin: {e}"
        emit(f"↻ replay blocked: {result.error}")
        return result
    ok_url, reason = scope.check_url(url)
    ok_egress, _ips, eg_reason = scope.egress_resolved_allowed(url)
    if not (ok_url and ok_egress):
        result.error = f"scope gate refused replay: {reason if not ok_url else eg_reason}"
        emit(f"↻ replay blocked: {result.error}")
        return result
    if not is_loopback_url(url) and not approved:
        result.error = ("non-loopback replay needs approval "
                        "(--yes on the CLI, yes in chat)")
        emit(f"↻ replay blocked: {result.error}")
        return result

    headers = {k: v for k, v in redact_headers(ev.request_headers).items()
               if v != REDACTED
               and k.lower() not in ("host", "content-length")}
    body = ev.request_body
    if body and (REDACTED in body or body.startswith("<multipart:")):
        emit("↻ note: stored body was redacted/multipart — replaying "
             "without it; verdict may understate reproducibility")
        body = None
    if body and not any(k.lower() == "content-type" for k in headers):
        try:
            json.loads(body)
            headers["Content-Type"] = "application/json"
        except (ValueError, TypeError):
            pass
    try:
        if client is not None:
            resp = client.request(ev.method.upper(), url, data=body,
                                  headers=headers or None)
        else:
            import requests
            resp = requests.request(ev.method.upper(), url,
                                    headers=headers or None, data=body,
                                    timeout=timeout, verify=False,
                                    allow_redirects=False)
    except Exception as e:  # transport failure is never "fixed"
        result.error = f"transport error: {type(e).__name__}: {e}"
        emit(f"↻ replay error: {result.error}")
        return result
    if resp is None:
        result.error = "transport error: no response (scope/connection)"
        emit(f"↻ replay error: {result.error}")
        return result
    new_body = resp.text or ""
    new_headers = dict(resp.headers or {})
    result.new_status = resp.status_code
    result.diff = _diff_lines(finding, resp.status_code, new_body, new_headers)
    result.verdict, result.quote_present = _verdict(
        finding, resp.status_code, new_body, new_headers)
    for line in result.diff[:4]:
        emit(f"↻ {line}")
    emit(f"↻ replay verdict: {result.verdict} "
         f"(status {result.stored_status} -> {result.new_status})")
    return result


def replay_from_report(selector: str, report_path: str | None = None, *,
                       target_base: str | None = None, approved: bool = False,
                       on_event=None) -> tuple[ReplayResult, str]:
    """Load a report (latest when unspecified), resolve, replay."""
    path = report_path or find_latest_report()
    if not path:
        raise FileNotFoundError(
            "no report found — run a hunt first or pass --report PATH")
    data = load_report(path)
    finding, _pos = resolve_finding(data.get("findings") or [], selector)
    if finding is None:
        raise LookupError(
            f"no finding {selector!r} in {path} "
            f"({len(data.get('findings') or [])} finding(s); use a stable "
            "ZD- id, numeric id, or 1-based position)")
    return replay_finding(finding, target_base=target_base,
                          report_target=data.get("target"),
                          approved=approved, on_event=on_event), path
