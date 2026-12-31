"""Report output: JSON, Markdown, and a client-grade HTML report.

Phase 11: the HTML report is the deliverable a client reads — executive
summary, scope & methodology, confirmed/leads/hardening separated,
per-finding CWE + CVSS 3.1 (deterministic mapping, see
:mod:`zeroday.scoring`), remediation guidance, evidence bundle + replay
command, retest status, and coverage summary. It is a single
self-contained file (inline CSS only, no external assets, no scripts)
with print/PDF-ready ``@media print`` rules, so "Save as PDF" in any
browser produces the paper copy. JSON/Markdown carry the same CWE/CVSS
fields so exports and dashboards agree with the HTML.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from .findings import Finding, redact_text, redact_url, sort_findings

SEVERITY_COLOR = {
    "critical": "#b91c1c",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "info": "#64748b",
}


def _summary(findings: list[Finding]) -> dict:
    """Severity counts over CONFIRMED vulnerabilities only; leads and
    hardening are counted separately and never inflate the headline."""
    from .validation import calibrate_all, counts as gate_counts
    calibrate_all(findings)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        if f.classification == "confirmed":
            counts[f.severity] = counts.get(f.severity, 0) + 1
    counts.update({f"_{k}": v for k, v in gate_counts(findings).items()})
    return counts


def _exec_line(findings: list[Finding]) -> str:
    from .validation import counts as gate_counts
    c = gate_counts(findings)
    return (f"{c['confirmed']} confirmed vulnerability(ies) with demonstrated "
            f"impact; {c['leads']} unverified lead(s) requiring manual "
            f"confirmation; {c['hardening']} hardening observation(s). "
            "Only confirmed findings are vulnerabilities.")


def _toolchain_lines(info: dict) -> list[str]:
    tc = info.get("toolchain") or {}
    lines: list[str] = []
    for tool, data in tc.items():
        if not isinstance(data, dict):
            continue
        if tool == "nmap":
            ports = data.get("ports") or []
            lines.append(f"- nmap: {', '.join(ports) if ports else 'no open top-100 ports'}")
        elif tool == "nuclei":
            n = len(data.get("findings") or [])
            lines.append(f"- nuclei: {n} finding(s)")
        elif tool == "whatweb":
            raw = (data.get("raw") or "").strip().splitlines()
            lines.append(f"- whatweb: {raw[0] if raw else 'no output'}")
        elif tool == "ffuf":
            raw = (data.get("raw") or "").strip().splitlines()
            hits = [l for l in raw if l]
            lines.append(f"- ffuf: {len(hits)} match(es)")
    if not lines:
        lines.append("- (none of nmap/nuclei/ffuf/whatweb were detected on this host)")
    return lines


def _coverage_lines(coverage: dict) -> list[str]:
    """Render the coverage ledger + frontier: what ran, what stalled, why.

    This is the report's proof that no attack class was silently skipped —
    every registered module appears either in the run table or in the
    not-run list with an explicit reason, and errored modules settle as
    stalled frontier cells (retried once) rather than fake findings.
    """
    lines = [
        "\n## Coverage ledger\n",
        f"{coverage.get('modules_run', 0)} of {coverage.get('modules_registered', 0)} "
        f"attack modules executed; {coverage.get('endpoints_enumerated', 0)} endpoints, "
        f"{coverage.get('surface_inputs', 0)} input surfaces enumerated. "
        f"Frontier: {coverage.get('untested_cells', 0)} untested, "
        f"{coverage.get('stalled_cells', 0)} stalled.\n",
        "| Module | Attempts | Findings | Outcome |\n|---|---|---|---|",
    ]
    for name, rec in (coverage.get("run") or {}).items():
        lines.append(
            f"| {name} | {rec.get('attempts', rec.get('runs', 0))} | "
            f"{rec.get('findings', 0)} | {rec.get('outcome', '')} |")
    stalled = {
        name: cell for name, cell in (coverage.get("frontier") or {}).items()
        if cell.get("state") == "stalled"
    }
    if stalled:
        lines.append("\n## Coverage frontier\n")
        lines.append("Stalled cells (module error, retried once, **not** reported as target findings):")
        for name, cell in stalled.items():
            err = str(cell.get("error", "")).splitlines()[0][:160]
            lines.append(f"- `{name}` — {cell.get('failed_attempts', 0)} failed attempt(s): {err}")
    not_run = coverage.get("not_run") or []
    if not_run:
        lines.append("\n**Not executed:**")
        for rec in not_run:
            lines.append(f"- `{rec.get('module')}` — {rec.get('reason')}")
    return lines


def _reasoning_lines(info: dict) -> list[str]:
    r = info.get("reasoning") or {}
    lines: list[str] = []
    if r.get("analysis"):
        lines.append("\n## Reasoning\n\n" + r["analysis"])
    hyps = r.get("hypotheses") or []
    if hyps:
        lines.append("\n## Hypotheses\n")
        for h in hyps:
            conf = h.get("confidence", "?")
            cls = h.get("class", "?")
            src = f" ({h['source']})" if h.get("source") == "llm" else ""
            lines.append(f"- **[{conf}]** `{cls}`{src} — {h.get('rationale', '')}")
    plan = r.get("plan") or []
    if plan:
        lines.append("\n## Attack plan (decision engine)\n")
        lines.append("| Priority | Module | Rationale |")
        lines.append("|---|---|---|")
        for s in plan:
            lines.append(f"| {s.get('priority', 0)} | `{s.get('module', '')}` | {s.get('rationale', '')} |")
    gaps = r.get("owasp_gaps") or []
    if gaps:
        lines.append("\n## OWASP Top 10 (2021) coverage gaps\n")
        lines.append("- " + ", ".join(gaps) + " (not actively testable / no surface observed)")
    pivots = info.get("pivot_trace") or []
    if pivots:
        lines.append("\n## Pivot trace (iterative loop)\n")
        for w in pivots:
            lines.append(f"- **Wave {w.get('wave')}**: {len(w.get('pivots') or [])} follow-up(s), "
                         f"{w.get('new_findings', 0)} new finding(s)")
            for p in w.get("pivots") or []:
                lines.append(f"  - `{p.get('class')}` @ {p.get('endpoint') or '/'}"
                             + (f" ({p.get('param')})" if p.get("param") else "")
                             + f" — {p.get('rationale', '')} [{p.get('source')}]")
    return lines


def _bugclass_lines(matrix: dict) -> list[str]:
    """Render the bug-class coverage matrix: tested/partial/unknown per class.

    'Never assume safe' in report form: classes that did not fully run are
    listed as UNKNOWN, with the reason — never silently absent.
    """
    summary = matrix.get("_summary") or {}
    lines = [
        "\n## Bug-class coverage matrix\n",
        f"{summary.get('tested', 0)}/{summary.get('classes', 0)} bug classes fully tested "
        f"({summary.get('pct', 0)}%); {summary.get('unknown', 0)} class(es) partial or unknown.\n",
        "| Bug class | State | Modules run | Findings |",
        "|---|---|---|---|",
    ]
    for cls, cell in matrix.items():
        if cls.startswith("_"):
            continue
        state = cell.get("state", "")
        mark = {"tested": "✅ tested", "partial": "🟡 partial",
                "untested": "❓ UNKNOWN", "not_applicable": "➖ n/a"}.get(state, state)
        row = f"| {cell.get('label', cls)} | {mark} | {cell.get('ran', 0)}/{cell.get('modules', 0)} | {cell.get('findings', 0)} |"
        if cell.get("reason") and state in ("untested", "partial"):
            row = row[:-1] + f" — {cell['reason']} |"
        lines.append(row)
    return lines


def _research_lines(info: dict) -> list[str]:
    """Render the research log: what the agent looked up and WHY (each trigger)."""
    research = info.get("research") or {}
    notes = research.get("notes") or []
    if not notes:
        return []
    lines = [
        "\n## Research log (what the agent researched, and why)\n",
        "| Trigger | Query | Source | Status | Hits |",
        "|---|---|---|---|---|",
    ]
    for n in notes:
        hits = ", ".join(
            h.get("id") or h.get("skill") or h.get("prior_finding") or ""
            for h in (n.get("hits") or [])[:3])
        lines.append(f"| {n.get('trigger', '')} | {n.get('query', '')} | "
                     f"{n.get('source', '')} | {n.get('status', '')} | {hits} |")
    return lines


def _learning_lines(info: dict) -> list[str]:
    """Render learning state: history depth + weights that shaped this plan."""
    learning = info.get("learning") or {}
    lines: list[str] = []
    wins = info.get("warm_start") or []
    if wins:
        lines.append("\n## Warm start (prior confirmed wins recalled)\n")
        for w in wins:
            lines.append(f"- {w.get('title')} — technique `{w.get('technique')}`")
    if learning:
        weights = learning.get("weights") or {}
        tuned = {k: v for k, v in weights.items() if v != 1.0}
        lines.append("\n## Learning (cross-engagement memory)\n")
        lines.append(
            f"- Stack signature: `{learning.get('stack_sig', '')}` — "
            f"{learning.get('engagements_on_stack', 0)} past engagement(s) on this stack, "
            f"{learning.get('engagements_total', 0)} total in memory")
        if tuned:
            lines.append("- History-informed priorities this run: "
                         + ", ".join(f"`{k}` ×{v}" for k, v in sorted(tuned.items())))
        else:
            lines.append("- Not enough history yet to re-weight priorities "
                         "(learning is earned, not assumed).")
    if info.get("learning_recorded"):
        lines.append(f"- Recorded {info['learning_recorded']} module outcome(s) from this run.")
    return lines


def _enriched(f: Finding) -> dict:
    """Finding dict + deterministic CWE/CVSS (same values in every format)."""
    from .scoring import score_finding
    data = f.as_dict()
    data.update(score_finding(f).as_dict())
    return data


def retest_map(info: dict) -> dict[str, dict]:
    """Normalize retest state from report info into {stable_id: entry}.

    Accepts the shapes the pipeline/retest command produce:
    ``info["retest"] = {"entries": [{stable_id, state|verdict, ...}]}``,
    ``{"results": [...]}``, or a plain ``{stable_id: state}`` mapping.
    Anything else means "no retest recorded" — never guessed."""
    raw = (info or {}).get("retest")
    out: dict[str, dict] = {}
    if isinstance(raw, dict):
        entries = raw.get("entries") or raw.get("results") or []
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict) and entry.get("stable_id"):
                    out[str(entry["stable_id"])] = {
                        "state": str(entry.get("state")
                                     or entry.get("verdict") or "unknown"),
                        "checked_at": str(entry.get("checked_at")
                                          or entry.get("timestamp") or ""),
                    }
        for key, value in raw.items():
            if key in ("entries", "results", "summary", "counts"):
                continue
            if isinstance(value, str):
                out.setdefault(str(key), {"state": value, "checked_at": ""})
            elif isinstance(value, dict) and (
                    value.get("state") or value.get("verdict")):
                out.setdefault(str(key), {
                    "state": str(value.get("state")
                                 or value.get("verdict")),
                    "checked_at": str(value.get("checked_at") or "")})
    return out


def to_json(findings: list[Finding], info: dict, target: str) -> str:
    payload = {
        "target": target,
        "generated": datetime.now(timezone.utc).isoformat(),
        "summary": _summary(findings),
        "executive_summary": _exec_line(findings) + (
            (" " + info["executive_summary"]) if info.get("executive_summary") else ""),
        "recon": info,
        "findings": [_enriched(f) for f in sort_findings(findings)],
    }
    return json.dumps(payload, indent=2)


def to_markdown(findings: list[Finding], info: dict, target: str) -> str:
    lines = [f"# zeroday pentest report — {target}", ""]
    s = _summary(findings)
    lines.append(
        "## Summary\n\n"
        f"**{_exec_line(findings)}**\n\n"
        "Confirmed vulnerabilities by severity:\n\n"
        f"| Severity | Count |\n|---|---|\n"
        + "".join(f"| {k} | {v} |\n" for k, v in s.items()
                  if not k.startswith("_"))
    )
    hermes = info.get("hermes_report") or {}
    if hermes.get("text"):
        lines.append("\n<!-- hermes-final-report -->\n"
                     "## Final report (Hermes structure)\n\n"
                     + hermes["text"] + "\n"
                     "<!-- /hermes-final-report -->")
    if info.get("executive_summary"):
        from .findings import redact_text as _rt
        lines.append("\n## Executive summary\n\n" + _rt(info["executive_summary"]))
    if info.get("tech"):
        lines.append("\n## Fingerprint\n\n- " + "\n- ".join(sorted(set(info["tech"]))))
    if info.get("waf"):
        lines.append("\n## WAF / CDN detected\n\n- " + "\n- ".join(sorted(set(info["waf"]))))
    lines.append("\n## Toolchain\n\n" + "\n".join(_toolchain_lines(info)))
    lines.extend(_reasoning_lines(info))
    lines.extend(_research_lines(info))
    if info.get("coverage"):
        lines.extend(_coverage_lines(info["coverage"]))
        if info["coverage"].get("bug_classes"):
            lines.extend(_bugclass_lines(info["coverage"]["bug_classes"]))
    if info.get("graph"):
        g = info["graph"]
        lines.append(
            "\n## Dual graph\n\n"
            f"Hunt `{g.get('hunt_id')}` recorded in `{g.get('path')}` "
            f"({'resume' if g.get('resume') else 'full'} hunt): "
            f"coverage **{g.get('coverage_pct', 0)}%** "
            f"({g.get('cells_tested', 0)}/{g.get('cells_total', 0)} "
            f"endpoint×module cells, {g.get('endpoints', 0)} endpoints × "
            f"{g.get('modules', 0)} modules). "
            "Query it with `zeroday coverage <target>` / "
            "`zeroday graph <target>`; `--resume` skips covered pairs.\n")
    if info.get("budget"):
        b = info["budget"]
        gov = b.get("governor") or {}
        wrap = info.get("budget_wrap_up") or {}
        lines.append(
            "\n## Budget, noise governor, parallelism\n\n"
            f"- Workers: **{b.get('workers', 1)}** bounded parallel "
            "module workers (deterministic plan-order results)\n"
            f"- Requests: **{b.get('requests_used', 0)}**"
            + (f" / {b['max_requests']} max" if b.get("max_requests")
               else " (no cap)") + "\n"
            f"- Time: **{b.get('elapsed_s', 0)}s**"
            + (f" / {b['max_time_s']}s max" if b.get("max_time_s")
               else " (no cap)") + "\n"
            f"- LLM tokens: **{b.get('tokens_used', 0)}**"
            + (f" / {b['max_tokens']} max" if b.get("max_tokens")
               else " (no cap)")
            + f" ({b.get('token_calls', 0)} call(s))\n"
            f"- Noise governor: **{gov.get('rate_per_sec')} req/s** per "
            f"host, burst {gov.get('burst')}, jitter {gov.get('jitter')}, "
            f"{gov.get('backoffs', 0)} 429/503 backoff(s) "
            f"({gov.get('penalty_s', 0)}s penalty)\n"
            + (f"- ⚠ **Budget wrap-up:** {wrap.get('kind')} exhausted "
               f"({wrap.get('detail')}) — hunt stopped early; untested "
               "surface is UNKNOWN, never safe.\n" if wrap else ""))
    lines.extend(_learning_lines(info))
    if info.get("tls"):
        lines.append("\n## TLS certificate\n\n- Subject: " + str(info["tls"].get("subject", "")))
        lines.append("- Issuer: " + str(info["tls"].get("issuer", "")))
        lines.append("- SANs: " + ", ".join(info["tls"].get("sans", [])))
    from .findings import redact_text, redact_url
    from .validation import calibrate_all
    calibrate_all(findings)
    sections = [
        ("confirmed", "## Confirmed vulnerabilities (demonstrated impact)"),
        ("lead", "## Leads — unverified, manual confirmation required"),
        ("hardening", "## Hardening observations (not vulnerabilities)"),
    ]
    for cls, heading in sections:
        group = [f for f in sort_findings(findings) if f.classification == cls]
        lines.append(f"\n{heading}\n")
        if not group:
            lines.append("_None._\n")
        for f in group:
            from .scoring import score_finding
            sc = score_finding(f)
            lines.append(f"### [{f.severity.upper()}] {redact_text(f.title)}")
            lines.append(f"- **ID:** `{f.stable_id}` (replay: `zeroday replay {f.stable_id}`)  \n- **Category:** {f.category}  \n- **Endpoint:** `{redact_url(f.endpoint)}`  \n- **Confidence:** {f.confidence}")
            lines.append(
                f"- **CWE:** {sc.cwe} ({sc.cwe_name})  \n"
                f"- **CVSS 3.1:** {sc.score:.1f} ({sc.severity})"
                + (" provisional — lead, exploitability not demonstrated"
                   if sc.provisional else "")
                + f"  \n  `{sc.vector}` (deterministic category+proof "
                  f"mapping, rule `{sc.rule}`)")
            _retest = retest_map(info).get(f.stable_id)
            lines.append("- **Retest status:** "
                         + (f"{_retest['state']}"
                            + (f" (checked {_retest['checked_at']})"
                               if _retest.get("checked_at") else "")
                            if _retest else
                            "not retested — `zeroday retest <report.json>`"))
            if f.evidence_quote:
                lines.append(f"- **Evidence quote** ({'verified verbatim' if f.quote_verified else 'UNVERIFIED'}): `{redact_text(f.evidence_quote[:200])}`")
            _roles = [r for r, e in f.evidence_bundle().items() if e is not None]
            lines.append(f"- **Evidence bundle:** {', '.join(_roles) or 'payload only'}")
            lines.append(f"- **Description:** {redact_text(f.description)}")
            lines.append(f"- **Remediation:** {redact_text(f.remediation)}")
            if sc.remediation and sc.remediation.strip() not in (f.remediation or ""):
                lines.append(f"- **Category guidance ({sc.cwe}):** {sc.remediation}")
            if f.poc and cls == "confirmed":
                lines.append(f"- **Reproduce:** `{redact_text(f.poc)}`")
            lines.append("")
    return "\n".join(lines)


def _reasoning_html(info: dict) -> str:
    r = info.get("reasoning") or {}
    parts = []
    if r.get("analysis"):
        parts.append(f'<div class="exec"><b>Reasoning:</b> {html.escape(r["analysis"])}</div>')
    hyps = r.get("hypotheses") or []
    if hyps:
        items = "".join(
            f'<li><b>[{html.escape(h.get("confidence", "?"))}]</b> <code>{html.escape(h.get("class", ""))}</code> — {html.escape(h.get("rationale", ""))}</li>'
            for h in hyps
        )
        parts.append(f'<h2>Hypotheses</h2><ul>{items}</ul>')
    plan = r.get("plan") or []
    if plan:
        rows = "".join(
            f'<tr><td>{s.get("priority", 0)}</td><td><code>{html.escape(s.get("module", ""))}</code></td>'
            f'<td>{html.escape(s.get("rationale", ""))}</td></tr>'
            for s in plan
        )
        parts.append(
            '<h2>Attack plan</h2><table><tr><th>Priority</th><th>Module</th><th>Rationale</th></tr>'
            + rows + "</table>"
        )
    gaps = r.get("owasp_gaps") or []
    if gaps:
        parts.append('<h2>OWASP coverage gaps</h2><p>' + html.escape(", ".join(gaps)) + "</p>")
    return "".join(parts)


# --------------------------------------------------------------------------- #
# Client-grade HTML report (Phase 11)
# --------------------------------------------------------------------------- #

_CSS = """
 :root{color-scheme:light}
 *{box-sizing:border-box}
 body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
   margin:0 auto;max-width:960px;padding:2rem 1.25rem 3rem;color:#111827;
   background:#f8fafc;line-height:1.5}
 h1{font-size:1.6rem;border-bottom:3px solid #111827;padding-bottom:.5rem;
   margin:0 0 .25rem;word-break:break-word}
 h2{font-size:1.25rem;margin:2rem 0 .6rem;border-bottom:1px solid #cbd5e1;
   padding-bottom:.3rem}
 h3{font-size:1.05rem;margin:.4rem 0}
 .meta{color:#475569;font-size:.88rem;margin:.3rem 0;word-break:break-word}
 .verdict{border-radius:10px;padding:1.1rem 1.25rem;margin:1rem 0;
   font-size:1.35rem;font-weight:700}
 .verdict.ok{background:#dcfce7;border:2px solid #16a34a;color:#14532d}
 .verdict.bad{background:#fee2e2;border:2px solid #b91c1c;color:#7f1d1d}
 .verdict small{display:block;font-size:.92rem;font-weight:400;margin-top:.35rem}
 .summary{display:flex;flex-wrap:wrap;gap:.75rem;margin:1rem 0}
 .cell{background:#fff;border:1px solid #cbd5e1;border-radius:8px;
   padding:.7rem 1rem;text-align:center;min-width:92px}
 .cell b{display:block;font-size:1.3rem}
 .cell span{color:#475569;font-size:.8rem;text-transform:uppercase;
   letter-spacing:.04em}
 .exec,.panel{background:#fff;border:1px solid #cbd5e1;border-radius:10px;
   padding:1rem 1.25rem;margin:1rem 0}
 table{border-collapse:collapse;width:100%;margin:.6rem 0;background:#fff;
   font-size:.9rem}
 th,td{border:1px solid #cbd5e1;padding:.4rem .55rem;text-align:left;
   vertical-align:top;word-break:break-word}
 th{background:#f1f5f9}
 .finding{background:#fff;border:1px solid #cbd5e1;border-left:6px solid #94a3b8;
   border-radius:8px;padding:1rem 1.25rem;margin:1rem 0}
 .finding.confirmed{border-left-color:#b91c1c}
 .finding.lead{border-left-color:#ca8a04}
 .finding.hardening{border-left-color:#2563eb}
 .sev{color:#fff;padding:.15rem .55rem;border-radius:4px;font-size:.78rem;
   font-weight:700;letter-spacing:.03em}
 .badge{display:inline-block;background:#e2e8f0;color:#334155;
   padding:.15rem .55rem;border-radius:4px;font-size:.78rem;font-weight:600;
   margin-left:.4rem}
 .cvss{font-weight:700}
 code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
   font-size:.85em;background:#f1f5f9;padding:.05rem .3rem;border-radius:4px;
   word-break:break-all}
 pre{background:#0f172a;color:#e2e8f0;padding:.75rem;border-radius:6px;
   overflow:auto;white-space:pre-wrap;word-break:break-word;font-size:.8rem}
 .fix{background:#fef9c3;border:1px solid #fde68a;padding:.6rem .8rem;
   border-radius:6px}
 .poc{background:#eef2ff;border:1px solid #c7d2fe;padding:.6rem .8rem;
   border-radius:6px;overflow-x:auto}
 .none{color:#475569;font-style:italic}
 details{margin-top:.5rem}
 summary{cursor:pointer;color:#334155;font-weight:600}
 footer{margin-top:2.5rem;color:#64748b;font-size:.82rem;
   border-top:1px solid #cbd5e1;padding-top:.75rem}
 @media print{
   body{background:#fff;max-width:none;padding:0;font-size:11pt}
   h2{break-after:avoid;page-break-after:avoid}
   .finding,.panel,.exec,.verdict{break-inside:avoid;
     page-break-inside:avoid;border-color:#94a3b8}
   table{break-inside:auto}
   tr{break-inside:avoid;page-break-inside:avoid}
   pre{background:#f8fafc;color:#111827;border:1px solid #cbd5e1}
   details>*{display:block}
   details:not([open])>*:not(summary){display:block}
   a{color:inherit;text-decoration:none}
   @page{margin:18mm 15mm}
 }
"""


def _e(value) -> str:
    return html.escape("" if value is None else str(value))


def _finding_html(f: Finding, retest: dict[str, dict]) -> str:
    from .findings import redact_text, redact_url
    from .scoring import score_finding
    sc = score_finding(f)
    color = SEVERITY_COLOR.get(f.severity, "#475569")
    ev = f.evidence
    bundle_rows = []
    for role, item in f.evidence_bundle().items():
        if item is None:
            bundle_rows.append(
                f"<tr><td>{_e(role)}</td><td colspan='4' class='none'>"
                "not captured</td></tr>")
        else:
            bundle_rows.append(
                f"<tr><td>{_e(role)}</td><td>{_e(item.method)}</td>"
                f"<td><code>{_e(redact_url(item.url))}</code></td>"
                f"<td>{_e(item.status if item.status is not None else '—')}</td>"
                f"<td><code>sha256:{_e(item.sha256()[:16])}…</code></td></tr>")
    state = retest.get(f.stable_id)
    retest_text = (
        f"{state['state']}" + (f" (checked {state['checked_at']})"
                                if state.get("checked_at") else "")
        if state else "not retested")
    parts = [
        f'<article class="finding {_e(f.classification)}">',
        f'<span class="sev" style="background:{color}">'
        f'{_e(str(f.severity).upper())}</span>'
        f'<span class="badge">{_e(f.classification)}</span>'
        f'<span class="badge">{_e(sc.cwe)}</span>'
        f'<span class="badge cvss">CVSS 3.1 {sc.score:.1f} '
        f'({_e(sc.severity)}){" provisional" if sc.provisional else ""}</span>',
        f"<h3>{_e(redact_text(f.title))}</h3>",
        f'<div class="meta">ID <code>{_e(f.stable_id)}</code> · '
        f"category {_e(f.category)} · confidence {_e(f.confidence)} · "
        f"endpoint <code>{_e(redact_url(f.endpoint))}</code></div>",
        f'<div class="meta">{_e(sc.cwe)} — {_e(sc.cwe_name)}<br>'
        f"CVSS vector <code>{_e(sc.vector)}</code> "
        f"(deterministic category+proof mapping, rule "
        f"<code>{_e(sc.rule)}</code>"
        + ("; provisional because this lead's exploitability is not yet "
           "demonstrated" if sc.provisional else "") + ")</div>",
        f"<p>{_e(redact_text(f.description))}</p>",
    ]
    if f.evidence_quote:
        parts.append(
            f'<p class="poc"><strong>Evidence quote</strong> '
            f"({'verified verbatim in the stored response' if f.quote_verified else 'UNVERIFIED'}): "
            f"<code>{_e(redact_text(f.evidence_quote[:300]))}</code></p>")
    parts.append(
        "<h4>Evidence bundle</h4><table><tr><th>Role</th><th>Method</th>"
        "<th>URL</th><th>Status</th><th>Evidence hash</th></tr>"
        + "".join(bundle_rows) + "</table>")
    if f.classification in ("confirmed", "lead"):
        parts.append(
            f'<p class="poc"><strong>Replay:</strong> '
            f"<code>zeroday replay {_e(f.stable_id)}</code> "
            "(re-sends the stored payload request, scope-gated, and "
            "verdicts still-reproducible / fixed / changed)</p>")
    if f.poc and f.classification == "confirmed":
        parts.append(
            f'<p class="poc"><strong>Reproduce:</strong> '
            f"<code>{_e(redact_text(f.poc))}</code></p>")
    parts.append(f'<p><strong>Retest status:</strong> {_e(retest_text)}</p>')
    parts.append(
        f'<div class="fix"><strong>Remediation:</strong> '
        f"{_e(redact_text(f.remediation))}")
    if sc.remediation and sc.remediation.strip() not in (f.remediation or ""):
        parts.append(
            f"<br><strong>Category guidance ({_e(sc.cwe)}):</strong> "
            f"{_e(sc.remediation)}")
    parts.append("</div>")
    snippet = _e(redact_text(ev.response_body or "")[:1200]) if ev else ""
    if snippet:
        parts.append(
            f"<details><summary>Payload response evidence "
            f"({_e(ev.status if ev.status is not None else 'no status')})"
            f"</summary><pre>{snippet}</pre></details>")
    parts.append("</article>")
    return "".join(parts)


def _scope_methodology_html(findings, info: dict, target: str) -> str:
    from .findings import redact_url
    endpoints = info.get("endpoints") or []
    surface = info.get("surface") or []
    budget = info.get("budget") or {}
    rows = [
        ("Target", f"<code>{_e(redact_url(target))}</code>"),
        ("Endpoints enumerated", _e(len(endpoints))),
        ("Input surfaces enumerated", _e(len(surface))),
    ]
    if info.get("duration_s") is not None:
        rows.append(("Hunt duration", f"{_e(info['duration_s'])}s"))
    if info.get("requests_made") is not None:
        rows.append(("Requests made", _e(info["requests_made"])))
    elif budget.get("requests_used") is not None:
        rows.append(("Requests made", _e(budget["requests_used"])))
    if budget.get("workers") is not None:
        rows.append(("Parallel workers", _e(budget["workers"])))
    scope = info.get("scope") or info.get("scope_file")
    if scope:
        rows.append(("Declared scope", _e(scope)))
    if info.get("tech"):
        rows.append(("Fingerprint",
                     _e(", ".join(sorted(set(map(str, info["tech"])))))))
    if info.get("waf"):
        rows.append(("WAF / CDN",
                     _e(", ".join(sorted(set(map(str, info["waf"])))))))
    if info.get("tls"):
        tls = info["tls"]
        rows.append(("TLS certificate",
                     _e(f"subject {tls.get('subject', '')}; "
                        f"issuer {tls.get('issuer', '')}; "
                        f"SANs {', '.join(tls.get('sans', []) or [])}")))
    table = "".join(f"<tr><th>{_e(k)}</th><td>{v}</td></tr>"
                    for k, v in rows)
    toolchain = "".join(
        f"<li>{_e(line.lstrip('- '))}</li>"
        for line in _toolchain_lines(info))
    endpoint_list = ""
    if endpoints:
        shown = endpoints[:50]
        endpoint_list = (
            "<p><strong>Enumerated endpoints</strong>"
            + (f" (first {len(shown)} of {len(endpoints)})"
               if len(endpoints) > len(shown) else "")
            + ":</p><ul>"
            + "".join(f"<li><code>{_e(redact_url(ep))}</code></li>"
                      for ep in shown)
            + "</ul>")
    return f"""
<h2>Scope &amp; methodology</h2>
<div class="panel">
<table>{table}</table>
{endpoint_list}
<p><strong>How this assessment ran.</strong> Recon and fingerprinting,
endpoint/surface enumeration, then evidence-backed attack modules
(injection, XSS, access control, authentication, SSRF/XXE with
out-of-band canary confirmation, business logic, misconfiguration, and
more), followed by exploitation of confirmed findings to demonstrated
impact where enabled. Every request was scope-gated to the target
above; credentials in evidence are redacted.</p>
<p><strong>How to read the verdicts.</strong> A finding is
<strong>confirmed</strong> only with demonstrated impact and a verbatim
evidence quote checked against the stored response (payload, baseline,
and negative-control request/response pairs are bundled per finding).
<strong>Leads</strong> are unverified signals requiring manual
confirmation — they are <em>not</em> vulnerabilities. <strong>Hardening
observations</strong> are defense-in-depth gaps, also not
vulnerabilities. Only confirmed findings count in the headline.</p>
<p><strong>Scoring.</strong> CWE and CVSS 3.1 come from a deterministic
category+proof mapping (documented in <code>zeroday/scoring.py</code>):
the vector encodes the typical demonstrated impact of the class;
leads are scored provisionally with Attack Complexity raised, and
hardening impacts are capped at Low. Scores are triage estimates, not
a bespoke environmental assessment.</p>
<p><strong>External toolchain:</strong></p><ul>{toolchain}</ul>
</div>"""


def _coverage_html(info: dict) -> str:
    coverage = info.get("coverage") or {}
    graph = info.get("graph") or {}
    if not coverage and not graph:
        return """
<h2>Coverage summary</h2>
<div class="panel"><p class="none">No coverage ledger was recorded for
this run — coverage is UNKNOWN, not assumed complete.</p></div>"""
    parts = ["<h2>Coverage summary</h2><div class=\"panel\">"]
    if coverage:
        parts.append(
            f"<p>{_e(coverage.get('modules_run', 0))} of "
            f"{_e(coverage.get('modules_registered', 0))} attack modules "
            f"executed; {_e(coverage.get('endpoints_enumerated', 0))} "
            f"endpoints, {_e(coverage.get('surface_inputs', 0))} input "
            f"surfaces. Frontier: {_e(coverage.get('untested_cells', 0))} "
            f"untested, {_e(coverage.get('stalled_cells', 0))} stalled "
            "(module errors, retried once — never reported as target "
            "findings).</p>")
        matrix = coverage.get("bug_classes") or {}
        summary = matrix.get("_summary") or {}
        if summary:
            parts.append(
                f"<p>Bug classes fully tested: "
                f"{_e(summary.get('tested', 0))}/{_e(summary.get('classes', 0))} "
                f"({_e(summary.get('pct', 0))}%); "
                f"{_e(summary.get('unknown', 0))} partial or unknown "
                "(never assumed safe).</p>")
            rows = []
            for cls, cell in matrix.items():
                if cls.startswith("_") or not isinstance(cell, dict):
                    continue
                rows.append(
                    f"<tr><td>{_e(cell.get('label', cls))}</td>"
                    f"<td>{_e(cell.get('state', ''))}</td>"
                    f"<td>{_e(cell.get('ran', 0))}/{_e(cell.get('modules', 0))}</td>"
                    f"<td>{_e(cell.get('findings', 0))}</td></tr>")
            if rows:
                parts.append(
                    "<table><tr><th>Bug class</th><th>State</th>"
                    "<th>Modules run</th><th>Findings</th></tr>"
                    + "".join(rows) + "</table>")
        not_run = coverage.get("not_run") or []
        if not_run:
            parts.append("<p><strong>Not executed</strong> (with reason):</p><ul>"
                         + "".join(
                             f"<li><code>{_e(r.get('module'))}</code> — "
                             f"{_e(r.get('reason'))}</li>"
                             for r in not_run if isinstance(r, dict))
                         + "</ul>")
    if graph:
        parts.append(
            f"<p>Dual-graph coverage: <strong>"
            f"{_e(graph.get('coverage_pct', 0))}%</strong> "
            f"({_e(graph.get('cells_tested', 0))}/"
            f"{_e(graph.get('cells_total', 0))} endpoint×module cells). "
            "Query with <code>zeroday coverage &lt;target&gt;</code>.</p>")
    parts.append("</div>")
    return "".join(parts)


def _retest_html(findings, info: dict) -> str:
    retest = retest_map(info)
    confirmed = [f for f in findings if f.classification == "confirmed"]
    parts = ["<h2>Retest status</h2><div class=\"panel\">"]
    if not confirmed:
        parts.append(
            "<p>No confirmed findings to retest. Leads and hardening "
            "observations carry no retest obligation.</p>")
    elif not retest:
        parts.append(
            f"<p><strong>Not retested yet.</strong> {len(confirmed)} "
            "confirmed finding(s) await verification after remediation. "
            "Run <code>zeroday retest &lt;report.json&gt;</code> "
            "(optionally <code>--target &lt;patched-origin&gt;</code>) to "
            "replay every confirmed finding and record "
            "fixed / still-vulnerable / regressed per finding.</p>")
    else:
        rows = []
        for f in confirmed:
            entry = retest.get(f.stable_id) or {}
            rows.append(
                f"<tr><td><code>{_e(f.stable_id)}</code></td>"
                f"<td>{_e(redact_text(f.title))}</td>"
                f"<td>{_e(entry.get('state') or 'not retested')}</td>"
                f"<td>{_e(entry.get('checked_at') or '—')}</td></tr>")
        parts.append(
            "<table><tr><th>ID</th><th>Finding</th><th>State</th>"
            "<th>Checked</th></tr>" + "".join(rows) + "</table>")
    parts.append("</div>")
    return "".join(parts)


def to_html(findings: list[Finding], info: dict, target: str) -> str:
    """Client-grade, self-contained, print/PDF-ready HTML report.

    No external assets and no scripts: inline CSS only, every
    target-controlled string escaped, secrets redacted. Confirmed /
    leads / hardening are separate sections; a clean target shows
    "0 confirmed vulnerabilities" as the headline verdict."""
    from .findings import redact_url
    from .scoring import score_finding
    from .validation import calibrate_all, counts as gate_counts
    info = info or {}
    calibrate_all(findings)
    counts = gate_counts(findings)
    s = _summary(findings)
    ordered = sort_findings(findings)
    retest = retest_map(info)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    if counts["confirmed"] == 0:
        verdict = (
            '<div class="verdict ok">✅ 0 confirmed vulnerabilities'
            "<small>No vulnerability was demonstrated against this target "
            f"in this assessment. {counts['leads']} unverified lead(s) and "
            f"{counts['hardening']} hardening observation(s) are listed "
            "below — neither is a vulnerability. Untested surface, if "
            "any, is named in the coverage summary and is UNKNOWN, never "
            "assumed safe.</small></div>")
    else:
        verdict = (
            f'<div class="verdict bad">🔴 {counts["confirmed"]} confirmed '
            "vulnerabilit" + ("y" if counts["confirmed"] == 1 else "ies")
            + "<small>Each confirmed finding below carries demonstrated "
            "impact, a verbatim evidence quote, an evidence bundle, and a "
            "replay command. "
            f"{counts['leads']} unverified lead(s) and "
            f"{counts['hardening']} hardening observation(s) are reported "
            "separately and do not count as vulnerabilities.</small></div>")

    cells = "".join(
        f'<div class="cell"><b>{_e(s.get(k, 0))}</b><span>{_e(k)}</span></div>'
        for k in ("critical", "high", "medium", "low", "info"))
    cells += (
        f'<div class="cell"><b>{counts["confirmed"]}</b>'
        "<span>confirmed</span></div>"
        f'<div class="cell"><b>{counts["leads"]}</b><span>leads</span></div>'
        f'<div class="cell"><b>{counts["hardening"]}</b>'
        "<span>hardening</span></div>")

    from .findings import redact_text as _redact
    exec_summary = _e(_exec_line(findings) + (
        (" " + _redact(str(info["executive_summary"])))
        if info.get("executive_summary") else ""))

    confirmed = [f for f in ordered if f.classification == "confirmed"]
    summary_table = ""
    if confirmed:
        rows = []
        for f in confirmed:
            sc = score_finding(f)
            state = (retest.get(f.stable_id) or {}).get("state") \
                or "not retested"
            rows.append(
                f"<tr><td><code>{_e(f.stable_id)}</code></td>"
                f"<td>{_e(redact_text(f.title))}</td>"
                f"<td>{_e(str(f.severity).upper())}</td>"
                f"<td>{_e(sc.cwe)}</td>"
                f"<td class='cvss'>{sc.score:.1f} ({_e(sc.severity)})</td>"
                f"<td><code>{_e(redact_url(f.endpoint))}</code></td>"
                f"<td>{_e(state)}</td></tr>")
        summary_table = (
            "<h2>Confirmed findings at a glance</h2>"
            "<table><tr><th>ID</th><th>Finding</th><th>Severity</th>"
            "<th>CWE</th><th>CVSS 3.1</th><th>Endpoint</th>"
            "<th>Retest</th></tr>" + "".join(rows) + "</table>")

    sections = []
    for cls, heading, blurb in (
        ("confirmed", "Confirmed vulnerabilities (demonstrated impact)",
         "Proven exploitable in this assessment. Fix these first; verify "
         "with the replay command, then retest."),
        ("lead", "Leads — unverified, manual confirmation required",
         "Signals that did not meet the proof bar. Not vulnerabilities "
         "until a human confirms them; CVSS scores are provisional."),
        ("hardening", "Hardening observations (not vulnerabilities)",
         "Defense-in-depth gaps. Worth fixing, never counted as "
         "vulnerabilities."),
    ):
        group = [f for f in ordered if f.classification == cls]
        sections.append(f"<h2>{_e(heading)} — {len(group)}</h2>"
                        f"<p class='meta'>{_e(blurb)}</p>")
        if not group:
            sections.append('<p class="none">None.</p>')
        sections.extend(_finding_html(f, retest) for f in group)

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>zeroday pentest report — {_e(target)}</title>
<style>{_CSS}</style></head><body>
<h1>zeroday pentest report</h1>
<div class="meta">Target <code>{_e(redact_url(target))}</code> ·
generated {_e(generated)} · authorized testing only ·
secrets in evidence are redacted</div>
{verdict}
<div class="summary">{cells}</div>
<h2>Executive summary</h2>
<div class="exec">{exec_summary}</div>
{_scope_methodology_html(findings, info, target)}
{summary_table}
{''.join(sections)}
{_retest_html(ordered, info)}
{_coverage_html(info)}
<h2>Appendix — reasoning &amp; attack plan</h2>
{_reasoning_html(info) or '<p class="none">No reasoning trace recorded (deterministic mode).</p>'}
<footer>Generated by zeroday. Confirmed means demonstrated impact with
checked evidence; leads and hardening observations are not
vulnerabilities. CWE/CVSS 3.1 values come from the deterministic
category+proof mapping in <code>zeroday/scoring.py</code> and are triage
estimates. Print this file (Save as PDF) for the paper copy — it is
self-contained and loads no external assets.</footer>
</body></html>"""
