"""Report output: JSON, Markdown, and a self-contained HTML report."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from .findings import Finding, sort_findings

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


def to_json(findings: list[Finding], info: dict, target: str) -> str:
    payload = {
        "target": target,
        "generated": datetime.now(timezone.utc).isoformat(),
        "summary": _summary(findings),
        "executive_summary": _exec_line(findings) + (
            (" " + info["executive_summary"]) if info.get("executive_summary") else ""),
        "recon": info,
        "findings": [f.as_dict() for f in sort_findings(findings)],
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
    if info.get("executive_summary"):
        lines.append("\n## Executive summary\n\n" + info["executive_summary"])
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
            lines.append(f"### [{f.severity.upper()}] {f.title}")
            lines.append(f"- **ID:** `{f.stable_id}` (replay: `zeroday replay {f.stable_id}`)  \n- **Category:** {f.category}  \n- **Endpoint:** `{f.endpoint}`  \n- **Confidence:** {f.confidence}")
            if f.evidence_quote:
                lines.append(f"- **Evidence quote** ({'verified verbatim' if f.quote_verified else 'UNVERIFIED'}): `{f.evidence_quote[:200]}`")
            _roles = [r for r, e in f.evidence_bundle().items() if e is not None]
            lines.append(f"- **Evidence bundle:** {', '.join(_roles) or 'payload only'}")
            lines.append(f"- **Description:** {f.description}")
            lines.append(f"- **Remediation:** {f.remediation}")
            if f.poc and cls == "confirmed":
                lines.append(f"- **Reproduce:** `{f.poc}`")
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


def to_html(findings: list[Finding], info: dict, target: str) -> str:
    s = _summary(findings)
    rows = []
    for f in sort_findings(findings):
        color = SEVERITY_COLOR.get(f.severity, "#333")
        ev = f.evidence
        snippet = html.escape(ev.response_body[:600])
        rows.append(
            f"""
            <div class="finding">
              <span class="sev" style="background:{color}">{html.escape(f.severity.upper())}</span>
              <span class="conf">{html.escape(f.confidence)}</span>
              <h3>{html.escape(f.title)}</h3>
              <div class="meta">id: <code>{html.escape(f.stable_id)}</code> · category: {html.escape(f.category)} · {html.escape(f.endpoint)}</div>
              <p class="poc"><strong>Evidence quote</strong> ({'verified verbatim' if f.quote_verified else 'unverified'}): <code>{html.escape(f.evidence_quote[:300])}</code></p>
              <p>{html.escape(f.description)}</p>
              <p class="fix"><strong>Fix:</strong> {html.escape(f.remediation)}</p>
              <p class="poc"><strong>Reproduce:</strong> <code>{html.escape(f.poc)}</code></p>
              <details><summary>Evidence ({ev.status})</summary><pre>{snippet}</pre></details>
            </div>
            """
        )
    summary_cells = "".join(
        f'<div class="cell"><b>{html.escape(str(k))}</b><br>{html.escape(str(v))}</div>'
        for k, v in s.items() if not str(k).startswith("_")
    ) + "".join(
        f'<div class="cell"><b>{html.escape(str(k)[1:])}</b><br>{html.escape(str(v))}</div>'
        for k, v in s.items() if str(k).startswith("_")
    )
    tech = ", ".join(sorted(set(info.get("tech", [])))) or "—"
    waf = ", ".join(sorted(set(info.get("waf", [])))) or "—"
    exec_summary = html.escape(_exec_line(findings) + (
        (" " + info["executive_summary"]) if info.get("executive_summary") else ""))
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>zeroday — {html.escape(target)}</title>
<style>
 body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem;color:#111;background:#fafafa}}
 h1{{border-bottom:2px solid #ddd;padding-bottom:.5rem}}
 .summary{{display:flex;gap:1rem;margin:1rem 0}}
 .cell{{background:#fff;border:1px solid #ddd;border-radius:8px;padding:1rem;text-align:center;min-width:80px}}
 .finding{{background:#fff;border:1px solid #ddd;border-radius:8px;padding:1rem;margin:1rem 0}}
 .sev{{color:#fff;padding:.15rem .5rem;border-radius:4px;font-size:.8rem;font-weight:600}}
 .conf{{margin-left:.5rem;color:#666;font-size:.8rem}}
 .meta{{color:#555;font-size:.85rem;margin:.3rem 0}}
 .fix{{background:#fef9c3;padding:.5rem;border-radius:4px}}
 .poc{{background:#eef2ff;padding:.5rem;border-radius:4px;font-family:ui-monospace,monospace;font-size:.8rem;overflow-x:auto}}
 pre{{background:#f1f5f9;padding:.5rem;overflow:auto;white-space:pre-wrap}}
 details{{margin-top:.5rem}}
 .exec{{background:#eef2ff;border:1px solid #c7d2fe;border-radius:8px;padding:1rem;margin:1rem 0}}
</style></head><body>
<h1>zeroday pentest report — {html.escape(target)}</h1>
<div class="summary">{summary_cells}</div>
<div class="exec"><b>Executive summary:</b> {exec_summary}</div>
<p><b>Fingerprint:</b> {html.escape(tech)}</p>
<p><b>WAF / CDN:</b> {html.escape(waf)}</p>
{_reasoning_html(info)}
{''.join(rows)}
</body></html>"""
