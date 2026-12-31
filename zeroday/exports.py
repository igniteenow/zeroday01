"""Issue-tracker exports (Phase 11): report JSON -> Jira / GitHub / CSV.

`zeroday export <report.json> --format jira|github|csv [--out DIR]`

Only **confirmed** findings become issues — leads and hardening
observations are not vulnerabilities and must never land in a tracker
as bugs (the index says how many were withheld, and why). One file per
confirmed finding plus an index:

* ``jira``   — ``<stable-id>-<slug>.md`` per finding: a field block
  (Summary / Issue type / Priority / Labels / CWE / CVSS) followed by a
  Markdown description ready to paste into Jira Cloud (which renders
  Markdown), plus ``index.md``.
* ``github`` — ``<stable-id>-<slug>.md`` per finding with YAML front
  matter (``title:`` / ``labels:``) as used by issue templates and
  ``gh issue create --body-file``, plus ``index.md``.
* ``csv``    — ``<stable-id>.csv`` per finding (header + one row, for
  trackers that import one issue per file) plus ``index.csv`` with
  every confirmed finding as a row. Parses with any CSV reader;
  fields containing commas/newlines are quoted by the csv module.

Secrets are redacted at this boundary too: every title, description,
endpoint, quote, and PoC passes through the findings redactors, so an
export can be attached to a ticket without leaking a session.
"""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path

from .findings import Finding, redact_text, redact_url
from .scoring import score_finding
from .validation import calibrate_all

FORMATS = ("jira", "github", "csv")

_JIRA_PRIORITY = {"critical": "Highest", "high": "High",
                  "medium": "Medium", "low": "Low", "info": "Lowest"}

_CSV_FIELDS = ["stable_id", "title", "severity", "category", "cwe",
               "cwe_name", "cvss_score", "cvss_severity", "cvss_vector",
               "endpoint", "confidence", "classification", "description",
               "remediation", "evidence_quote", "replay_command", "poc",
               "target"]


def _slug(text: str, limit: int = 48) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    return (slug[:limit].rstrip("-") or "finding")


def load_findings(report_path: str | Path) -> tuple[list[Finding], dict]:
    """Read a hunt report JSON into (findings, report dict), calibrated."""
    data = json.loads(Path(report_path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        data = {"findings": data}
    findings = [Finding.from_dict(f) for f in data.get("findings") or []]
    calibrate_all(findings)
    return findings, data


def _row(f: Finding, target: str) -> dict:
    sc = score_finding(f)
    return {
        "stable_id": f.stable_id,
        "title": redact_text(f.title),
        "severity": f.severity,
        "category": f.category,
        "cwe": sc.cwe,
        "cwe_name": sc.cwe_name,
        "cvss_score": f"{sc.score:.1f}",
        "cvss_severity": sc.severity,
        "cvss_vector": sc.vector,
        "endpoint": redact_url(f.endpoint),
        "confidence": f.confidence,
        "classification": f.classification,
        "description": redact_text(f.description),
        "remediation": redact_text(f.remediation),
        "evidence_quote": redact_text(f.evidence_quote),
        "replay_command": f"zeroday replay {f.stable_id}",
        "poc": redact_text(f.poc),
        "target": redact_url(target),
        "_score": sc,
        "_finding": f,
    }


def _issue_body(row: dict) -> str:
    """Shared Markdown body for Jira/GitHub issue files."""
    f: Finding = row["_finding"]
    sc = row["_score"]
    roles = [r for r, e in f.evidence_bundle().items() if e is not None]
    lines = [
        "## Summary",
        "",
        f"**{row['title']}** — confirmed vulnerability on "
        f"`{row['target']}` (demonstrated impact, evidence-checked).",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| ID | `{row['stable_id']}` |",
        f"| Severity | {row['severity']} |",
        f"| Category | {row['category']} |",
        f"| CWE | {row['cwe']} ({row['cwe_name']}) |",
        f"| CVSS 3.1 | {row['cvss_score']} ({row['cvss_severity']}) "
        f"`{row['cvss_vector']}` |",
        f"| Endpoint | `{row['endpoint']}` |",
        f"| Confidence | {row['confidence']} (confirmed) |",
        "",
        "## Description",
        "",
        row["description"] or "_No description recorded._",
        "",
        "## Evidence",
        "",
        f"- Evidence bundle: {', '.join(roles) or 'payload only'} "
        "(payload / baseline / negative-control request+response pairs "
        "are in the hunt report; secrets redacted)",
    ]
    if row["evidence_quote"]:
        lines.append(
            f"- Evidence quote "
            f"({'verified verbatim' if f.quote_verified else 'UNVERIFIED'}): "
            f"`{row['evidence_quote'][:300]}`")
    lines += [
        f"- Replay: `{row['replay_command']}` (scope-gated; verdicts "
        "still-reproducible / fixed / changed)",
    ]
    if row["poc"]:
        lines.append(f"- Reproduce: `{row['poc']}`")
    lines += [
        "",
        "## Remediation",
        "",
        row["remediation"] or "_See category guidance below._",
    ]
    if sc.remediation and sc.remediation.strip() not in (
            row["remediation"] or ""):
        lines += ["", f"**Category guidance ({row['cwe']}):** "
                      f"{sc.remediation}"]
    lines += [
        "",
        "## Acceptance criteria",
        "",
        f"- [ ] Fix applied; `{row['replay_command']}` verdicts **fixed**",
        "- [ ] `zeroday retest <report.json>` records this finding fixed",
        "- [ ] No regression in the affected flow",
        "",
        "_Exported by `zeroday export` from a hunt report. CVSS is a "
        "deterministic category+proof estimate for triage "
        f"(rule `{sc.rule}`)._",
        "",
    ]
    return "\n".join(lines)


def _jira_file(row: dict) -> str:
    priority = _JIRA_PRIORITY.get(row["severity"], "Medium")
    labels = ["security", "zeroday", row["category"], row["cwe"].lower()]
    header = [
        f"# [{row['severity'].upper()}] {row['title']}",
        "",
        "<!-- Jira issue fields — copy into the create-issue form, "
        "paste the rest as the description. -->",
        "",
        f"- **Summary:** [{row['severity'].upper()}] {row['title']} "
        f"({row['stable_id']})",
        "- **Issue type:** Bug",
        f"- **Priority:** {priority}",
        f"- **Labels:** {', '.join(labels)}",
        f"- **CWE:** {row['cwe']} ({row['cwe_name']})",
        f"- **CVSS 3.1:** {row['cvss_score']} ({row['cvss_severity']}) "
        f"`{row['cvss_vector']}`",
        "",
        "---",
        "",
    ]
    return "\n".join(header) + _issue_body(row)


def _github_file(row: dict) -> str:
    labels = ["security", "bug", f"severity:{row['severity']}",
              row["cwe"].lower()]
    title = f"[{row['severity'].upper()}] {row['title']} ({row['stable_id']})"
    # YAML front matter (issue-template shape); quote the title safely.
    front = [
        "---",
        f"title: {json.dumps(title)}",
        "labels: [" + ", ".join(json.dumps(l) for l in labels) + "]",
        "---",
        "",
    ]
    return "\n".join(front) + _issue_body(row)


def _csv_text(rows: list[dict]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_CSV_FIELDS,
                            extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({k: row.get(k, "") for k in _CSV_FIELDS})
    return buf.getvalue()


def export_report(report_path: str | Path, fmt: str,
                  out_dir: str | Path | None = None) -> dict:
    """Export confirmed findings from a report JSON. Returns a summary
    dict with written paths and withheld (lead/hardening) counts."""
    fmt = (fmt or "").lower()
    if fmt not in FORMATS:
        raise ValueError(f"unknown export format {fmt!r} "
                         f"(choose {'|'.join(FORMATS)})")
    report_path = Path(report_path)
    findings, data = load_findings(report_path)
    target = str(data.get("target") or "")
    confirmed = [f for f in findings if f.classification == "confirmed"]
    withheld = {
        "leads": sum(1 for f in findings if f.classification == "lead"),
        "hardening": sum(1 for f in findings
                         if f.classification == "hardening"),
    }
    rows = [_row(f, target) for f in confirmed]
    if out_dir is None:
        out_dir = Path("exports") / f"{report_path.stem}-{fmt}"
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    written: list[str] = []
    for row in rows:
        if fmt == "csv":
            name = f"{row['stable_id']}.csv"
            text = _csv_text([row])
        elif fmt == "jira":
            name = f"{row['stable_id']}-{_slug(row['title'])}.md"
            text = _jira_file(row)
        else:
            name = f"{row['stable_id']}-{_slug(row['title'])}.md"
            text = _github_file(row)
        path = out / name
        path.write_text(text, encoding="utf-8")
        written.append(str(path))

    if fmt == "csv":
        index = out / "index.csv"
        index.write_text(_csv_text(rows), encoding="utf-8")
    else:
        index = out / "index.md"
        lines = [
            f"# zeroday {fmt} export — {redact_url(target) or report_path.name}",
            "",
            f"**{len(rows)} confirmed finding(s)** exported as issues. "
            f"{withheld['leads']} lead(s) and {withheld['hardening']} "
            "hardening observation(s) were withheld: they are not "
            "vulnerabilities and do not belong in the tracker as bugs.",
            "",
        ]
        if rows:
            lines += ["| ID | Severity | CWE | CVSS 3.1 | Finding | File |",
                      "|---|---|---|---|---|---|"]
            for row, path in zip(rows, written):
                title = row["title"].replace("|", "\\|")
                lines.append(
                    f"| `{row['stable_id']}` | {row['severity']} | "
                    f"{row['cwe']} | {row['cvss_score']} | {title} | "
                    f"`{Path(path).name}` |")
        else:
            lines.append("_No confirmed findings — nothing to file. "
                         "This is the good outcome._")
        lines.append("")
        index.write_text("\n".join(lines), encoding="utf-8")
    written.append(str(index))
    return {"format": fmt, "out_dir": str(out), "files": written,
            "index": str(index), "exported": len(rows),
            "withheld": withheld, "target": target}
