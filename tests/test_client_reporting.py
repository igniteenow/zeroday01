"""Phase 11: client-grade reporting + issue exports.

HTML carries executive summary, scope/methodology, confirmed/leads/
hardening separated, per-finding CWE + CVSS 3.1 (deterministic
category+proof mapping), remediation guidance, evidence bundle +
replay command, retest status, coverage summary, print CSS, and no
external assets. A benign (0-confirmed) report says so prominently.
Exports (jira/github/csv) produce one issue-ready file per confirmed
finding plus an index, parse cleanly, and redact secrets.
"""
import csv
import io
import json
import re

import pytest

from zeroday.exports import export_report
from zeroday.findings import Evidence, Finding
from zeroday.report import to_html, to_json, to_markdown
from zeroday.scoring import (cvss_base_score, cvss_severity,
                             mapping_table, score_finding)

# Built dynamically so no credential-shaped literal lands in the repo.
SECRET = "sk-" + "live-" + "1234567890abcdef"
BEARER = "Bearer abcdefghijklmnopqrstuvwxyz0123456789"


def _confirmed(**over):
    base = dict(
        title="SQL injection in search (confirmed)",
        severity="critical", category="injection",
        endpoint="http://127.0.0.1:5001/search?q='",
        description=f"Error-based SQLi. Leaked {SECRET} and {BEARER}.",
        remediation="Parameterize the query.",
        evidence=Evidence(
            method="GET", url="http://127.0.0.1:5001/search?q='",
            request_headers={"Authorization": BEARER},
            status=500,
            response_body="SQLite error: unrecognized token"),
        confidence="confirmed",
        poc=f"curl 'http://127.0.0.1:5001/search?q=' -H 'Authorization: {BEARER}'",
        evidence_quote="SQLite error: unrecognized token",
        quote_verified=True,
    )
    base.update(over)
    f = Finding(**base)
    f.baseline_evidence = Evidence(
        method="GET", url="http://127.0.0.1:5001/search?q=test",
        status=200, response_body="results: nothing")
    f.negative_control_evidence = Evidence(
        method="GET", url="http://127.0.0.1:5001/search?q=zd-benign",
        status=200, response_body="results: nothing")
    return f


def _lead():
    return Finding(
        title="Reflected XSS — possible (suspected)", severity="medium",
        category="xss", endpoint="http://127.0.0.1:5001/echo?name=x",
        description="Reflection seen, execution not demonstrated.",
        remediation="Encode output.",
        evidence=Evidence(method="GET",
                          url="http://127.0.0.1:5001/echo?name=x",
                          status=200, response_body="Hello, x"),
        confidence="suspected")


def _hardening():
    return Finding(
        title="Missing Content-Security-Policy header", severity="low",
        category="security-misconfiguration",
        endpoint="http://127.0.0.1:5001/",
        description="No CSP header.", remediation="Add a CSP.",
        evidence=Evidence(method="GET", url="http://127.0.0.1:5001/",
                          status=200, response_body="<html></html>"),
        confidence="hardening")


INFO = {
    "tech": ["Python"], "waf": [], "endpoints": ["/", "/search"],
    "surface": [{"path": "/search", "params": ["q"]}],
    "duration_s": 42.0, "requests_made": 321,
    "budget": {"workers": 4, "requests_used": 321},
    "coverage": {
        "modules_run": 40, "modules_registered": 46,
        "endpoints_enumerated": 2, "surface_inputs": 1,
        "untested_cells": 3, "stalled_cells": 1,
        "not_run": [{"module": "smuggling", "reason": "disabled"}],
        "bug_classes": {
            "_summary": {"tested": 9, "classes": 11, "pct": 82,
                         "unknown": 2},
            "injection": {"label": "Injection", "state": "tested",
                          "ran": 5, "modules": 5, "findings": 1},
        },
    },
}


# ------------------------------------------------------------------ scoring

def test_cvss_calculator_matches_first_spec_vectors():
    known = {
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N": 4.3,
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 8.8,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.9,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
    }
    for vector, expected in known.items():
        assert cvss_base_score(vector) == expected, vector
    assert cvss_severity(9.8) == "critical"
    assert cvss_severity(0.0) == "none"


def test_scoring_is_deterministic_category_plus_proof():
    confirmed = score_finding(_confirmed())
    assert confirmed.cwe == "CWE-89"
    assert confirmed.score == cvss_base_score(confirmed.vector)
    assert not confirmed.provisional
    # Same finding again -> identical score (no drift, no LLM).
    assert score_finding(_confirmed()) == confirmed

    lead = score_finding(_lead())
    assert lead.cwe == "CWE-79"
    assert lead.provisional  # exploitability not demonstrated
    assert "/AC:H/" in lead.vector

    hardening = score_finding(_hardening())
    assert hardening.cwe == "CWE-693"
    assert hardening.score < 7.0  # capped: never scores like a vuln

    # Category fallback + severity fallback both resolve.
    odd = _confirmed(title="Something odd happened", category="ssrf")
    assert score_finding(odd).cwe == "CWE-918"
    unknown = _confirmed(title="???", category="no-such-category")
    assert score_finding(unknown).rule == "severity-fallback"

    # The documented mapping table is complete and self-consistent.
    for row in mapping_table():
        assert row["cwe"].startswith("CWE-")
        assert row["score"] == cvss_base_score(row["vector"])


# --------------------------------------------------------------------- HTML

def test_html_report_has_client_sections_cwe_cvss_and_no_external_assets():
    findings = [_confirmed(), _lead(), _hardening()]
    out = to_html(findings, dict(INFO), "http://127.0.0.1:5001")
    for section in ("Executive summary", "Scope &amp; methodology",
                    "Confirmed vulnerabilities", "Leads — unverified",
                    "Hardening observations", "Retest status",
                    "Coverage summary", "Confirmed findings at a glance"):
        assert section in out, section
    # Per-finding CWE + CVSS vector/score + guidance + bundle + replay.
    assert "CWE-89" in out and "CWE-79" in out and "CWE-693" in out
    assert "CVSS:3.1/AV:N" in out
    assert re.search(r"CVSS 3\.1 \d+\.\d", out)
    assert "Category guidance (CWE-89)" in out
    assert "Evidence bundle" in out and "negative_control" in out
    assert "baseline" in out and "sha256:" in out
    assert f"zeroday replay {findings[0].stable_id}" in out
    assert "verified verbatim" in out
    assert "not retested" in out
    assert "40 of 46 attack modules" in out
    assert "9/11" in out  # bug-class coverage
    # Print/PDF-ready, self-contained: print CSS, no external assets.
    assert "@media print" in out and "@page" in out
    assert "<script" not in out.lower()
    assert not re.search(r'<(?:link|img|iframe)[^>]+(?:src|href)=', out)
    assert "http://" not in re.sub(r"127\.0\.0\.1[^\"< ]*", "", out) \
        or "src=" not in out
    # Secrets never reach the client report.
    assert SECRET not in out and "abcdefghijklmnopqrstuvwxyz" not in out
    # Confirmed headline counts only confirmed.
    assert "1 confirmed vulnerability" in out


def test_html_benign_report_shows_zero_confirmed_prominently():
    out = to_html([_lead(), _hardening()], dict(INFO),
                  "http://127.0.0.1:5002")
    assert "0 confirmed vulnerabilities" in out
    assert 'class="verdict ok"' in out
    # Leads/hardening still listed, clearly not vulnerabilities.
    assert "Leads — unverified" in out
    empty = to_html([], {}, "http://127.0.0.1:5002")
    assert "0 confirmed vulnerabilities" in empty


def test_html_retest_status_rendered_when_recorded():
    f = _confirmed()
    info = dict(INFO)
    info["retest"] = {"entries": [{"stable_id": f.stable_id,
                                   "state": "fixed",
                                   "checked_at": "2026-12-31"}]}
    out = to_html([f], info, "http://127.0.0.1:5001")
    assert "fixed" in out and "2026-12-31" in out


def test_json_and_markdown_carry_cwe_cvss():
    findings = [_confirmed(), _lead()]
    payload = json.loads(to_json(findings, dict(INFO),
                                 "http://127.0.0.1:5001"))
    by_title = {f["title"]: f for f in payload["findings"]}
    sqli = next(f for f in payload["findings"] if f["cwe"] == "CWE-89")
    assert sqli["cvss_vector"].startswith("CVSS:3.1/")
    assert sqli["cvss_score"] == cvss_base_score(sqli["cvss_vector"])
    assert SECRET not in json.dumps(payload)
    md = to_markdown([_confirmed()], dict(INFO), "http://127.0.0.1:5001")
    assert "CWE-89" in md and "CVSS 3.1" in md
    assert "Retest status" in md and "Category guidance" in md
    assert SECRET not in md


# ------------------------------------------------------------------ exports

def _write_report(tmp_path, findings):
    path = tmp_path / "zeroday-test.json"
    path.write_text(to_json(findings, dict(INFO),
                            "http://127.0.0.1:5001"), encoding="utf-8")
    return path


@pytest.mark.parametrize("fmt", ["jira", "github"])
def test_markdown_exports_one_issue_per_confirmed_plus_index(tmp_path, fmt):
    report = _write_report(tmp_path, [_confirmed(), _lead(), _hardening()])
    result = export_report(report, fmt, out_dir=tmp_path / fmt)
    assert result["exported"] == 1
    assert result["withheld"] == {"leads": 1, "hardening": 1}
    files = [p for p in result["files"] if not p.endswith("index.md")]
    assert len(files) == 1
    text = open(files[0], encoding="utf-8").read()
    assert "CWE-89" in text and "CVSS" in text
    assert "zeroday replay ZD-" in text
    assert "Acceptance criteria" in text
    assert SECRET not in text
    assert "abcdefghijklmnopqrstuvwxyz" not in text
    if fmt == "jira":
        assert "**Issue type:** Bug" in text
        assert "**Priority:** Highest" in text  # critical -> Highest
        assert "**Labels:**" in text
    else:
        assert text.startswith("---\ntitle:")
        assert "labels:" in text
    index = open(result["index"], encoding="utf-8").read()
    assert "1 confirmed finding(s)" in index
    assert "withheld" in index


def test_csv_export_parses_and_redacts(tmp_path):
    report = _write_report(tmp_path, [_confirmed(), _lead()])
    result = export_report(report, "csv", out_dir=tmp_path / "csv")
    assert result["exported"] == 1
    rows = list(csv.DictReader(io.StringIO(
        open(result["index"], encoding="utf-8").read())))
    assert len(rows) == 1
    row = rows[0]
    assert row["cwe"] == "CWE-89"
    assert float(row["cvss_score"]) == cvss_base_score(row["cvss_vector"])
    assert row["classification"] == "confirmed"
    assert SECRET not in json.dumps(rows)
    per_finding = [p for p in result["files"]
                   if not p.endswith("index.csv")]
    assert len(per_finding) == 1
    single = list(csv.DictReader(io.StringIO(
        open(per_finding[0], encoding="utf-8").read())))
    assert single[0]["stable_id"] == row["stable_id"]


def test_export_zero_confirmed_writes_index_only(tmp_path):
    report = _write_report(tmp_path, [_lead(), _hardening()])
    for fmt in ("jira", "github", "csv"):
        result = export_report(report, fmt, out_dir=tmp_path / fmt)
        assert result["exported"] == 0
        assert len(result["files"]) == 1  # index only
    index = open(tmp_path / "jira" / "index.md", encoding="utf-8").read()
    assert "0 confirmed finding(s)" in index
    assert "nothing to file" in index


def test_export_cli(tmp_path, capsys):
    from zeroday.cli import main
    report = _write_report(tmp_path, [_confirmed()])
    out = tmp_path / "out"
    rc = main(["export", str(report), "--format", "github",
               "--out", str(out)])
    assert rc == 0
    assert "exported 1 confirmed" in capsys.readouterr().out
    assert (out / "index.md").is_file()
    assert main(["export", str(tmp_path / "missing.json"),
                 "--format", "csv"]) == 2
