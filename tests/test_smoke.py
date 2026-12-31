import json
from unittest import mock

from zeroday.findings import Evidence, Finding, sort_findings
from zeroday.llm import LLM
from zeroday.report import to_json, to_markdown


def _finding(title: str, severity: str = "high") -> Finding:
    return Finding(
        title=title,
        severity=severity,
        category="xss",
        endpoint="http://x/",
        description="d",
        remediation="r",
        evidence=Evidence(method="GET", url="http://x/", status=200, response_body="<svg>"),
    )


def test_sort_findings_by_severity():
    f = [_finding("low", "low"), _finding("crit", "critical"), _finding("med", "medium")]
    assert [x.severity for x in sort_findings(f)] == ["critical", "medium", "low"]


def test_llm_disabled_without_key():
    llm = LLM(api_key="")
    assert llm.enabled is False
    assert llm.complete("s", "u") is None


def test_llm_complete_and_parse_json():
    llm = LLM(api_key="test-key", base_url="https://example.invalid/v1", model="test")
    assert llm.enabled is True
    fake = mock.Mock()
    fake.json.return_value = {
        "choices": [{"message": {"content": '{"executive_summary": "ok", "pivots": []}'}}]
    }
    fake.raise_for_status.return_value = None
    with mock.patch("zeroday.llm.requests.post", return_value=fake):
        out = llm.complete("s", "u")
    assert out == '{"executive_summary": "ok", "pivots": []}'
    parsed = LLM.parse_json(out)
    assert parsed["executive_summary"] == "ok"
    assert parsed["pivots"] == []


def test_llm_parse_json_tolerates_fences_and_junk():
    assert LLM.parse_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert LLM.parse_json("no json here") is None
    assert LLM.parse_json(None) is None


def test_report_roundtrip():
    f = [_finding("x", "high")]
    info = {"tech": ["Server: x"], "waf": [], "toolchain": {}, "endpoints": [], "surface": []}
    j = json.loads(to_json(f, info, "http://x"))
    # Unproven finding: lead, not counted in confirmed severity summary.
    assert j["summary"]["high"] == 0 and j["summary"]["_leads"] == 1
    md = to_markdown(f, info, "http://x")
    assert "## Leads" in md and "## Confirmed vulnerabilities" in md
    assert "## Toolchain" in md
