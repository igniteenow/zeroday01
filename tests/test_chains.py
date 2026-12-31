"""Tests for exploit chaining: impact proofs derived from confirmed findings.

No network — a FakeClient replays canned responses keyed by URL substrings.
"""

from __future__ import annotations

from dataclasses import dataclass

from zeroday.chains import chains_for, run_chains
from zeroday.findings import Evidence, Finding


@dataclass
class FakeResp:
    status_code: int
    text: str
    headers: dict


class FakeClient:
    """Maps substring -> response text; records every request."""

    def __init__(self, mapping: dict[str, tuple[int, str]]):
        self.mapping = mapping
        self.requests: list[str] = []

    def request(self, method, url, data=None, headers=None, **kw):
        self.requests.append(url)
        for key, (status, text) in self.mapping.items():
            if key in url:
                return FakeResp(status, text, {})
        return FakeResp(200, "ok", {})


def _finding(tags, url, category="sql-injection", confidence="confirmed", title="SQL injection (error-based, confirmed)"):
    return Finding(
        title=title, severity="critical", category=category,
        endpoint=url, description="d", remediation="r",
        evidence=Evidence(method="GET", url=url, status=200),
        confidence=confidence, tags=tags,
    )


def test_sqli_finding_yields_version_extraction_chain():
    f = _finding(["sqli"], "http://t/search?q=x")
    steps = chains_for(f)
    assert steps and all(s.technique == "sqli-extract-version" for s in steps)
    # The chain fires at the same parameter the detection used.
    assert any("q=" in s.url for s in steps)


def test_cmdi_chain_includes_id_and_canary():
    f = _finding(["cmdi"], "http://t/ping?host=x")
    urls = [s.url for s in chains_for(f)]
    assert any("id" in u for u in urls)
    assert any("echo" in u for u in urls)


def test_ssrf_chain_targets_cloud_metadata():
    f = _finding(["ssrf"], "http://t/fetch?url=x")
    urls = [s.url for s in chains_for(f)]
    assert any("169.254.169.254" in u for u in urls)


def test_unknown_class_yields_no_chain():
    f = _finding(["cookies"], "http://t/", category="cookie-flags", title="cookie flags")
    assert chains_for(f) == []


def test_suspected_findings_are_not_chained():
    f = _finding(["sqli"], "http://t/search?q=x", confidence="suspected")
    client = FakeClient({"search": (200, "5.7.44-log")})
    assert run_chains(client, [f]) == []
    assert client.requests == []  # never even probed


def test_chain_produces_impact_finding_on_marker_match():
    f = _finding(["sqli"], "http://t/search?q=x")
    client = FakeClient({"UNION+SELECT+%40%40version": (200, "you get 5.7.44-log back")})
    impacts = run_chains(client, [f])
    assert len(impacts) == 1
    imp = impacts[0]
    assert imp.severity == "critical"
    assert "impact-proof" in imp.tags
    assert f"chain:{f.id}" in imp.tags
    assert "5.7.44" in imp.evidence.response_body


def test_chain_stays_silent_without_marker():
    f = _finding(["sqli"], "http://t/search?q=x")
    client = FakeClient({"search": (200, "ordinary results page")})
    assert run_chains(client, [f]) == []
    # It did probe (bounded steps), it just found nothing — honestly silent.
    assert len(client.requests) > 0


def test_swap_param_replaces_correct_value():
    f = _finding(["ssti"], "http://t/render?name=bob&format=html")
    steps = chains_for(f)
    # First param (name) is swapped, format untouched.
    assert all("format=html" in s.url for s in steps)
    assert any("%7B%7B" in s.url or "{{" in s.url for s in steps)
