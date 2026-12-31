"""Precision regressions from the 2026-12-31 Juice Shop audit.

Run 1 (74 confirmed) contained audited false confirmed findings:
a load-artifact blind command injection, three IMPACT findings whose
"exfiltrated version" marker was framework furniture on 500 pages, a
leaked-API-key claim from a directory listing, and composed chains
counted as confirmed though never executed. Each fix is pinned here.
"""
import json

from zeroday.chain_graph import compose_chains
from zeroday.chains import run_chains
from zeroday.findings import Evidence, Finding


def _f(title, tags=(), category="test", confidence="confirmed",
       url="http://t/search?q=x", body=""):
    return Finding(title=title, severity="high", category=category,
                   endpoint=url, description="d", remediation="r",
                   evidence=Evidence(method="GET", url=url,
                                     response_body=body),
                   confidence=confidence, tags=list(tags))


class _Resp:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text
        self.headers = {}


class _Client:
    def __init__(self, routes):
        self.routes = routes
        self.requests = []

    def request(self, method, url, data=None, headers=None):
        self.requests.append(url)
        for needle, resp in self.routes.items():
            if needle in url:
                return resp
        return _Resp(200, "ordinary")


def test_impact_marker_on_500_page_is_not_proof():
    f = _f("SQL injection (confirmed)", ["sqli"])
    client = _Client({"UNION": _Resp(500, "Error page, framework 4.22.1")})
    assert run_chains(client, [f]) == []


def test_impact_marker_present_in_control_is_not_proof():
    f = _f("SQL injection (confirmed)", ["sqli"])
    client = _Client({
        "UNION": _Resp(200, "data: 5.7.44-log"),
        "zerodaycontrol": _Resp(200, "footer version 5.7.44-log"),
    })
    assert run_chains(client, [f]) == []


def test_impact_marker_absent_from_control_still_proves():
    f = _f("SQL injection (confirmed)", ["sqli"])
    client = _Client({
        "UNION+SELECT+%40%40version": _Resp(200, "you get 5.7.44-log back"),
        "zerodaycontrol": _Resp(200, "ordinary results"),
    })
    impacts = run_chains(client, [f])
    assert len(impacts) == 1
    assert impacts[0].confidence == "confirmed"


def test_composed_chain_is_a_lead_not_confirmed():
    findings = [
        _f("Open redirect (confirmed)", ["open-redirect"]),
        _f("Login admin via SQLi auth bypass (confirmed)", ["auth"]),
    ]
    out = compose_chains(findings)
    assert out
    for chain in out:
        assert chain.confidence == "suspected"
        assert "not executed" in chain.description


def test_leaked_api_key_not_claimed_from_directory_listing():
    from zeroday.attacks.sensitive import analyze_body
    listing = ("<html><head><title>listing directory /support/logs</title>"
               "</head><body><a href='access-2026-12-31-AbC123dEf456"
               "GhI789jKl012MnO345.log'>log</a> support</body></html>")
    hits = analyze_body("/support/logs", 200, listing,
                        {"Content-Type": "text/html"})
    assert not [h for h in hits if h["kind"] == "leaked-api-key"]
    # The same token in user content still confirms.
    leak = json.dumps({"data": [{"comment":
        "api key 6PPi37DBxP4lDwlriuaxP15HaDJpsUXY5TspVmie please fix"}]})
    hits = analyze_body("/api/Feedbacks", 200, leak,
                        {"Content-Type": "application/json"})
    assert [h for h in hits if h["kind"] == "leaked-api-key"]


def test_ssti_canary_markers_are_unique_per_engine():
    from zeroday.attacks.depth import _SSTI_CANARIES
    markers = [m for _, m, _ in _SSTI_CANARIES]
    assert len(set(markers)) == len(markers)
    for payload, marker, _ in _SSTI_CANARIES:
        assert marker not in payload  # reflection alone cannot confirm


def test_leaked_key_extraction_from_iac_body():
    from zeroday.attacks.finishers4 import CloudAdminJWT
    body = ('resource "x" "y" { private_key = "-----BEGIN RSA PRIVATE '
            'KEY-----\\nMIIBOgIBAAJBAK\\n-----END RSA PRIVATE KEY-----" }')
    text = body.replace("\\r\\n", "\n").replace("\\n", "\n")
    assert len(CloudAdminJWT._PEM_RE.findall(text)) == 1
    assert CloudAdminJWT._PEM_RE.findall(
        "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----") == []
    assert CloudAdminJWT._PEM_RE.findall("ordinary terraform") == []
