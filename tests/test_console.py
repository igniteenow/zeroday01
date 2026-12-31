"""Phase 10: local web console (loopback, token auth, live feed).

Contract under test: non-loopback bind refused, token required for
reads and (in the header) for actions, actions need approval + scope
target, one job at a time, fixture report/graph/traffic/retest data
served, evidence bundles present, no external CDN assets, and
target-controlled finding text never interpolated into HTML.
"""
from __future__ import annotations

import http.client
import json
import threading
import time

import pytest

from zeroday.console import ConsoleApp, ConsoleServer, is_loopback_host
from zeroday.findings import Evidence, Finding
from zeroday.ingest import ingest_parsed, parse_ingest
from zeroday.mcp_server import McpContext
from zeroday.retest import RetestState
from zeroday.traffic import TrafficStore

TOKEN = "test-console-token-0123456789"


def _fixture(tmp_path, hunt_runner=None):
    confirmed = Finding(
        title="SQL injection <script>alert(1)</script>",
        severity="high", category="injection",
        endpoint="http://127.0.0.1:5001/search",
        description="d", remediation="r",
        evidence=Evidence(method="GET",
                          url="http://127.0.0.1:5001/search?q=1",
                          status=200, response_body="root:x:0:0:root"),
        confidence="confirmed", classification="confirmed",
        evidence_quote="root:x:0:0:root", quote_verified=True)
    lead = Finding(
        title="[nuclei] maybe", severity="medium",
        category="scanner-nuclei", endpoint="http://127.0.0.1:5001/x",
        description="d", remediation="r",
        evidence=Evidence(method="GET", url="http://127.0.0.1:5001/x"),
        confidence="suspected", classification="lead")
    report = tmp_path / "zeroday-20260101-000000.json"
    report.write_text(json.dumps({
        "target": "http://127.0.0.1:5001",
        "findings": [confirmed.as_dict(), lead.as_dict()]}),
        encoding="utf-8")
    ctx = McpContext(graph_db=str(tmp_path / "graph.db"),
                     traffic_db=str(tmp_path / "traffic.db"),
                     report=str(report), out_dir=str(tmp_path / "out"),
                     retest_state=str(tmp_path / "retest-state.json"),
                     hunt_runner=hunt_runner)
    ingest_parsed(parse_ingest(json.dumps({
        "url": "http://127.0.0.1:5001/admin", "status_code": 403,
        "title": "Forbidden", "tech": ["Werkzeug"]}) + "\n"),
        graph_db=ctx.graph_db)
    store = TrafficStore(ctx.traffic_db)
    store.record(method="GET", url="http://127.0.0.1:5001/admin",
                 request_headers={"Authorization": "Bearer topsecretvalue"},
                 status=403, response_body="nope", source="proxy")
    store.close()
    state = RetestState(ctx.retest_state)
    state.record(confirmed, "fixed", target="http://127.0.0.1:5001")
    state.save()
    app = ConsoleApp(ctx, token=TOKEN)
    server = ConsoleServer(host="127.0.0.1", port=0, app=app).start()
    return server, app, confirmed


@pytest.fixture()
def console(tmp_path):
    server, app, confirmed = _fixture(tmp_path)
    yield server, app, confirmed
    server.stop()


def _req(server, method, path, token=TOKEN, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    hdrs = dict(headers or {})
    if token:
        hdrs.setdefault("X-Zeroday-Token", token)
    payload = None
    if body is not None:
        payload = json.dumps(body)
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    return resp.status, dict(resp.getheaders()), raw


def _json(server, method, path, **kw):
    status, _headers, raw = _req(server, method, path, **kw)
    return status, json.loads(raw or b"{}")


# ------------------------------------------------------------------- bind

def test_loopback_bind_enforced(tmp_path):
    assert is_loopback_host("127.0.0.1") and is_loopback_host("::1")
    assert is_loopback_host("localhost") and is_loopback_host("127.0.0.2")
    assert not is_loopback_host("0.0.0.0")
    assert not is_loopback_host("192.168.1.10")
    assert not is_loopback_host("example.com")
    for host in ("0.0.0.0", "192.168.1.10", "example.com"):
        with pytest.raises(ValueError, match="loopback"):
            ConsoleServer(host=host, port=0,
                          app=ConsoleApp(McpContext(), token=TOKEN))


def test_console_cli_refuses_non_loopback(capsys):
    from zeroday.cli import main
    assert main(["console", "--host", "0.0.0.0", "--port", "0"]) == 2
    assert "loopback" in capsys.readouterr().out


# ------------------------------------------------------------------- auth

def test_token_required_for_reads_and_page(console):
    server, _app, _confirmed = console
    status, _h, _raw = _req(server, "GET", "/healthz", token=None)
    assert status == 200  # health only, no data
    for path in ("/", "/api/dashboard", "/api/findings", "/api/graph",
                 "/api/traffic", "/api/retest", "/api/feed"):
        status, payload = _json(server, "GET", path, token=None)
        assert status == 401, path
        status, _payload = _json(server, "GET", path, token="wrong-token")
        assert status == 401, path
    status, _h, raw = _req(server, "GET", "/")
    assert status == 200
    page = raw.decode()
    assert "zeroday" in page and "LIVE FEED" in page
    # No external assets: no CDN, no remote script/style/img.
    for marker in ("cdn", "googleapis", "unpkg", "jsdelivr",
                   'src="http', "src='http", 'href="http'):
        assert marker not in page
    # Target-controlled finding text is not baked into the HTML;
    # it arrives as JSON and renders through esc().
    assert "alert(1)" not in page
    assert "const esc=" in page


def test_token_cookie_exchange(console):
    server, _app, _confirmed = console
    status, headers, _raw = _req(server, "GET", f"/?token={TOKEN}",
                                 token=None)
    assert status == 302 and headers.get("Location") == "/"
    cookie = headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    status, _h, _raw = _req(server, "GET", "/", token=None,
                            headers={"Cookie": cookie.split(";")[0]})
    assert status == 200
    # Cookie alone does NOT authorize actions (CSRF defense).
    status, _payload = _json(
        server, "POST", "/api/hunt", token=None,
        headers={"Cookie": cookie.split(";")[0]},
        body={"target": "http://127.0.0.1:5001", "approval": True})
    assert status == 401


def test_non_loopback_host_header_refused(console):
    server, _app, _confirmed = console
    status, _payload = _json(server, "GET", "/api/dashboard",
                             headers={"Host": "evil.example.com"})
    assert status == 403


# -------------------------------------------------------------- read APIs

def test_dashboard_findings_evidence_coverage_traffic_retest(console):
    server, _app, confirmed = console
    status, dash = _json(server, "GET", "/api/dashboard")
    assert status == 200
    assert dash["target"] == "http://127.0.0.1:5001"
    assert dash["counts"] == {"confirmed": 1, "leads": 1, "hardening": 0}
    assert dash["coverage"]["endpoints"] >= 1
    assert dash["traffic"]["exchanges"] == 1
    assert dash["retest"]["fixed"] == 1
    assert dash["job"]["status"] == "idle"

    status, payload = _json(server, "GET",
                            "/api/findings?classification=confirmed")
    assert status == 200 and payload["returned"] == 1
    row = payload["findings"][0]
    assert row["stable_id"] == confirmed.stable_id
    bundle = row["evidence_bundle"]
    assert bundle["payload"]["sha256"]
    assert bundle["payload"]["response_body"] == "root:x:0:0:root"
    assert row["quote_verified"] is True

    status, detail = _json(server, "GET",
                           f"/api/findings/{confirmed.stable_id}")
    assert status == 200
    assert detail["finding"]["evidence_bundle"]["payload"]["status"] == 200
    status, _missing = _json(server, "GET", "/api/findings/ZD-nope")
    assert status == 404

    status, graph = _json(server, "GET",
                          "/api/graph?target=http://127.0.0.1:5001")
    assert status == 200 and graph["nodes"]["endpoint"] >= 1
    status, coverage = _json(server, "GET",
                             "/api/coverage?target=http://127.0.0.1:5001")
    assert status == 200 and "pct" in coverage

    status, traffic = _json(server, "GET", "/api/traffic?limit=5")
    assert status == 200
    assert traffic["exchanges"][0]["url"].endswith("/admin")
    assert "topsecretvalue" not in json.dumps(traffic)

    status, retest = _json(server, "GET", "/api/retest")
    assert status == 200 and retest["counts"]["fixed"] == 1
    assert retest["findings"][0]["state"] == "fixed"

    status, _payload = _json(server, "GET", "/api/nope")
    assert status == 404


def test_empty_state_dashboard_ok(tmp_path):
    ctx = McpContext(graph_db=str(tmp_path / "g.db"),
                     traffic_db=str(tmp_path / "t.db"),
                     report=str(tmp_path / "missing.json"),
                     out_dir=str(tmp_path / "out"),
                     retest_state=str(tmp_path / "s.json"))
    server = ConsoleServer(port=0, app=ConsoleApp(ctx, token=TOKEN)).start()
    try:
        status, dash = _json(server, "GET", "/api/dashboard")
        assert status == 200
        assert dash["counts"]["confirmed"] == 0  # benign/empty: 0
        status, findings = _json(server, "GET", "/api/findings")
        assert status == 200 and findings["findings"] == []
    finally:
        server.stop()


# ----------------------------------------------------------------- actions

def test_action_requires_token_approval_scope(console):
    server, _app, _confirmed = console
    status, _p = _json(server, "POST", "/api/hunt", token=None,
                       body={"target": "http://127.0.0.1:5001",
                             "approval": True})
    assert status == 401
    status, payload = _json(server, "POST", "/api/hunt",
                            body={"target": "http://127.0.0.1:5001"})
    assert status == 400 and "approval" in payload["error"]
    status, payload = _json(server, "POST", "/api/hunt",
                            body={"approval": True})
    assert status == 400 and "target" in payload["error"]
    status, _p = _json(server, "POST", "/api/nuke",
                       body={"target": "http://127.0.0.1:5001",
                             "approval": True})
    assert status == 404


def test_hunt_job_live_feed_and_single_job(tmp_path):
    release = threading.Event()

    def fake_hunt(ctx, target, opts):
        ctx.event_sink("🔍 RECON — fake hunt step")
        release.wait(timeout=10)
        ctx.event_sink("✓ fake hunt done")
        return {"target": target,
                "counts": {"confirmed": 0, "leads": 0, "hardening": 0},
                "findings": [], "reports": {}, "feed": []}

    server, _app, _confirmed = _fixture(tmp_path, hunt_runner=fake_hunt)
    try:
        status, payload = _json(
            server, "POST", "/api/hunt",
            body={"target": "http://127.0.0.1:5001", "approval": True})
        assert status == 202 and payload["job"]["status"] == "running"
        # One job at a time.
        status, _p = _json(
            server, "POST", "/api/retest",
            body={"target": "http://127.0.0.1:5001", "approval": True})
        assert status == 409
        # Live feed polling sees the step while the job still runs.
        deadline = time.time() + 5
        seen = []
        while time.time() < deadline:
            _s, feed = _json(server, "GET", "/api/feed?after=0")
            seen = [e["text"] for e in feed["events"]]
            if any("fake hunt step" in t for t in seen):
                break
            time.sleep(0.05)
        assert any("fake hunt step" in t for t in seen)
        release.set()
        deadline = time.time() + 5
        job = {}
        while time.time() < deadline:
            _s, job = _json(server, "GET", "/api/job")
            if job.get("status") in ("done", "error"):
                break
            time.sleep(0.05)
        assert job["status"] == "done"
        assert job["result"]["counts"]["confirmed"] == 0
    finally:
        release.set()
        server.stop()


def test_feed_stream_sse(console):
    server, app, _confirmed = console
    app.feed.append("sse hello", kind="test")
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
    conn.request("GET", "/api/feed/stream?after=0",
                 headers={"X-Zeroday-Token": TOKEN})
    resp = conn.getresponse()
    assert resp.status == 200
    assert "text/event-stream" in resp.getheader("Content-Type")
    lines = []
    try:
        while len(lines) < 20:
            line = resp.readline().decode().strip()
            if line:
                lines.append(line)
            if any("sse hello" in l for l in lines):
                break
    finally:
        conn.close()
    assert any(l.startswith("data:") and "sse hello" in l for l in lines)
