"""Phase 8: scope-gated browser tool (Playwright).

Extraction parsing and scope gating are unit-tested without a browser
download; a fake-page engine exercises the full browse pipeline
(screenshot artifact, graph/traffic feed, blocked hosts); the HTTP
fallback runs against the local benign demo (0 confirmed, JS honestly
UNKNOWN). A real-Chromium test runs only when Playwright + a browser are
actually installed.
"""
import importlib.util
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from zeroday.agent_chat import AgentChat, parse_intent
from zeroday.browser_tool import (browse_url, browser_status,
                                  cookies_from_identity, extract_surface)
from zeroday.cli import main as cli_main
from zeroday.graph import DualGraph
from zeroday.identities import Identity
from zeroday.scope import Scope
from zeroday.traffic import TrafficStore

ROOT = Path(__file__).resolve().parent.parent
SECRET = "supersecretvalue123"
BASE = "http://127.0.0.1:5001"

HTML = """<!doctype html><html><head><title>Demo App</title>
<script src="/static/app.js"></script>
<script src="https://cdn.example.com/lib.js"></script>
<script>
  fetch('/api/users/1?full=1').then(r => r.json());
  axios.post("/api/orders", {});
  const x = '/api/internal/debug';
  fetch(`https://tracker.example.net/collect`);
</script></head><body>
<a href="/search?q=hi">search</a>
<a href="https://example.com/out">out</a>
<a href="/api/users/2">user</a>
<form action="/login" method="post">
  <input name="email" type="email"><input name="password" type="password">
</form>
<form action="https://evil.example.org/steal" method="post">
  <input name="x">
</form>
</body></html>"""


def _serve_demo(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "demo" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


# ---------------------------------------------------------------- extraction

def test_extract_surface_links_forms_js():
    out = extract_surface(HTML, BASE + "/", Scope.from_target(BASE))
    assert out["title"] == "Demo App"
    paths = {(r["method"], r["path"]) for r in out["surface"]}
    assert ("GET", "/search") in paths
    assert ("POST", "/login") in paths
    assert ("GET", "/api/users/1") in paths      # fetch()
    assert ("GET", "/api/orders") in paths       # axios (method unknown)
    assert ("GET", "/api/internal/debug") in paths
    login = [r for r in out["surface"] if r["path"] == "/login"][0]
    assert login["params"] == ["email", "password"]
    assert out["scripts"] == [BASE + "/static/app.js"]
    # Out-of-scope references: hosts recorded, never in surface/links.
    assert "example.com" in out["blocked_hosts"]
    assert "cdn.example.com" in out["blocked_hosts"]
    assert "tracker.example.net" in out["blocked_hosts"]
    assert "evil.example.org" in out["blocked_hosts"]
    assert all("example" not in r["url"] for r in out["surface"])
    evil_form = [f for f in out["forms"] if "evil" in f["action"]][0]
    assert evil_form["in_scope"] is False


def test_extract_surface_empty_and_garbage():
    out = extract_surface("", BASE)
    assert out["surface"] == [] and out["forms"] == []
    out = extract_surface("<html><body>plain", BASE)
    assert out["links"] == []


def test_cookies_from_identity_redacted_output():
    ident = Identity(name="userA", role="user",
                     headers={"Cookie": f"session={SECRET}; theme=dark",
                              "Authorization": f"Bearer {SECRET}"},
                     env_refs=("ZERODAY_ID_USERA_COOKIE",))
    cookies, extra = cookies_from_identity(ident, "127.0.0.1")
    assert {c["name"] for c in cookies} == {"session", "theme"}
    assert extra["Authorization"].endswith(SECRET)   # wire-only, in memory
    assert SECRET not in json.dumps(ident.as_dict())
    assert SECRET not in repr(ident)


def test_browser_status_honest():
    st = browser_status()
    assert set(st) >= {"playwright_installed", "available", "reason",
                       "install_hint"}
    if not st["playwright_installed"]:
        assert st["available"] is False
        assert "UNKNOWN" in st["reason"]


# ---------------------------------------------------------------- scope gate

def test_browse_scope_gate_and_approval():
    # Out-of-scope URL vs declared target: refused before any load.
    result = browse_url("http://example.com/", target=BASE, record=False)
    assert result["blocked"] and "scope gate" in result["error"]
    # Non-loopback without approval: refused.
    result = browse_url("https://example.com/", record=False)
    assert result["blocked"] and "approval" in result["error"]
    # Garbage: fail-closed.
    assert browse_url("http://", record=False)["blocked"]
    # Unconfigured identity: refused, no secret material in the message.
    result = browse_url(BASE, identity_name="userB", record=False)
    assert result["blocked"] and "not configured" in result["error"]
    assert SECRET not in result["text"]


# ------------------------------------------------------------- fake-page run

def _fake_engine(html=HTML, status=200):
    def engine(url, scope, identity, timeout_ms, screenshot_path,
               settle_ms):
        extracted = extract_surface(html, url, scope)
        shot = ""
        if screenshot_path:
            path = Path(screenshot_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"\x89PNG-fake-screenshot")
            shot = str(path)
        return {"final_url": url, "status": status,
                "response_headers": {"Content-Type": "text/html"},
                "body": html, "extracted": extracted,
                "engine": "playwright-chromium", "js_executed": True,
                "screenshot": shot,
                "network_urls": [url + "api/network-only"],
                "note": ""}
    return engine


def test_browse_fake_page_feeds_graph_and_traffic(tmp_path):
    store = TrafficStore(tmp_path / "traffic.db")
    ident = Identity(name="userA", role="user",
                     headers={"Cookie": f"session={SECRET}"},
                     env_refs=("ZERODAY_ID_USERA_COOKIE",))
    try:
        result = browse_url(
            BASE + "/", identity=ident, store=store,
            graph_db=tmp_path / "graph.db",
            screenshot=tmp_path / "shot.png", _engine=_fake_engine())
    finally:
        rows = store.list()
        store.close()
    assert result["ok"] and result["js_executed"]
    assert Path(result["screenshot"]).exists()
    assert result["identity"]["name"] == "userA"
    assert SECRET not in json.dumps(
        {k: v for k, v in result.items() if k != "text"})
    assert SECRET not in result["text"]
    assert rows and rows[0].source == "browser"
    assert SECRET not in json.dumps(rows[0].as_dict())
    with DualGraph(tmp_path / "graph.db") as graph:
        surface = graph.surface_for(BASE)
    paths = {r["path"] for r in surface}
    assert "/api/users/1" in paths and "/login" in paths
    login = [r for r in surface if r["path"] == "/login"][0]
    assert "email" in login["params"]


def test_browse_dom_xss_without_browser_is_unknown(tmp_path):
    httpd, base = _serve_demo("benign_app")
    try:
        result = browse_url(base + "/", dom_xss=True, no_screenshot=True,
                            store=TrafficStore(tmp_path / "t.db"),
                            graph_db=tmp_path / "g.db")
    finally:
        httpd.shutdown()
    if not browser_status()["available"]:
        assert result["engine"] == "http-fallback"
        assert result["js_executed"] is False
        assert "UNKNOWN" in result["note"]
        assert result["findings"] == []     # never claimed safe, never faked
    assert result["ok"] and result["status"] == 200


# ------------------------------------------------------- fallback on benign

def test_browse_benign_demo_extraction_zero_confirmed(tmp_path):
    httpd, base = _serve_demo("benign_app")
    try:
        result = browse_url(base + "/", no_screenshot=True,
                            store=TrafficStore(tmp_path / "t.db"),
                            graph_db=tmp_path / "g.db")
    finally:
        httpd.shutdown()
    assert result["ok"], result["error"]
    paths = {r["path"] for r in result["surface"]}
    assert "/search" in paths and "/login" in paths
    confirmed = [f for f in result["findings"]
                 if f["confidence"] == "confirmed"]
    assert confirmed == []
    if not browser_status()["available"]:
        assert "http-fallback" in result["text"]
        assert "JS NOT executed" in result["text"]


def test_browse_redirect_out_of_scope_blocked(tmp_path):
    from http.server import BaseHTTPRequestHandler

    class Redir(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://example.com/away")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Redir)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        result = browse_url(base + "/", no_screenshot=True,
                            store=TrafficStore(tmp_path / "t.db"),
                            graph_db=tmp_path / "g.db")
    finally:
        httpd.shutdown()
    if result["engine"] == "http-fallback":
        assert "example.com" in result["blocked_hosts"]
        assert "example.com" not in result["final_url"]


# ------------------------------------------------------------------ surfaces

def test_cli_browser_status_and_browse(tmp_path, capsys):
    assert cli_main(["browser", "status"]) == 0
    out = capsys.readouterr().out
    assert "browser:" in out
    httpd, base = _serve_demo("benign_app")
    try:
        rc = cli_main(["browser", base + "/", "--no-screenshot",
                       "--traffic-db", str(tmp_path / "t.db"),
                       "--graph-db", str(tmp_path / "g.db")])
    finally:
        httpd.shutdown()
    assert rc == 0
    out = capsys.readouterr().out
    assert "Browser" in out and "/search" in out
    # Non-loopback without --yes in a non-tty: approval gate in library.
    assert cli_main(["browser", "https://example.com/"]) == 2
    assert "approval" in capsys.readouterr().out


def test_chat_browse_and_status(tmp_path, monkeypatch):
    monkeypatch.setenv("ZERODAY_TRAFFIC_DB", str(tmp_path / "t.db"))
    assert parse_intent("browse http://127.0.0.1:5001").name == "browse"
    assert parse_intent("browser status").name == "browser_status"
    chat = AgentChat(session_dir=tmp_path / "sessions")
    result = chat.handle("browser status")
    assert result.intent == "browser_status"
    httpd, base = _serve_demo("benign_app")
    try:
        result = chat.handle(f"browse {base}/")
    finally:
        httpd.shutdown()
    assert result.intent == "browse" and result.ok
    assert "/search" in result.text
    # Manual mode: non-loopback browse asks first (autonomous runs
    # the operator's order; library CLI gate above is unchanged).
    chat_m = AgentChat(session_dir=tmp_path / "sessions-m",
                       approval_mode="manual")
    result = chat_m.handle("browse https://example.com/")
    assert result.needs_approval


def test_doctor_reports_browser():
    from zeroday.doctor import format_text, run_checks
    report = run_checks(ping=False)
    assert "available" in report["browser"]
    assert "browser" in format_text(report)


@pytest.mark.skipif(not browser_status()["available"],
                    reason="Playwright/Chromium not installed here — "
                           "degradation path is tested instead")
def test_real_chromium_browse_benign(tmp_path):
    httpd, base = _serve_demo("benign_app")
    try:
        result = browse_url(base + "/", store=TrafficStore(tmp_path / "t.db"),
                            graph_db=tmp_path / "g.db",
                            screenshot=tmp_path / "shot.png")
    finally:
        httpd.shutdown()
    assert result["ok"] and result["engine"] == "playwright-chromium"
    assert result["js_executed"] is True
    assert Path(result["screenshot"]).stat().st_size > 0
    assert [f for f in result["findings"]
            if f["confidence"] == "confirmed"] == []
