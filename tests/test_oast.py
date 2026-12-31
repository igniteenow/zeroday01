"""Phase 2: built-in OAST canary.

Blind SSRF/XXE confirm ONLY on a token-matched callback; no callback
means lead/suspected, never confirmed. Benign fixture stays 0 confirmed.
"""
import importlib.util
import re
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import requests

from zeroday.attack import AttackContext
from zeroday.findings import Evidence, Finding
from zeroday.http_client import HttpClient
from zeroday.livefeed import format_plain
from zeroday.oast import OastServer
from zeroday.probes import probe_ssrf_surface
from zeroday.validation import calibrate

ROOT = Path(__file__).resolve().parent.parent


def _serve_demo(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "demo" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


@pytest.fixture(scope="module")
def vuln():
    httpd, base = _serve_demo("app")
    yield base
    httpd.shutdown()


@pytest.fixture(scope="module")
def benign():
    httpd, base = _serve_demo("benign_app")
    yield base
    httpd.shutdown()


# ------------------------------------------------------------------- canary

def test_token_match_and_mismatch():
    with OastServer() as oast:
        token, url = oast.new_probe(label="ssrf /fetch?url=")
        assert token in url and url.startswith("http://127.0.0.1:")
        assert oast.wait_for(token, timeout=0.2) is None
        # Wrong token: recorded, unmatched, never confirms.
        requests.get(f"{oast.base_url}/oast/not-the-token", timeout=5)
        assert not oast.hit(token)
        assert oast.status()["unmatched_callbacks"] == 1
        # Right token: matched with timestamp + source.
        requests.get(url, timeout=5)
        cb = oast.wait_for(token, timeout=2)
        assert cb is not None and cb.matched
        assert cb.source == "127.0.0.1" and cb.timestamp
        assert cb.label == "ssrf /fetch?url="


def test_tokens_unique_and_unguessable_length():
    with OastServer() as oast:
        tokens = {oast.new_probe()[0] for _ in range(50)}
        assert len(tokens) == 50
        assert all(len(t) >= 20 for t in tokens)


def test_external_base_url_config(monkeypatch):
    monkeypatch.setenv("ZERODAY_OAST_BASE_URL",
                       "https://canary.example.test/")
    with OastServer() as oast:
        _token, url = oast.new_probe()
        assert url.startswith("https://canary.example.test/oast/")
        st = oast.status()
        assert st["mode"] == "external"
        assert st["listen"].startswith("127.0.0.1:")  # still loopback


def test_callback_feed_line():
    line = format_plain({"type": "canary",
                         "text": "🪤 canary callback received — ssrf /fetch"})
    assert "canary callback received" in line


# ---------------------------------------------------------------- blind SSRF

SURFACE = [{"path": "/fetch", "method": "GET", "params": ["url"]}]


def test_blind_ssrf_confirmed_only_on_callback(vuln):
    events = []
    with OastServer(on_callback=lambda cb: events.append(cb)) as oast:
        client = HttpClient(vuln, rate_limit=0)
        findings = probe_ssrf_surface(client, SURFACE, oast=oast)
    confirmed = [f for f in findings if f.confidence == "confirmed"]
    assert len(confirmed) == 1
    assert "OAST canary callback" in confirmed[0].title
    assert "canary callback received" in confirmed[0].evidence.response_body
    assert events and events[0].matched
    calibrate(confirmed[0])
    assert confirmed[0].classification == "confirmed"


def test_blind_ssrf_benign_no_callback_not_confirmed(benign):
    with OastServer() as oast:
        client = HttpClient(benign, rate_limit=0)
        findings = probe_ssrf_surface(client, SURFACE, oast=oast)
        assert oast.status()["matched_callbacks"] == 0
    assert findings  # surface lead is reported honestly
    assert all(f.confidence != "confirmed" for f in findings)
    for f in findings:
        calibrate(f)
        assert f.classification != "confirmed"


def test_gate_blind_differential_is_lead_never_confirmed():
    f = Finding(title="SSRF — internal service reachable: loopback "
                      "(blind differential, unverified)",
                severity="high", category="ssrf",
                endpoint="http://127.0.0.1/fetch", description="d",
                remediation="r", confidence="confirmed",
                evidence=Evidence(method="GET",
                                  url="http://127.0.0.1/fetch?url=x",
                                  status=200, response_body="different"),
                tags=["ssrf", "blind", "blind-differential"])
    calibrate(f)
    assert f.classification == "lead" and f.severity == "medium"


def test_gate_ssrf_confirmed_claim_without_callback_is_lead():
    f = Finding(title="Server-side request forgery (confirmed)",
                severity="critical", category="ssrf",
                endpoint="http://127.0.0.1/fetch", description="d",
                remediation="r", confidence="confirmed",
                evidence=Evidence(method="GET",
                                  url="http://127.0.0.1/fetch?url=x",
                                  status=200, response_body="ok"),
                tags=["ssrf"])
    calibrate(f)
    assert f.classification == "lead"


# ----------------------------------------------------------------- blind XXE

class _BlindXmlHandler(BaseHTTPRequestHandler):
    """Parses external entities (fetches them) but reflects nothing."""

    def do_POST(self):
        body = self.rfile.read(
            int(self.headers.get("Content-Length") or 0)).decode()
        m = re.search(r'SYSTEM "(https?://[^"]+)"', body)
        if m:
            try:
                urllib.request.urlopen(m.group(1), timeout=3).read()
            except Exception:
                pass
        data = b"XML parsed ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def test_blind_xxe_confirmed_on_callback():
    from zeroday.attacks.injection import XXE
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _BlindXmlHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        with OastServer() as oast:
            ctx = AttackContext(
                client=HttpClient(base, rate_limit=0),
                surface=[{"path": "/xml", "method": "POST", "params": []}],
                endpoints=["/xml"], info={}, target=base, oast=oast)
            findings = XXE.run(ctx)
    finally:
        httpd.shutdown()
    confirmed = [f for f in findings if f.confidence == "confirmed"]
    assert confirmed and all("blind external entity" in f.title
                             for f in confirmed)
    assert "OAST canary callback" in confirmed[0].title
    calibrate(confirmed[0])
    assert confirmed[0].classification == "confirmed"


def test_blind_xxe_benign_no_callback_no_finding(benign):
    from zeroday.attacks.injection import XXE
    with OastServer() as oast:
        ctx = AttackContext(
            client=HttpClient(benign, rate_limit=0),
            surface=[{"path": "/xml", "method": "POST", "params": []}],
            endpoints=["/xml"], info={}, target=benign, oast=oast)
        findings = XXE.run(ctx)
        assert oast.status()["matched_callbacks"] == 0
    assert all(f.confidence != "confirmed" for f in findings)


# ------------------------------------------------------------------ CLI/chat

def test_cli_oast_status(capsys):
    from zeroday.cli import main
    assert main(["oast", "status"]) == 0
    assert "canary" in capsys.readouterr().out


def test_chat_canary_status():
    from zeroday.agent_chat import AgentChat, parse_intent
    assert parse_intent("canary status").name == "canary_status"
    chat = AgentChat(session_dir=False)
    result = chat.handle("canary status")
    assert result.intent == "canary_status" and "canary" in result.text
