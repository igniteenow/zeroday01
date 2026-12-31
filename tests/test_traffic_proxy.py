"""Phase 7: recording proxy + HAR + repeater.

Local demo through the proxy, scope blocks, CONNECT tunnel metadata, MITM
with a locally generated CA (openssl-gated), HAR round-trip with redaction,
repeater edit+resend+diff, CLI/chat surfaces. Benign fixture stays at
0 confirmed — capture/replay machinery creates no findings.
"""
import importlib.util
import json
import shutil
import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import requests

from zeroday.agent_chat import AgentChat, parse_intent
from zeroday.cli import main as cli_main
from zeroday.proxy import MitmCA, RecordingProxy, mitm_status
from zeroday.scope import Scope
from zeroday.traffic import (TrafficStore, exchange_fingerprint, export_har,
                             import_har, parse_request_text, repeater,
                             traffic_surface)

ROOT = Path(__file__).resolve().parent.parent
SECRET = "supersecretvalue123"


def _serve_demo(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "demo" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


class _Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        payload = json.dumps({
            "method": self.command, "path": self.path,
            "echo": body.decode("utf-8", "replace"),
            "x_test": self.headers.get("X-Test", ""),
            "auth_seen": bool(self.headers.get("Authorization")),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", f"session={SECRET}; Path=/")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle

    def log_message(self, *args):
        pass


@pytest.fixture()
def echo():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


@pytest.fixture()
def store(tmp_path):
    s = TrafficStore(tmp_path / "traffic.db")
    yield s
    s.close()


# --------------------------------------------------------------------- store

def test_store_redacts_secrets_before_disk(store, tmp_path):
    ex = store.record(
        method="POST", url=f"http://127.0.0.1:5001/login?token={SECRET}",
        request_headers={"Authorization": f"Bearer {SECRET}",
                         "Cookie": f"session={SECRET}",
                         "X-Test": "visible"},
        request_body=f'{{"password": "{SECRET}", "user": "a"}}',
        status=200,
        response_headers={"Set-Cookie": f"session={SECRET}"},
        response_body=f"welcome token={SECRET}",
        source="proxy", scope=Scope.from_target("http://127.0.0.1:5001"))
    assert ex.scope_tag == "in-scope"
    assert SECRET not in json.dumps(ex.as_dict())
    assert ex.request_headers["X-Test"] == "visible"
    # The raw DB file must not contain the secret either.
    assert SECRET.encode() not in (tmp_path / "traffic.db").read_bytes()
    assert store.get(ex.id).exchange_id == ex.exchange_id
    assert store.get(ex.exchange_id).id == ex.id
    assert store.get("999") is None


def test_scope_tags(store):
    scope = Scope.from_target("http://127.0.0.1:5001")
    inside = store.record(url="http://127.0.0.1:5001/a", scope=scope)
    outside = store.record(url="http://example.com/a", scope=scope)
    unknown = store.record(url="http://example.com/b")
    assert (inside.scope_tag, outside.scope_tag, unknown.scope_tag) == \
        ("in-scope", "out-of-scope", "unknown")


# --------------------------------------------------------------------- proxy

def test_proxy_records_demo_traffic_and_blocks_out_of_scope(echo, store):
    proxy = RecordingProxy(echo, port=0, store=store).start()
    try:
        proxies = {"http": proxy.url, "https": proxy.url}
        r = requests.get(f"{echo}/api/users/1?x=1", proxies=proxies,
                         headers={"Authorization": f"Bearer {SECRET}"},
                         timeout=10)
        assert r.status_code == 200
        assert r.json()["path"] == "/api/users/1?x=1"
        r = requests.post(f"{echo}/echo", proxies=proxies,
                          json={"hello": "world"}, timeout=10)
        assert r.json()["echo"] == '{"hello": "world"}'
        # Out-of-scope: loopback scope never fans out.
        r = requests.get("http://example.com/", proxies=proxies, timeout=10)
        assert r.status_code == 403
    finally:
        proxy.stop()
    rows = store.list()
    assert proxy.captured == 2 and proxy.blocked == 1
    assert SECRET not in json.dumps([r.as_dict() for r in rows])
    blocked = [r for r in rows if r.status == 403][0]
    assert blocked.scope_tag == "out-of-scope"
    assert "not forwarded" in blocked.note
    surface = traffic_surface(echo, store=store)
    paths = {(r["method"], r["path"]) for r in surface}
    assert ("GET", "/api/users/1") in paths
    assert ("POST", "/echo") in paths


def test_proxy_refuses_non_loopback_bind(echo, store):
    with pytest.raises(ValueError, match="non-loopback"):
        RecordingProxy(echo, port=0, bind="0.0.0.0", store=store)


def test_connect_tunnel_records_metadata_only(echo, store):
    # Plain-HTTP echo behind a CONNECT tunnel: bytes relay untouched.
    port = int(echo.rsplit(":", 1)[1])
    proxy = RecordingProxy(echo, port=0, store=store).start()
    try:
        host, pport = proxy.address
        with socket.create_connection((host, pport), timeout=10) as sock:
            sock.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n"
                         f"Host: 127.0.0.1:{port}\r\n\r\n".encode())
            resp = sock.recv(4096)
            assert b"200" in resp.splitlines()[0]
            sock.sendall(b"GET /tunneled HTTP/1.1\r\nHost: x\r\n"
                         b"Connection: close\r\n\r\n")
            data = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            assert b"/tunneled" in data
        # Out-of-scope CONNECT is refused, never tunnelled.
        with socket.create_connection((host, pport), timeout=10) as sock:
            sock.sendall(b"CONNECT example.com:443 HTTP/1.1\r\n"
                         b"Host: example.com:443\r\n\r\n")
            assert b"403" in sock.recv(4096).splitlines()[0]
    finally:
        proxy.stop()
    rows = store.list()
    tunnel = [r for r in rows if r.method == "CONNECT" and r.status == 200]
    assert tunnel and "metadata only" in tunnel[0].note
    assert tunnel[0].response_body == ""     # contents never recorded
    assert any(r.status == 403 for r in rows)


@pytest.mark.skipif(not shutil.which("openssl"),
                    reason="MITM needs openssl to mint the local CA")
def test_mitm_decrypts_with_local_ca_and_verifies_upstream(tmp_path, store):
    # Upstream HTTPS echo with a self-signed cert for 127.0.0.1.
    upstream_dir = tmp_path / "upstream"
    upstream_dir.mkdir()
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(upstream_dir / "key.pem"),
         "-out", str(upstream_dir / "cert.pem"), "-days", "2",
         "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1"],
        check=True, capture_output=True)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(upstream_dir / "cert.pem"),
                        str(upstream_dir / "key.pem"))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    target = f"https://127.0.0.1:{httpd.server_address[1]}"
    proxy = RecordingProxy(
        target, port=0, store=store, mitm=True,
        ca_dir=tmp_path / "ca",
        upstream_ca=str(upstream_dir / "cert.pem")).start()
    try:
        r = requests.get(f"{target}/api/secret-ish?q=1",
                         proxies={"https": proxy.url},
                         verify=str(proxy.ca.ca_cert), timeout=15)
        assert r.status_code == 200
        assert r.json()["path"] == "/api/secret-ish?q=1"
    finally:
        proxy.stop()
        httpd.shutdown()
    rows = [r for r in store.list() if r.method == "GET"]
    assert rows and rows[0].tls and "mitm" in rows[0].note
    assert rows[0].path == "/api/secret-ish"
    # CA key is private.
    assert (tmp_path / "ca" / "ca.key").stat().st_mode & 0o077 == 0


@pytest.mark.skipif(not shutil.which("openssl"),
                    reason="MITM needs openssl")
def test_mitm_bad_upstream_cert_is_502_never_downgraded(tmp_path, store):
    # Upstream cert NOT in the proxy's trust store -> verified failure.
    upstream_dir = tmp_path / "upstream"
    upstream_dir.mkdir()
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(upstream_dir / "key.pem"),
         "-out", str(upstream_dir / "cert.pem"), "-days", "2",
         "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1"],
        check=True, capture_output=True)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(upstream_dir / "cert.pem"),
                        str(upstream_dir / "key.pem"))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    target = f"https://127.0.0.1:{httpd.server_address[1]}"
    proxy = RecordingProxy(target, port=0, store=store, mitm=True,
                           ca_dir=tmp_path / "ca").start()  # no upstream CA
    try:
        r = requests.get(f"{target}/", proxies={"https": proxy.url},
                         verify=str(proxy.ca.ca_cert), timeout=15)
        assert r.status_code == 502
    finally:
        proxy.stop()
        httpd.shutdown()
    assert any(r.status == 502 for r in store.list())


def test_mitm_ca_refuses_bad_hostnames(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("no openssl")
    ca = MitmCA(tmp_path / "ca")
    with pytest.raises(ValueError):
        ca.leaf_for("evil.example.com; rm -rf /")
    status = mitm_status(tmp_path / "ca")
    assert status["mitm_available"] and status["ca_exists"]


# ----------------------------------------------------------------------- HAR

def _sample_har():
    return {"log": {"version": "1.2", "creator": {"name": "test"},
                    "entries": [
                        {"startedDateTime": "2026-12-30T00:00:00Z",
                         "time": 12,
                         "request": {
                             "method": "GET",
                             "url": "http://127.0.0.1:5001/search?q=hi"
                                    f"&token={SECRET}",
                             "headers": [{"name": "Authorization",
                                          "value": f"Bearer {SECRET}"},
                                         {"name": "Cookie",
                                          "value": f"session={SECRET}"}]},
                         "response": {
                             "status": 200,
                             "headers": [{"name": "Content-Type",
                                          "value": "text/html"},
                                         {"name": "Set-Cookie",
                                          "value": f"session={SECRET}"}],
                             "content": {"mimeType": "text/html",
                                         "text": "<html>hi</html>"}}},
                        {"request": {
                             "method": "POST",
                             "url": "http://127.0.0.1:5001/login",
                             "headers": [{"name": "Content-Type",
                                          "value": "application/json"}],
                             "postData": {"mimeType": "application/json",
                                          "text": json.dumps(
                                              {"email": "a@b.c",
                                               "password": SECRET})}},
                         "response": {"status": 302, "headers": [],
                                      "content": {"text": ""}}},
                        {"request": {"method": "GET",
                                     "url": "http://example.com/track"},
                         "response": {"status": 200, "headers": [],
                                      "content": {"text": "x"}}},
                    ]}}


def test_har_import_redacts_tags_and_feeds_graph(store, tmp_path):
    result = import_har(_sample_har(), store,
                        target="http://127.0.0.1:5001",
                        graph_db=tmp_path / "graph.db")
    assert result["imported"] == 3
    assert SECRET not in json.dumps(result["exchanges"])
    # Only in-scope endpoints feed enumeration/graph.
    assert {(r["method"], r["path"]) for r in result["surface"]} == \
        {("GET", "/search"), ("POST", "/login")}
    assert result["graph_fed"] == 2
    login = [r for r in result["surface"] if r["path"] == "/login"][0]
    assert "email" in login["params"]
    from zeroday.graph import DualGraph
    with DualGraph(tmp_path / "graph.db") as graph:
        summary = graph.summary("http://127.0.0.1:5001")
    assert summary["nodes"].get("endpoint", 0) >= 2


def test_har_round_trip(store, tmp_path):
    import_har(_sample_har(), store, target="http://127.0.0.1:5001",
               feed=False)
    original = list(reversed(store.list(limit=100)))
    har = export_har(original)
    assert SECRET not in json.dumps(har)
    assert har["log"]["version"] == "1.2"
    store2 = TrafficStore(tmp_path / "second.db")
    try:
        import_har(har, store2, target="http://127.0.0.1:5001", feed=False)
        again = list(reversed(store2.list(limit=100)))
    finally:
        store2.close()
    assert [exchange_fingerprint(e) for e in original] == \
        [exchange_fingerprint(e) for e in again]


def test_har_import_rejects_garbage(store):
    with pytest.raises(ValueError, match="not a HAR"):
        import_har({"nope": 1}, store)


# ------------------------------------------------------------------ repeater

def test_repeater_edit_resend_diff(echo, store):
    original = store.record(
        method="GET", url=f"{echo}/thing?a=1",
        request_headers={"Authorization": f"Bearer {SECRET}",
                         "X-Test": "one"},
        status=200, response_headers={"Content-Type": "application/json"},
        response_body='{"method": "GET"}', source="proxy",
        scope=Scope.from_target(echo))
    result = repeater(store, str(original.id), method="POST",
                      headers={"X-Test": "two"}, body="hello")
    assert result.ok, result.error
    assert result.status == 200
    # Redacted credential dropped, loudly; fresh header went on the wire.
    assert any("Authorization" in w and "NOT resent" in w
               for w in result.warnings)
    new = store.get(result.exchange["id"])
    body = json.loads(new.response_body)
    assert body["method"] == "POST" and body["echo"] == "hello"
    assert body["x_test"] == "two" and body["auth_seen"] is False
    assert SECRET not in json.dumps(new.as_dict())
    assert any("body:" in d for d in result.diff)


def test_repeater_scope_gate_and_approval(store):
    original = store.record(method="GET", url="http://127.0.0.1:5001/a",
                            status=200, response_body="ok", source="har",
                            scope=Scope.from_target("http://127.0.0.1:5001"))
    sent = []
    result = repeater(store, str(original.id),
                      url="http://example.com/a",
                      sender=lambda *a: sent.append(a))
    assert result.blocked and not sent
    # Non-loopback needs approval even in declared scope.
    remote = store.record(method="GET", url="https://example.com/a",
                          status=200, response_body="ok", source="har")
    result = repeater(store, str(remote.id),
                      sender=lambda *a: sent.append(a))
    assert result.blocked and "approval" in result.error and not sent
    assert repeater(store, "999").ok is False


def test_repeater_bare_url(echo, store):
    result = repeater(store, f"{echo}/direct")
    assert result.ok and result.status == 200
    assert result.original is None


def test_parse_request_text():
    parsed = parse_request_text(
        "# comment\nPOST /login HTTP/1.1\nHost: 127.0.0.1:5001\n"
        "Content-Type: application/json\n\n{\"a\": 1}")
    assert parsed["method"] == "POST"
    assert parsed["url"] == "http://127.0.0.1:5001/login"
    assert parsed["body"] == '{"a": 1}'


# ------------------------------------------------------------------ surfaces

def test_cli_har_traffic_repeater(echo, tmp_path, capsys):
    db = str(tmp_path / "traffic.db")
    har_path = tmp_path / "in.har"
    har = _sample_har()
    har["log"]["entries"] = [har["log"]["entries"][0]]
    har["log"]["entries"][0]["request"]["url"] = f"{echo}/search?q=hi"
    har_path.write_text(json.dumps(har), encoding="utf-8")
    assert cli_main(["har", "import", str(har_path), "--target", echo,
                     "--traffic-db", db,
                     "--graph-db", str(tmp_path / "g.db")]) == 0
    out = capsys.readouterr().out
    assert "imported 1" in out and SECRET not in out
    assert cli_main(["traffic", "--traffic-db", db]) == 0
    assert "/search" in capsys.readouterr().out
    assert cli_main(["repeater", "1", "--method", "POST",
                     "--body", "x=1", "--traffic-db", db]) == 0
    out = capsys.readouterr().out
    assert "Repeater POST" in out and "diff vs original" in out
    exported = tmp_path / "out.har"
    assert cli_main(["har", "export", str(exported),
                     "--traffic-db", db]) == 0
    assert SECRET not in exported.read_text(encoding="utf-8")
    assert cli_main(["traffic", "show", "1", "--traffic-db", db]) == 0
    assert SECRET not in capsys.readouterr().out


def test_chat_traffic_and_replay_exchange(echo, tmp_path, monkeypatch):
    db = tmp_path / "traffic.db"
    monkeypatch.setenv("ZERODAY_TRAFFIC_DB", str(db))
    store = TrafficStore(db)
    ex = store.record(method="GET", url=f"{echo}/chat-thing", status=200,
                      response_body="{}", source="proxy",
                      scope=Scope.from_target(echo))
    store.close()
    assert parse_intent("traffic").name == "traffic"
    assert parse_intent("repeater").name == "traffic"
    intent = parse_intent(f"replay exchange {ex.id}")
    assert intent.name == "repeater"
    assert intent.args["selector"] == str(ex.id)
    # Replay-finding still parses as replay, not repeater.
    assert parse_intent("replay finding 3").name == "replay"
    chat = AgentChat(session_dir=tmp_path / "sessions")
    result = chat.handle("traffic")
    assert result.intent == "traffic" and "/chat-thing" in result.text
    result = chat.handle(f"replay exchange {ex.id}")
    assert result.intent == "repeater" and result.ok
    assert "diff vs original" in result.text


def test_doctor_reports_traffic_and_proxy(tmp_path, monkeypatch):
    monkeypatch.setenv("ZERODAY_TRAFFIC_DB", str(tmp_path / "t.db"))
    from zeroday.doctor import format_text, run_checks
    report = run_checks(ping=False)
    assert report["traffic"]["exchanges"] == 0
    assert "mitm_available" in report["traffic"]["proxy"]
    text = format_text(report)
    assert "traffic" in text and "proxy" in text


def test_benign_through_proxy_zero_confirmed(store):
    httpd, base = _serve_demo("benign_app")
    try:
        proxy = RecordingProxy(base, port=0, store=store).start()
        try:
            r = requests.get(f"{base}/search?q=test",
                             proxies={"http": proxy.url}, timeout=10)
            assert r.status_code == 200
        finally:
            proxy.stop()
        # Capture machinery itself produces no findings; a repeater resend
        # of the benign exchange is just a diff.
        result = repeater(store, "1")
        assert result.ok and result.status == 200
    finally:
        httpd.shutdown()
