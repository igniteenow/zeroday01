"""Lose #18 MITM maturity: live intercept rules, hash-addressed evidence
blobs (dedupe/verify/offline/optimistic lock/retention), WebSocket
capture, MITM HTTPS rules. Loopback only."""
import base64
import hashlib
import json
import os
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from zeroday.proxy import (RecordingProxy, WebSocketFrameParser,
                           parse_intercept_rules)
from zeroday.traffic import (EvidenceTamperError, OptimisticLockError,
                             TrafficStore, export_evidence_manifest,
                             verify_blob_bytes, verify_blob_file,
                             verify_evidence_offline)

SECRET = "supersecretvalue123"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


# ------------------------------------------------------------------ fixtures

class _Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits = []

    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        type(self).hits.append((self.command, self.path))
        payload = json.dumps({
            "method": self.command, "path": self.path,
            "echo": body.decode("utf-8", "replace"),
            "x_added": self.headers.get("X-Added", ""),
            "x_remove": self.headers.get("X-Remove", ""),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Original", "1")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle

    def log_message(self, *args):
        pass


@pytest.fixture()
def echo():
    _Echo.hits = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


@pytest.fixture()
def store(tmp_path):
    s = TrafficStore(tmp_path / "traffic.db")
    yield s
    s.close()


def _proxy(echo, store, **kw):
    return RecordingProxy(echo, port=0, store=store, **kw).start()


# ------------------------------------------------------------- intercept rules

def test_modify_request_and_response(echo, store):
    proxy = _proxy(echo, store, intercept_rules=[{
        "id": "mod",
        "match": {"host": "127.0.0.1", "path": "/api/", "method": "POST",
                  "headers": {"X-Mode": "^test$"}},
        "modify_request": {"headers": {"X-Added": "yes"},
                           "remove_headers": ["X-Remove"],
                           "replace": [["hello", "HELLO"]]},
        "modify_response": {"status": 201,
                            "headers": {"X-Resp": "added"},
                            "remove_headers": ["X-Original"],
                            "replace": [["HELLO", "bye"]]},
    }])
    try:
        px = {"http": proxy.url}
        r = requests.post(f"{echo}/api/x", proxies=px, data="hello",
                          headers={"X-Mode": "test", "X-Remove": "gone"},
                          timeout=10)
        assert r.status_code == 201
        assert r.headers["X-Resp"] == "added"
        assert "X-Original" not in r.headers
        body = r.json()
        assert body["echo"] == "bye"          # req HELLO, resp -> bye
        assert body["x_added"] == "yes" and body["x_remove"] == ""
        # Header match fails -> forwarded untouched.
        r = requests.post(f"{echo}/api/x", proxies=px, data="hello",
                          timeout=10)
        assert r.status_code == 200 and r.json()["echo"] == "hello"
        # Method match fails -> untouched.
        r = requests.get(f"{echo}/api/x", proxies=px,
                         headers={"X-Mode": "test"}, timeout=10)
        assert r.status_code == 200
    finally:
        proxy.stop()
    notes = [ex.note for ex in store.list()]
    assert any("intercept:mod" in n for n in notes)
    assert proxy.intercepted == 1


def test_drop_close_and_drop_status(echo, store):
    proxy = _proxy(echo, store, intercept_rules=[
        {"id": "hard-drop", "match": {"path": "/drop"}, "action": "drop"},
        {"id": "soft-drop", "match": {"path": "/teapot"},
         "action": "drop", "drop_status": 418, "drop_body": "nope"},
    ])
    try:
        px = {"http": proxy.url}
        with pytest.raises(requests.exceptions.RequestException):
            requests.get(f"{echo}/drop", proxies=px, timeout=10)
        r = requests.get(f"{echo}/teapot", proxies=px, timeout=10)
        assert r.status_code == 418 and r.text == "nope"
        r = requests.get(f"{echo}/fine", proxies=px, timeout=10)
        assert r.status_code == 200
    finally:
        proxy.stop()
    assert _Echo.hits == [("GET", "/fine")]     # dropped never forwarded
    assert proxy.dropped_by_rule == 2
    dropped = [ex for ex in store.list()
               if ex.note.startswith("intercept-drop")]
    assert len(dropped) == 2
    assert {ex.status for ex in dropped} == {None, 418}


def test_forward_rule_short_circuits_and_live_api(echo, store):
    proxy = _proxy(echo, store, intercept_rules=[
        {"id": "allow", "match": {"path": "/api/"}, "action": "forward"},
        {"id": "mod", "match": {"path": "/api/"},
         "modify_response": {"status": 299}},
    ])
    try:
        px = {"http": proxy.url}
        r = requests.get(f"{echo}/api/x", proxies=px, timeout=10)
        assert r.status_code == 200            # forward stopped evaluation
        assert proxy.remove_intercept_rule("allow") is True
        r = requests.get(f"{echo}/api/x", proxies=px, timeout=10)
        assert r.status_code == 299            # live change, no restart
        proxy.add_intercept_rule(
            {"id": "block", "match": {"path": "/api/y"}, "action": "drop",
             "drop_status": 403})
        assert requests.get(f"{echo}/api/y", proxies=px,
                            timeout=10).status_code == 403
        proxy.clear_intercept_rules()
        assert requests.get(f"{echo}/api/x", proxies=px,
                            timeout=10).status_code == 200
        assert [r["id"] for r in proxy.list_intercept_rules()] == []
    finally:
        proxy.stop()


def test_delay_rule(echo, store):
    proxy = _proxy(echo, store, intercept_rules=[
        {"id": "slow", "match": {"path": "/slow"}, "action": "modify",
         "delay_ms": 250}])
    try:
        t0 = time.monotonic()
        r = requests.get(f"{echo}/slow", proxies={"http": proxy.url},
                         timeout=10)
        assert r.status_code == 200
        assert time.monotonic() - t0 >= 0.25
    finally:
        proxy.stop()


def test_rules_cannot_widen_scope(echo, store):
    proxy = _proxy(echo, store, intercept_rules=[
        {"id": "evil", "match": {"host": "example.com"},
         "action": "forward"}])
    try:
        r = requests.get("http://example.com/",
                         proxies={"http": proxy.url}, timeout=10)
        assert r.status_code == 403            # scope gate runs first
    finally:
        proxy.stop()
    assert proxy.blocked == 1


def test_rule_validation_is_atomic(echo, store):
    proxy = _proxy(echo, store, intercept_rules=[
        {"id": "good", "match": {"path": "/x"}, "action": "forward"}])
    try:
        for bad in (
                [{"id": "a", "bogus": 1}],
                [{"id": "a", "modify_request":
                  {"headers": {"X-A": "v\r\nInjected: 1"}}}],
                [{"id": "a", "match": {"headers": {"X-A": "([bad"}}}],
                [{"id": "a"}, {"id": "a"}],
                [{"id": "a", "delay_ms": 999999}],
                [{"id": "a", "action": "explode"}],
                "not json {",
        ):
            with pytest.raises((ValueError, json.JSONDecodeError)):
                proxy.set_intercept_rules(bad)
            assert [r["id"] for r in proxy.list_intercept_rules()] == ["good"]
    finally:
        proxy.stop()
    with pytest.raises(ValueError):
        parse_intercept_rules([{"modify_response": {"status": 101}}])


def test_live_rules_file_reload(echo, store, tmp_path):
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(json.dumps({"rules": []}), encoding="utf-8")
    proxy = _proxy(echo, store, intercept_rules_file=rules_file)
    try:
        px = {"http": proxy.url}
        assert requests.get(f"{echo}/api/x", proxies=px,
                            timeout=10).status_code == 200
        rules_file.write_text(json.dumps({"rules": [
            {"id": "live", "match": {"path": "/api/"},
             "modify_response": {"status": 202}}]}), encoding="utf-8")
        future = time.time() + 5
        os.utime(rules_file, (future, future))
        assert requests.get(f"{echo}/api/x", proxies=px,
                            timeout=10).status_code == 202
        # Bad edit keeps the last good set and is reported, not silent.
        rules_file.write_text("{broken", encoding="utf-8")
        os.utime(rules_file, (future + 5, future + 5))
        assert requests.get(f"{echo}/api/x", proxies=px,
                            timeout=10).status_code == 202
        assert "reload failed" in proxy.status()["last_rule_error"]
    finally:
        proxy.stop()


@pytest.mark.skipif(not shutil.which("openssl"), reason="MITM needs openssl")
def test_mitm_https_intercept_rules(tmp_path, store):
    upstream_dir = tmp_path / "upstream"
    upstream_dir.mkdir()
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(upstream_dir / "key.pem"),
         "-out", str(upstream_dir / "cert.pem"), "-days", "2",
         "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1"],
        check=True, capture_output=True)
    _Echo.hits = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(upstream_dir / "cert.pem"),
                        str(upstream_dir / "key.pem"))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    target = f"https://127.0.0.1:{httpd.server_address[1]}"
    proxy = RecordingProxy(
        target, port=0, store=store, mitm=True, ca_dir=tmp_path / "ca",
        upstream_ca=str(upstream_dir / "cert.pem"),
        intercept_rules=[
            {"id": "tls-mod", "match": {"scheme": "https", "path": "/api/"},
             "modify_request": {"headers": {"X-Added": "via-mitm"}},
             "modify_response": {"status": 203}},
            {"id": "tls-drop", "match": {"path": "/gone"},
             "action": "drop", "drop_status": 410},
        ]).start()
    try:
        px = {"https": proxy.url}
        verify = str(proxy.ca.ca_cert)
        r = requests.get(f"{target}/api/x", proxies=px, verify=verify,
                         timeout=15)
        assert r.status_code == 203
        assert r.json()["x_added"] == "via-mitm"
        r = requests.get(f"{target}/gone", proxies=px, verify=verify,
                         timeout=15)
        assert r.status_code == 410
    finally:
        proxy.stop()
        httpd.shutdown()
    assert _Echo.hits == [("GET", "/api/x")]
    assert any("mitm" in ex.note and "intercept:tls-mod" in ex.note
               for ex in store.list())


# ------------------------------------------------------------ evidence blobs

def _record(store, body="hi", **kw):
    return store.record(method="GET", url="http://127.0.0.1:5001/x",
                        status=200, response_body=body, **kw)


def test_blob_dedupe_and_verify(store, tmp_path):
    a, b = _record(store), _record(store)
    assert a.evidence_sha256 and a.evidence_sha256 == b.evidence_sha256
    assert store.blobs.stats()["blobs"] == 1        # deduped
    blob_path = store.blobs.path_for(a.evidence_sha256)
    assert blob_path.stat().st_mode & 0o222 == 0    # immutable (0444)
    assert verify_blob_file(blob_path)["ok"]
    assert verify_blob_bytes(store.blobs.get(a.evidence_sha256),
                             a.evidence_sha256)
    report = verify_evidence_offline(tmp_path / "traffic.db")
    assert report["ok"] and report["checked"] == 2
    assert report["verified"] == 2 and report["deduped_blobs"] == 1
    manifest = export_evidence_manifest(store)
    assert verify_evidence_offline(tmp_path / "traffic.db",
                                   manifest=manifest)["ok"]
    manifest["exchanges"][0]["evidence_sha256"] = "0" * 64
    bad = verify_evidence_offline(tmp_path / "traffic.db",
                                  manifest=manifest)
    assert not bad["ok"] and bad["mismatched"]


def test_blob_tamper_detected_never_healed(store, tmp_path):
    ex = _record(store)
    blob_path = store.blobs.path_for(ex.evidence_sha256)
    os.chmod(blob_path, 0o644)
    blob_path.write_bytes(b"tampered evidence")
    report = verify_evidence_offline(tmp_path / "traffic.db")
    assert not report["ok"] and report["tampered"] == [ex.exchange_id]
    with pytest.raises(EvidenceTamperError):
        store.blobs.get(ex.evidence_sha256)
    # Re-recording identical content refuses to overwrite the bad blob.
    with pytest.raises(EvidenceTamperError):
        _record(store)
    assert blob_path.read_bytes() == b"tampered evidence"


def test_db_row_tamper_detected(store, tmp_path):
    ex = _record(store)
    conn = sqlite3.connect(str(tmp_path / "traffic.db"))
    conn.execute("UPDATE exchanges SET response_body='forged' WHERE id=?",
                 (ex.id,))
    conn.commit()
    conn.close()
    report = verify_evidence_offline(tmp_path / "traffic.db")
    assert not report["ok"] and report["mismatched"] == [ex.exchange_id]
    assert store.verify_evidence(ex.id)["ok"] is False


def test_optimistic_lock_annotation(store):
    ex = _record(store)
    updated = store.update_exchange(ex.id, expected_version=1,
                                    note="reviewed")
    assert updated.version == 2 and updated.note == "reviewed"
    assert updated.evidence_sha256 != ex.evidence_sha256
    with pytest.raises(OptimisticLockError):
        store.update_exchange(ex.id, expected_version=1, note="stale write")
    assert store.get(ex.id).note == "reviewed"
    assert store.verify_evidence()["ok"]


def test_retention_sweep_count_age_and_orphans(store):
    old = _record(store, body="old", ts=time.time() - 10 * 86400)
    _record(store, body="mid")
    _record(store, body="new")
    orphan = store.blobs.put(b"unreferenced")
    dry = store.retention_sweep(max_age_days=1, dry_run=True)
    assert dry["deleted_exchanges"] == 1 and dry["dry_run"]
    assert store.count() == 3                       # dry run deleted none
    result = store.retention_sweep(max_age_days=1)
    assert result["deleted_ids"] == [old.id]
    assert result["deleted_blobs"] == 2             # old blob + orphan
    assert not store.blobs.exists(orphan)
    result = store.retention_sweep(max_exchanges=1)
    assert result["kept_exchanges"] == 1 and store.count() == 1
    assert store.verify_evidence()["ok"]
    assert store.blobs.stats()["blobs"] == 1


def test_evidence_redacted_before_blob(store):
    ex = store.record(
        method="POST", url=f"http://127.0.0.1:5001/login?token={SECRET}",
        request_headers={"Authorization": f"Bearer {SECRET}"},
        request_body=f'{{"password": "{SECRET}"}}', status=200,
        response_body=f"token={SECRET}")
    blob = store.blobs.get(ex.evidence_sha256)
    assert SECRET.encode() not in blob


# ------------------------------------------------------------------ websocket

def _recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def _read_frame(sock):
    head = _recv_exact(sock, 2)
    opcode, masked, length = head[0] & 0x0F, head[1] & 0x80, head[1] & 0x7F
    if length == 126:
        length = struct.unpack(">H", _recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack(">Q", _recv_exact(sock, 8))[0]
    mask = _recv_exact(sock, 4) if masked else b""
    payload = _recv_exact(sock, length) if length else b""
    if masked:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, payload


def _send_frame(sock, opcode, payload, mask=False, fin=True):
    length = len(payload)
    head = bytes([(0x80 if fin else 0) | opcode])
    flag = 0x80 if mask else 0
    if length < 126:
        head += bytes([flag | length])
    elif length < 65536:
        head += bytes([flag | 126]) + struct.pack(">H", length)
    else:
        head += bytes([flag | 127]) + struct.pack(">Q", length)
    if mask:
        key = b"\x01\x02\x03\x04"
        head += key
        payload = bytes(b ^ key[i % 4] for i, b in enumerate(payload))
    sock.sendall(head + payload)


class _WsEchoServer:
    """Raw loopback WebSocket echo (optionally TLS) for proxy tests."""

    def __init__(self, tls_context=None):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.tls_context = tls_context
        self.handshakes = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _handle(self, conn):
        try:
            if self.tls_context:
                conn = self.tls_context.wrap_socket(conn, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            self.handshakes.append(data.splitlines()[0].decode())
            key = [line.split(":", 1)[1].strip()
                   for line in data.decode().splitlines()
                   if line.lower().startswith("sec-websocket-key")][0]
            accept = base64.b64encode(
                hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            conn.sendall(
                ("HTTP/1.1 101 Switching Protocols\r\n"
                 "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                 f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())
            while True:
                opcode, payload = _read_frame(conn)
                if opcode == 8:
                    _send_frame(conn, 8, b"")
                    break
                if opcode == 9:
                    _send_frame(conn, 10, payload)
                else:
                    _send_frame(conn, 1, b"echo:" + payload)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def close(self):
        self.sock.close()


def _ws_handshake(sock, target):
    key = base64.b64encode(b"0123456789abcdef").decode()
    sock.sendall(
        (f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
         "Upgrade: websocket\r\nConnection: Upgrade\r\n"
         f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
         "\r\n").encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def test_websocket_capture_plain_http(store):
    server = _WsEchoServer()
    base = f"http://127.0.0.1:{server.port}"
    proxy = _proxy(base, store)
    try:
        host, pport = proxy.address
        with socket.create_connection((host, pport), timeout=10) as sock:
            resp = _ws_handshake(sock, f"{base}/ws?x=1")
            assert b"101" in resp.splitlines()[0]
            _send_frame(sock, 1, f"hello token={SECRET}".encode(),
                        mask=True)
            opcode, payload = _read_frame(sock)
            assert opcode == 1 and payload.startswith(b"echo:hello")
            _send_frame(sock, 9, b"pingdata", mask=True)
            assert _read_frame(sock) == (10, b"pingdata")
            _send_frame(sock, 8, b"", mask=True)
            assert _read_frame(sock)[0] == 8
        time.sleep(0.3)
    finally:
        proxy.stop()
        server.close()
    rows = [ex for ex in store.list() if ex.status == 101]
    assert rows and "websocket upgrade" in rows[0].note
    frames = store.websocket_frames(rows[0].id)
    assert [(f["direction"], f["opcode_name"]) for f in frames] == [
        ("client->server", "text"), ("server->client", "text"),
        ("client->server", "ping"), ("server->client", "pong"),
        ("client->server", "close"), ("server->client", "close")]
    assert frames[0]["masked"] and not frames[1]["masked"]
    assert frames[0]["payload_sha256"] == hashlib.sha256(
        f"hello token={SECRET}".encode()).hexdigest()
    assert SECRET not in frames[0]["payload_preview"]   # preview redacted
    assert proxy.websocket_sessions == 1
    assert proxy.websocket_frames == 6


def test_websocket_drop_rule_never_reaches_upstream(store):
    server = _WsEchoServer()
    base = f"http://127.0.0.1:{server.port}"
    proxy = _proxy(base, store, intercept_rules=[
        {"id": "no-ws", "match": {"path": "/ws"}, "action": "drop",
         "drop_status": 403}])
    try:
        host, pport = proxy.address
        with socket.create_connection((host, pport), timeout=10) as sock:
            resp = _ws_handshake(sock, f"{base}/ws")
            assert b"403" in resp.splitlines()[0]
    finally:
        proxy.stop()
        server.close()
    assert server.handshakes == []


@pytest.mark.skipif(not shutil.which("openssl"), reason="MITM needs openssl")
def test_websocket_capture_mitm_https(tmp_path, store):
    upstream_dir = tmp_path / "upstream"
    upstream_dir.mkdir()
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(upstream_dir / "key.pem"),
         "-out", str(upstream_dir / "cert.pem"), "-days", "2",
         "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1"],
        check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(upstream_dir / "cert.pem"),
                        str(upstream_dir / "key.pem"))
    server = _WsEchoServer(tls_context=ctx)
    target = f"https://127.0.0.1:{server.port}"
    proxy = RecordingProxy(
        target, port=0, store=store, mitm=True, ca_dir=tmp_path / "ca",
        upstream_ca=str(upstream_dir / "cert.pem")).start()
    try:
        host, pport = proxy.address
        raw = socket.create_connection((host, pport), timeout=10)
        raw.sendall(f"CONNECT 127.0.0.1:{server.port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{server.port}\r\n\r\n".encode())
        assert b"200" in raw.recv(4096).splitlines()[0]
        client_ctx = ssl.create_default_context(cafile=str(proxy.ca.ca_cert))
        with client_ctx.wrap_socket(raw,
                                    server_hostname="127.0.0.1") as sock:
            resp = _ws_handshake(sock, "/ws")
            assert b"101" in resp.splitlines()[0]
            _send_frame(sock, 1, b"over mitm", mask=True)
            assert _read_frame(sock) == (1, b"echo:over mitm")
            _send_frame(sock, 8, b"", mask=True)
            assert _read_frame(sock)[0] == 8
        time.sleep(0.3)
    finally:
        proxy.stop()
        server.close()
    rows = [ex for ex in store.list() if ex.status == 101]
    assert rows and rows[0].tls and "mitm" in rows[0].note
    frames = store.websocket_frames(rows[0].id)
    assert frames and frames[0]["payload_preview"] == "over mitm"


def test_frame_parser_fragmented_and_extended_length():
    parser = WebSocketFrameParser("client->server")
    payload = b"x" * 300
    # Build one masked extended-length frame, feed it byte by byte.
    import io
    buf = io.BytesIO()

    class _Fake:
        def sendall(self, data):
            buf.write(data)
    _send_frame(_Fake(), 2, payload, mask=True)
    frames = []
    for i in range(len(buf.getvalue())):
        frames += parser.feed(buf.getvalue()[i:i + 1])
    assert len(frames) == 1
    assert frames[0]["payload_len"] == 300
    assert frames[0]["payload_sha256"] == hashlib.sha256(payload).hexdigest()
    assert frames[0]["payload_preview"] == ""        # binary: hash only
