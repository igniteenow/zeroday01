"""Sandbox egress allowlist (scorecard lose #17).

All fixtures are loopback-only: the "allowlisted" destination is a local
HTTP server, the "blocked" destinations are names/IPs the proxy must
refuse *before* dialing, so no test traffic leaves the machine.
"""
import json
import logging
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import zeroday.sandbox as sandbox
from zeroday.sandbox import (
    EgressProxy,
    detect_egress_mechanism,
    run_sandboxed,
    scrub_env,
    set_default_egress_scope,
)
from zeroday.scope import Scope


@pytest.fixture()
def target_server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"hello-egress"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture(autouse=True)
def _clean_egress_state(monkeypatch):
    monkeypatch.delenv("ZERODAY_EGRESS_TARGET", raising=False)
    monkeypatch.delenv("ZERODAY_EGRESS_EXTRA", raising=False)
    monkeypatch.delenv("ZERODAY_EGRESS_MODE", raising=False)
    set_default_egress_scope(None)
    yield
    set_default_egress_scope(None)


def _scope(port):
    return Scope.from_target(f"http://127.0.0.1:{port}")


def _raw_proxy_request(proxy_port, request: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
        s.sendall(request)
        chunks = []
        while True:
            data = s.recv(65536)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks)


# --------------------------------------------------------------- proxy unit

def test_proxy_allows_allowlisted_loopback_http_and_connect(target_server):
    with EgressProxy(_scope(target_server)) as proxy:
        resp = _raw_proxy_request(
            proxy.port,
            f"GET http://127.0.0.1:{target_server}/ HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{target_server}\r\n\r\n".encode())
        assert b"200" in resp.split(b"\r\n", 1)[0]
        assert b"hello-egress" in resp

        with socket.create_connection(("127.0.0.1", proxy.port),
                                      timeout=5) as s:
            s.sendall(f"CONNECT 127.0.0.1:{target_server} HTTP/1.1\r\n"
                      f"Host: 127.0.0.1:{target_server}\r\n\r\n".encode())
            head = s.recv(4096)
            assert b"200 Connection Established" in head
            s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                      b"Connection: close\r\n\r\n")
            body = b""
            while True:
                data = s.recv(4096)
                if not data:
                    break
                body += data
            assert b"hello-egress" in body
    assert [e["decision"] for e in proxy.events] == ["allow", "allow"]
    assert proxy.denied == []


def test_proxy_blocks_non_allowlisted_403_and_logs(target_server, caplog):
    with EgressProxy(_scope(target_server)) as proxy:
        with caplog.at_level(logging.WARNING, logger="zeroday.sandbox"):
            resp = _raw_proxy_request(
                proxy.port,
                b"CONNECT example.com:443 HTTP/1.1\r\n"
                b"Host: example.com:443\r\n\r\n")
            resp2 = _raw_proxy_request(
                proxy.port,
                b"GET http://example.com/ HTTP/1.1\r\n"
                b"Host: example.com\r\n\r\n")
            resp3 = _raw_proxy_request(
                proxy.port,
                b"CONNECT 8.8.8.8:53 HTTP/1.1\r\nHost: 8.8.8.8:53\r\n\r\n")
    for resp in (resp, resp2, resp3):
        assert b"403" in resp.split(b"\r\n", 1)[0]
    assert {e["host"] for e in proxy.denied} == {"example.com", "8.8.8.8"}
    assert "egress denied: example.com:443" in caplog.text


def test_proxy_refuses_to_proxy_to_itself(target_server):
    with EgressProxy(_scope(target_server)) as proxy:
        resp = _raw_proxy_request(
            proxy.port,
            f"CONNECT 127.0.0.1:{proxy.port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{proxy.port}\r\n\r\n".encode())
    assert b"403" in resp.split(b"\r\n", 1)[0]


# ------------------------------------------------------------- DNS pinning

def test_dns_resolved_once_and_pinned_ip_dialed(target_server, monkeypatch):
    """Resolve-once: a second (rebound) answer is never consulted."""
    calls = []
    answers = [["127.0.0.1"], ["8.8.8.8"]]  # 2nd answer would be denied

    def fake_resolve(host):
        calls.append(host)
        return answers[min(len(calls) - 1, 1)]

    monkeypatch.setattr(Scope, "resolve_ips", staticmethod(fake_resolve))
    scope = Scope.from_target(f"http://localhost:{target_server}")
    with EgressProxy(scope) as proxy:
        resp = _raw_proxy_request(
            proxy.port,
            f"GET http://localhost:{target_server}/ HTTP/1.1\r\n"
            f"Host: localhost:{target_server}\r\n\r\n".encode())
    assert b"hello-egress" in resp          # dialed the pinned 127.0.0.1
    assert calls == ["localhost"]           # resolved exactly once


def test_dns_rebinding_and_metadata_answers_denied(monkeypatch):
    # Loopback scope, name re-resolves off-loopback -> deny before dial.
    monkeypatch.setattr(Scope, "resolve_ips",
                        staticmethod(lambda host: ["8.8.8.8"]))
    proxy = EgressProxy(Scope.from_target("http://localhost:8080"))
    ips, reason = proxy.authorize("localhost", 8080)
    assert ips == [] and "off-loopback" in reason

    # Public scope, name re-resolves to cloud metadata -> deny.
    monkeypatch.setattr(Scope, "resolve_ips",
                        staticmethod(lambda host: ["169.254.169.254"]))
    proxy = EgressProxy(Scope.from_target("https://example.com"))
    ips, reason = proxy.authorize("example.com", 443)
    assert ips == [] and "internal" in reason

    # Public scope, name re-resolves to RFC1918 -> deny.
    monkeypatch.setattr(Scope, "resolve_ips",
                        staticmethod(lambda host: ["10.0.0.5"]))
    ips, reason = proxy.authorize("example.com", 443)
    assert ips == [] and "internal" in reason

    # Unresolvable allowlisted host -> deny (fail closed), no dial.
    monkeypatch.setattr(Scope, "resolve_ips", staticmethod(lambda host: []))
    ips, reason = proxy.authorize("example.com", 443)
    assert ips == [] and "did not resolve" in reason


# ------------------------------------------------------------ env injection

def test_env_injection_strips_inherited_and_extra_proxy_vars(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:2")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    env = scrub_env({"http_proxy": "http://127.0.0.1:3", "PLAIN": "y"},
                    proxy_url="http://127.0.0.1:9999",
                    egress_mechanism="proxy")
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                "http_proxy", "https_proxy", "all_proxy"):
        assert env[var] == "http://127.0.0.1:9999"
    assert env["NO_PROXY"] == "" and env["no_proxy"] == ""
    assert env["ZERODAY_EGRESS_MECHANISM"] == "proxy"
    assert env["PLAIN"] == "y"
    # Strip-only mode and legacy mode.
    stripped = scrub_env(proxy_url="")
    assert "HTTP_PROXY" not in stripped and "http_proxy" not in stripped
    legacy = scrub_env()
    assert legacy["HTTP_PROXY"] == "http://127.0.0.1:1"


# --------------------------------------------------------- mechanism choice

def test_mechanism_detection_reports_probe_result(monkeypatch):
    detected = detect_egress_mechanism(force=True)
    assert detected["mechanism"] in ("netns+proxy", "proxy")
    assert detected["netns_available"] == (
        detected["mechanism"] == "netns+proxy")
    assert detected["detail"]

    monkeypatch.setattr(sandbox, "_probe_netns",
                        lambda: (None, "no namespaces here"))
    detected = detect_egress_mechanism(force=True)
    assert detected["mechanism"] == "proxy"
    assert detected["netns_available"] is False
    monkeypatch.undo()
    detect_egress_mechanism(force=True)  # restore real cached probe


def test_netns_requested_but_unavailable_fails_closed(tmp_path, monkeypatch,
                                                      target_server):
    monkeypatch.setattr(sandbox, "_probe_netns", lambda: (None, "nope"))
    detect_egress_mechanism(force=True)
    marker = tmp_path / "ran"
    try:
        out = run_sandboxed(
            [sys.executable, "-c", f"open({str(marker)!r},'w').write('x')"],
            jail_root=str(tmp_path), scope=_scope(target_server),
            egress="netns")
    finally:
        monkeypatch.undo()
        detect_egress_mechanism(force=True)
    assert out.get("blocked") and "netns" in out["error"]
    assert not marker.exists()  # never silently downgraded to unenforced


def test_egress_mode_without_scope_fails_closed(tmp_path):
    out = run_sandboxed("echo hi", jail_root=str(tmp_path), egress="proxy")
    assert out.get("blocked") and "requires a scope" in out["error"]


# ------------------------------------------------- run_sandboxed end-to-end

_CHILD_FETCH = r"""
import json, os, socket, sys, urllib.request
url, blocked_host = sys.argv[1], sys.argv[2]
result = {"proxy_env": os.environ.get("http_proxy"),
          "no_proxy": os.environ.get("NO_PROXY"),
          "mechanism": os.environ.get("ZERODAY_EGRESS_MECHANISM")}
try:
    result["body"] = urllib.request.urlopen(url, timeout=5).read().decode()
except Exception as e:
    result["body_error"] = f"{type(e).__name__}: {e}"
# Non-allowlisted destination through the injected proxy.
proxy = urllib.request.urlsplit(os.environ["http_proxy"])
try:
    with socket.create_connection((proxy.hostname, proxy.port), timeout=5) as s:
        s.sendall(f"CONNECT {blocked_host}:443 HTTP/1.1\r\n"
                  f"Host: {blocked_host}:443\r\n\r\n".encode())
        result["blocked_status"] = s.recv(4096).decode("iso-8859-1").splitlines()[0]
except Exception as e:
    result["blocked_error"] = f"{type(e).__name__}: {e}"
print(json.dumps(result))
"""


def test_run_sandboxed_proxy_mode_allow_and_block(tmp_path, target_server,
                                                  monkeypatch):
    # Inherited proxy vars point at a dead proxy + exempt loopback; the
    # sandbox must strip/replace them or the fetch below fails/bypasses.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    out = run_sandboxed(
        [sys.executable, "-c", _CHILD_FETCH,
         f"http://127.0.0.1:{target_server}/", "example.com"],
        jail_root=str(tmp_path), scope=_scope(target_server),
        egress="proxy")
    assert out["exit"] == 0, out
    child = json.loads(out["stdout"])
    assert child["body"] == "hello-egress"
    assert child["proxy_env"] == out["egress"]["proxy"]
    assert child["proxy_env"] != "http://127.0.0.1:1"
    assert child["no_proxy"] == ""
    assert child["mechanism"] == "proxy"
    assert "403" in child["blocked_status"]
    assert out["egress"]["mechanism"] == "proxy"
    assert out["egress"]["enforced"] is True
    assert out["egress"]["allowed"] >= 1
    assert [d["host"] for d in out["egress"]["denied"]] == ["example.com"]


def test_run_sandboxed_scope_string_default_and_env(tmp_path, target_server,
                                                    monkeypatch):
    code = [sys.executable, "-c", _CHILD_FETCH,
            f"http://127.0.0.1:{target_server}/", "example.com"]
    # Scope as a target string.
    out = run_sandboxed(code, jail_root=str(tmp_path),
                        scope=f"http://127.0.0.1:{target_server}",
                        egress="proxy")
    assert json.loads(out["stdout"])["body"] == "hello-egress"
    # Registered default scope (the agent_shell wiring seam).
    set_default_egress_scope(_scope(target_server))
    out = run_sandboxed(code, jail_root=str(tmp_path), egress="proxy")
    assert out["egress"]["enforced"] is True
    assert json.loads(out["stdout"])["body"] == "hello-egress"
    set_default_egress_scope(None)
    # Operator env fallback (zero-code wiring).
    monkeypatch.setenv("ZERODAY_EGRESS_TARGET",
                       f"http://127.0.0.1:{target_server}")
    out = run_sandboxed(code, jail_root=str(tmp_path), egress="proxy")
    assert out["egress"]["enforced"] is True
    assert json.loads(out["stdout"])["body"] == "hello-egress"


def test_run_sandboxed_no_scope_is_legacy_unenforced(tmp_path):
    out = run_sandboxed("echo hi", jail_root=str(tmp_path))
    assert out["exit"] == 0 and "hi" in out["stdout"]
    assert out["egress"] == {"mechanism": "none", "enforced": False,
                             "denied": [], "allowed": 0}


def test_proxy_only_raw_socket_bypass_is_known_limit(tmp_path, target_server):
    """Honest limit: proxy-only mode cannot stop raw sockets.

    A child ignoring proxy env can still connect directly. This test
    pins that residual gap so nobody claims otherwise; netns mode
    (below) is the mechanism that closes it.
    """
    code = (
        "import socket,sys;"
        "s=socket.create_connection(('127.0.0.1',%d),timeout=5);"
        "s.sendall(b'GET / HTTP/1.1\\r\\nHost: x\\r\\n"
        "Connection: close\\r\\n\\r\\n');"
        "data=b''\n"
        "while True:\n"
        "    chunk=s.recv(4096)\n"
        "    if not chunk: break\n"
        "    data+=chunk\n"
        "print(data.decode('iso-8859-1'))" % target_server)
    out = run_sandboxed([sys.executable, "-c", code],
                        jail_root=str(tmp_path), scope=_scope(target_server),
                        egress="proxy")
    assert out["exit"] == 0
    assert "hello-egress" in out["stdout"]  # bypass works: documented gap
    assert out["egress"]["allowed"] == 0    # proxy never saw it


# ---------------------------------------------------------------- netns mode

netns_available = detect_egress_mechanism()["netns_available"]


@pytest.mark.skipif(not netns_available,
                    reason="unshare user+net namespace unavailable here")
def test_run_sandboxed_netns_kernel_enforced(tmp_path, target_server):
    """In netns mode the proxy is the *only* way out.

    Allowlisted loopback works through the forwarder+proxy, a
    non-allowlisted CONNECT gets 403, and raw sockets that ignore the
    proxy (direct to the target, direct to a public IP) cannot connect
    at all — the kernel, not env cooperation, enforces it.
    """
    code = r"""
import json, os, socket, sys, urllib.request
port = int(sys.argv[1])
result = {"mechanism": os.environ.get("ZERODAY_EGRESS_MECHANISM")}
result["body"] = urllib.request.urlopen(
    f"http://127.0.0.1:{port}/", timeout=5).read().decode()
proxy = urllib.request.urlsplit(os.environ["http_proxy"])
with socket.create_connection((proxy.hostname, proxy.port), timeout=5) as s:
    s.sendall(b"CONNECT example.com:443 HTTP/1.1\r\n"
              b"Host: example.com:443\r\n\r\n")
    result["blocked_status"] = s.recv(4096).decode("iso-8859-1").splitlines()[0]
for name, addr in (("raw_target", ("127.0.0.1", port)),
                   ("raw_public", ("8.8.8.8", 53))):
    try:
        socket.create_connection(addr, timeout=3).close()
        result[name] = "CONNECTED"
    except OSError as e:
        result[name] = f"blocked: {e.errno}"
print(json.dumps(result))
"""
    out = run_sandboxed(
        [sys.executable, "-c", code, str(target_server)],
        jail_root=str(tmp_path), scope=_scope(target_server),
        egress="auto")
    assert out["exit"] == 0, out
    child = json.loads(out["stdout"])
    assert out["egress"]["mechanism"] == "netns+proxy"
    assert child["mechanism"] == "netns+proxy"
    assert child["body"] == "hello-egress"
    assert "403" in child["blocked_status"]
    assert child["raw_target"].startswith("blocked")
    assert child["raw_public"].startswith("blocked")
    assert [d["host"] for d in out["egress"]["denied"]] == ["example.com"]


@pytest.mark.skipif(not netns_available,
                    reason="unshare user+net namespace unavailable here")
def test_run_sandboxed_netns_shell_command_and_exit_code(tmp_path,
                                                         target_server):
    out = run_sandboxed("echo shell-ok; exit 7", jail_root=str(tmp_path),
                        scope=_scope(target_server), egress="netns")
    assert out["exit"] == 7
    assert "shell-ok" in out["stdout"]
    assert out["egress"]["mechanism"] == "netns+proxy"
