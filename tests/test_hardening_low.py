"""Regression tests for the low-severity hardening fixes.

Covers, without touching core agent shell/scope/http_client/cli/tui/config:

* report.to_html escapes finding severity and confidence into the HTML report.
* benchmark.CHALLENGE_SIGNATURES has no duplicate top-level keys (AST check).
* session uses ``secrets`` (not ``random``) for throwaway-account credentials.
* raw_http caps header/body accumulation and fails closed on a malformed
  status line instead of raising ValueError.
* recon.get_tls_cert returns None on undecodable cert bytes instead of
  crashing the whole recon phase.
* probes.probe_idor labels the actual neighbor object that was fetched.
"""

from __future__ import annotations

import ast
import inspect
import socket

import pytest

import zeroday.findings as findings_mod
from zeroday.findings import Evidence, Finding
from zeroday import report


# ---------------------------------------------------------------------------
# report.py — HTML escaping of severity / confidence
# ---------------------------------------------------------------------------


def _finding(**over) -> Finding:
    base = dict(
        title="t",
        severity="high",
        category="c",
        endpoint="http://t/",
        description="d",
        remediation="r",
        evidence=Evidence(method="GET", url="http://t/", status=200,
                          response_body="ok"),
    )
    base.update(over)
    return Finding(**base)


def test_to_html_escapes_confidence() -> None:
    payload = '<img src=x onerror=alert(1)>'
    out = report.to_html([_finding(confidence=payload)], {}, "http://t/")
    assert payload not in out  # gate normalizes crafted confidence away


def test_to_html_escapes_severity(monkeypatch) -> None:
    payload = '<script>alert(1)</script>'
    # sort_findings indexes SEVERITY_ORDER, so register the crafted severity.
    monkeypatch.setitem(findings_mod.SEVERITY_ORDER, payload, 1)
    out = report.to_html([_finding(severity=payload)], {}, "http://t/")
    assert payload not in out  # gate normalizes crafted severity away


# ---------------------------------------------------------------------------
# benchmark.py — no duplicate top-level CHALLENGE_SIGNATURES keys (AST)
# ---------------------------------------------------------------------------


def _signature_dict_node(tree: ast.AST) -> ast.Dict:
    for node in ast.walk(tree):
        value = None
        target_name = None
        if isinstance(node, ast.Assign):
            if any(isinstance(t, ast.Name) for t in node.targets):
                target_name = next(
                    (t.id for t in node.targets if isinstance(t, ast.Name)), None)
                value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name = node.target.id
            value = node.value
        if target_name == "CHALLENGE_SIGNATURES" and isinstance(value, ast.Dict):
            return value
    raise AssertionError("CHALLENGE_SIGNATURES dict not found")


def test_benchmark_signatures_have_no_duplicate_keys() -> None:
    src = open("zeroday/benchmark.py", encoding="utf-8").read()
    keys = [
        k.value
        for k in _signature_dict_node(ast.parse(src)).keys
        if isinstance(k, ast.Constant)
    ]
    dups = sorted({k for k in keys if keys.count(k) > 1})
    assert dups == [], f"duplicate CHALLENGE_SIGNATURES keys: {dups}"


def test_benchmark_merged_signatures_keep_all_patterns() -> None:
    from zeroday.benchmark import CHALLENGE_SIGNATURES as sig
    assert sig["usernameXssChallenge"]["patterns"] == [
        "csp bypass", "csp bypass via profile image"]
    assert sig["dataExportChallenge"]["patterns"] == [
        "data-export server-side injection", "gdpr data theft"]
    assert sig["iacLeakedKeyChallenge"]["patterns"] == [
        "access keys leaked in", "cloud admin jwt forged",
        "rs256 jwt forged with a leaked private key"]
    assert sig["exposedCredentialsChallenge"]["patterns"] == [
        "login testing@", "exposed credentials"]
    assert "UNION-forged phantom user" in sig["ephemeralAccountantChallenge"]["note"]
    assert "SVG injection" in sig["svgInjectionChallenge"]["note"]
    assert sig["fileWriteChallenge"]["patterns"] == [
        "zip slip|archive traversal|arbitrary file write"]


# ---------------------------------------------------------------------------
# session.py — secrets, not random, for throwaway credentials
# ---------------------------------------------------------------------------


def test_session_uses_secrets_not_random() -> None:
    import zeroday.session as session
    src = inspect.getsource(session)
    assert "import random" not in src
    assert "random.choice" not in src
    # Behavior/format unchanged: robo.<10 lowercase-alnum>@robo-test.local
    email = session._rand_email()
    local, _, domain = email.partition("@")
    assert domain == "robo-test.local"
    assert local.startswith("robo.")
    suffix = local[len("robo."):]
    assert len(suffix) == 10
    assert all(c.islower() or c.isdigit() for c in suffix)


# ---------------------------------------------------------------------------
# raw_http.py — bounded accumulation + malformed status line fails closed
# ---------------------------------------------------------------------------


class _FakeSock:
    """Minimal socket stand-in fed from a byte queue."""

    def __init__(self, chunks: list[bytes]):
        self._chunks = list(chunks)

    def sendall(self, data: bytes) -> None:  # noqa: ARG002
        pass

    def recv(self, n: int) -> bytes:  # noqa: ARG002
        if not self._chunks:
            raise socket.timeout()
        return self._chunks.pop(0)

    def settimeout(self, t) -> None:  # noqa: ARG002
        pass

    def close(self) -> None:
        pass


def _raw_connection(chunks: list[bytes]):
    from zeroday.raw_http import RawConnection, RawHTTP
    raw = RawHTTP("http://127.0.0.1/")
    conn = RawConnection.__new__(RawConnection)
    conn.raw = raw
    conn.read_timeout = 0.01
    conn.sock = _FakeSock(chunks)
    conn.closed = False
    return conn


def test_raw_http_malformed_status_line_does_not_raise() -> None:
    conn = _raw_connection([b"HTTP/1.1 NOT_A_NUMBER OK\r\n\r\n"])
    resp = conn.send(b"GET / HTTP/1.1\r\n\r\n")
    assert resp is None
    assert conn.closed is True


def test_raw_http_header_cap_fails_closed() -> None:
    from zeroday import raw_http
    chunk = b"A" * 65536
    # More than 1 MiB of header bytes, never terminated.
    n = raw_http.MAX_HEADER_BYTES // 65536 + 2
    conn = _raw_connection([chunk] * n)
    resp = conn.send(b"GET / HTTP/1.1\r\n\r\n")
    assert resp is None
    assert conn.closed is True


def test_raw_http_body_cap_fails_closed() -> None:
    from zeroday import raw_http
    head = (
        b"HTTP/1.1 200 OK\r\nContent-Length: "
        + str(raw_http.MAX_BODY_BYTES + 1).encode()
        + b"\r\n\r\n"
    )
    conn = _raw_connection([head])
    resp = conn.send(b"GET / HTTP/1.1\r\n\r\n")
    assert resp is None
    assert conn.closed is True


def test_raw_http_normal_response_still_parses() -> None:
    conn = _raw_connection(
        [b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"])
    resp = conn.send(b"GET / HTTP/1.1\r\n\r\n")
    assert resp is not None
    assert resp.status == 200
    assert resp.body == b"hello"
    assert conn.closed is False


# ---------------------------------------------------------------------------
# recon.py — get_tls_cert survives garbage DER
# ---------------------------------------------------------------------------


def test_get_tls_cert_garbage_der_returns_none(monkeypatch) -> None:
    import ssl as ssl_mod

    import zeroday.recon as recon

    class _FakeTLS:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def getpeercert(self, binary_form=False):  # noqa: ARG002
            return b"\x30\x03garbage-der"  # undecodable bytes

    class _FakeSockCtx:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(socket, "create_connection",
                        lambda *a, **k: _FakeSockCtx())
    monkeypatch.setattr(
        ssl_mod.SSLContext, "wrap_socket", lambda self, s, server_hostname=None: _FakeTLS())

    assert recon.get_tls_cert("127.0.0.1") is None


# ---------------------------------------------------------------------------
# probes.py — IDOR description names the neighbor actually fetched
# ---------------------------------------------------------------------------


class _Resp:
    def __init__(self, status_code: int, text: str):
        self.status_code = status_code
        self.text = text
        self.headers = {}


class _IdorClient:
    base_url = "http://t"

    def __init__(self, ok_ids: set[int]):
        self._ok = ok_ids
        self.requested: list[str] = []

    def get(self, url: str):
        self.requested.append(url)
        nid = int(url.rstrip("/").rsplit("/", 1)[1])
        if nid in self._ok:
            return _Resp(200, f"body-of-{nid}")
        return _Resp(404, "")


def test_idor_description_names_lower_neighbor_when_fetched() -> None:
    from zeroday.probes import probe_idor
    # Only the lower neighbor (4) exists; the description must say id 4,
    # not the old hardcoded nid+1.
    client = _IdorClient({4, 5})
    out = probe_idor(client, ["/api/items/5"])
    assert len(out) == 1
    assert "adjacent object `/api/items/4`" in out[0].description


def test_idor_description_names_upper_neighbor_when_lower_missing() -> None:
    from zeroday.probes import probe_idor
    client = _IdorClient({5, 6})
    out = probe_idor(client, ["/api/items/5"])
    assert len(out) == 1
    assert "adjacent object `/api/items/6`" in out[0].description
