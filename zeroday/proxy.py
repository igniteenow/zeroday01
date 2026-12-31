"""Recording HTTP proxy (Beat-ARTEX phase 7).

A Burp-shaped capture point that stays inside zeroday's rules:

* **Loopback bind only.** ``127.0.0.1`` (or ``::1``/``localhost``); any other
  bind address is refused — this is never an open proxy for the LAN.
* **Scope-gated forwarding.** The operator declares the target scope
  (``--target``, plus explicit ``--allow-host`` extras). In-scope requests
  are forwarded and recorded; out-of-scope requests get ``403`` and are
  recorded as blocked. Scope is never widened by anything the browser or
  the target asks for — a loopback target stays loopback-only.
* **Plain HTTP** is fully recorded (method/URL/headers/bodies, secrets
  redacted by the traffic store before anything touches disk).
* **HTTPS without MITM** is a ``CONNECT`` tunnel: bytes relayed untouched,
  only metadata recorded (host:port, status, byte counts, duration). The
  contents are *not* visible and zeroday says so.
* **HTTPS with ``--mitm``** (explicit opt-in): a locally generated CA
  (``~/.zeroday/proxy-ca/``, key ``0600``, minted with the system
  ``openssl`` — no new dependency) signs per-host leaf certs so the
  operator's own browser, after trusting that CA, can be recorded like
  plain HTTP. The upstream leg still verifies the real server's
  certificate against the system trust store (or ``--upstream-ca`` for a
  lab PKI): **TLS verification is never disabled**, a bad upstream cert is
  a recorded ``502``, never a silent downgrade. HTTP/1.1 only (ALPN is
  pinned); HTTP/2-only clients, certificate pinning, and client-cert mTLS
  will fail — honestly, in the open. If ``openssl`` is missing, ``--mitm``
  refuses to start and tunnel mode still works.

* **Live intercept rules** (JSON file and/or API): match
  host/path/method/headers, then forward, drop (close, or a synthetic
  status), modify request/response headers/body/status, or delay.
  Rules run only after the scope gate and cannot rewrite the URL/host.
* **WebSocket upgrades** (plain HTTP and MITM HTTPS) are relayed frame
  by frame untouched and captured as frame metadata (direction,
  opcode, length, payload sha256, redacted text preview) in the
  traffic store. CONNECT-tunnel WebSockets stay metadata-only.
* Every recorded exchange is hash-addressed evidence (see
  ``zeroday.traffic``): immutable deduped blobs, optimistic-lock
  version, offline verification, retention sweep.

The proxy forwards at most :data:`zeroday.traffic.FORWARD_CAP` bytes of a
response body in memory; larger responses are truncated with a note.
"""

from __future__ import annotations

import os
import re
import select
import shutil
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from .findings import redact_text
from .scope import Scope
from .traffic import FORWARD_CAP, TrafficStore, send_request

_LOOPBACK_BINDS = {"127.0.0.1", "::1", "localhost"}
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)"
    r"(\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def default_ca_dir() -> Path:
    env = os.environ.get("ZERODAY_PROXY_CA_DIR")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".zeroday" / "proxy-ca"


def mitm_status(ca_dir: str | Path | None = None) -> dict:
    """Doctor-grade honesty: can MITM run here, and is a CA present?
    Never reads key material."""
    openssl = shutil.which("openssl")
    ca = Path(ca_dir).expanduser() if ca_dir else default_ca_dir()
    return {
        "openssl": openssl or "",
        "mitm_available": bool(openssl),
        "ca_dir": str(ca),
        "ca_cert": str(ca / "ca.crt"),
        "ca_exists": (ca / "ca.crt").exists(),
        "limits": ("CONNECT tunnel records metadata only; --mitm needs "
                   "openssl + operator-trusted local CA, HTTP/1.1 only, "
                   "no pinning/mTLS; upstream TLS always verified"),
    }


class MitmCA:
    """Local CA + per-host leaf minting via the system openssl binary.

    Hostnames are strictly validated before they reach a cert or a filename
    (no shell is ever involved — argv lists only)."""

    def __init__(self, ca_dir: str | Path | None = None) -> None:
        self.dir = Path(ca_dir).expanduser() if ca_dir else default_ca_dir()
        self.openssl = shutil.which("openssl")
        if not self.openssl:
            raise RuntimeError(
                "MITM unavailable: no `openssl` binary on PATH to mint the "
                "local CA (CONNECT tunnel mode still works, metadata only)")
        self.dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.dir, 0o700)
        except OSError:
            pass
        self._lock = threading.Lock()
        self._leaf_cache: dict[str, tuple[Path, Path]] = {}
        self._ensure_ca()

    def _run(self, argv: list[str]) -> None:
        proc = subprocess.run([self.openssl, *argv], capture_output=True,
                              text=True, timeout=30)
        if proc.returncode != 0:
            raise RuntimeError(
                f"openssl {' '.join(argv[:2])} failed: "
                f"{redact_text(proc.stderr.strip())[:200]}")

    def _ensure_ca(self) -> None:
        crt, key = self.dir / "ca.crt", self.dir / "ca.key"
        if crt.exists() and key.exists():
            return
        self._run([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(crt), "-days", "365",
            "-subj", "/CN=zeroday local proxy CA (operator-trusted only)",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ])
        try:
            os.chmod(key, 0o600)
            os.chmod(crt, 0o644)
        except OSError:
            pass

    @property
    def ca_cert(self) -> Path:
        return self.dir / "ca.crt"

    def leaf_for(self, host: str) -> tuple[Path, Path]:
        """(cert, key) for ``host``, minted once and cached on disk."""
        host = (host or "").strip().lower().rstrip(".")
        is_ip = bool(_IP_RE.match(host)) or ":" in host
        if not is_ip and not _HOSTNAME_RE.match(host):
            raise ValueError(f"refusing to mint a cert for {host!r}")
        if ":" in host and not re.fullmatch(r"[0-9a-fA-F:]+", host):
            raise ValueError(f"refusing to mint a cert for {host!r}")
        with self._lock:
            if host in self._leaf_cache:
                return self._leaf_cache[host]
            safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", host)
            crt = self.dir / f"leaf-{safe}.crt"
            key = self.dir / f"leaf-{safe}.key"
            csr = self.dir / f"leaf-{safe}.csr"
            ext = self.dir / f"leaf-{safe}.ext"
            if not (crt.exists() and key.exists()):
                san = f"IP:{host}" if is_ip else f"DNS:{host}"
                ext.write_text(
                    f"subjectAltName={san}\n"
                    "basicConstraints=CA:FALSE\n"
                    "keyUsage=digitalSignature,keyEncipherment\n"
                    "extendedKeyUsage=serverAuth\n", encoding="utf-8")
                self._run([
                    "req", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(csr),
                    "-subj", f"/CN={host}",
                ])
                self._run([
                    "x509", "-req", "-in", str(csr),
                    "-CA", str(self.ca_cert), "-CAkey", str(self.dir / "ca.key"),
                    "-CAcreateserial", "-out", str(crt), "-days", "30",
                    "-extfile", str(ext),
                ])
                for tmp in (csr, ext):
                    try:
                        tmp.unlink()
                    except OSError:
                        pass
                try:
                    os.chmod(key, 0o600)
                except OSError:
                    pass
            self._leaf_cache[host] = (crt, key)
            return crt, key

    def server_context(self, host: str) -> ssl.SSLContext:
        crt, key = self.leaf_for(host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
        ctx.set_alpn_protocols(["http/1.1"])
        return ctx


# --------------------------------------------------------------------------- #
# Wire parsing helpers (pure, unit-testable)
# --------------------------------------------------------------------------- #

def parse_request_head(data: bytes) -> tuple[str, str, dict, bytes]:
    """Split a raw request head: (method, target, headers, rest)."""
    head, _, rest = data.partition(b"\r\n\r\n")
    if not _:
        head, _, rest = data.partition(b"\n\n")
    lines = head.decode("iso-8859-1", "replace").splitlines()
    if not lines:
        raise ValueError("empty request")
    parts = lines[0].split()
    if len(parts) < 2:
        raise ValueError(f"bad request line: {lines[0]!r}")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return parts[0].upper(), parts[1], headers, rest


def _read_until(sock: socket.socket, marker: bytes, cap: int = 65536,
                initial: bytes = b"") -> tuple[bytes, bytes]:
    buf = initial
    while marker not in buf:
        if len(buf) > cap:
            raise ValueError("request head too large")
        chunk = sock.recv(16384)
        if not chunk:
            break
        buf += chunk
    head, _, rest = buf.partition(marker)
    return head + marker, rest


def _read_exact(sock: socket.socket, n: int, initial: bytes = b"") -> bytes:
    buf = initial
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            break
        buf += chunk
    return buf[:n]


def _read_chunked(sock: socket.socket, initial: bytes = b"") -> bytes:
    buf = initial
    out = b""
    while True:
        while b"\r\n" not in buf:
            chunk = sock.recv(16384)
            if not chunk:
                return out
            buf += chunk
        line, _, buf = buf.partition(b"\r\n")
        try:
            size = int(line.split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return out
        if size == 0:
            return out
        while len(buf) < size + 2:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
            if len(out) + len(buf) > FORWARD_CAP:
                break
        out += buf[:size]
        buf = buf[size + 2:]
        if len(out) > FORWARD_CAP:
            return out[:FORWARD_CAP]


def _read_body(sock: socket.socket, headers: dict,
               initial: bytes = b"") -> bytes:
    lower = {k.lower(): v for k, v in headers.items()}
    if "chunked" in lower.get("transfer-encoding", "").lower():
        return _read_chunked(sock, initial)
    try:
        length = int(lower.get("content-length") or 0)
    except ValueError:
        length = 0
    if length <= 0:
        return b""
    return _read_exact(sock, min(length, FORWARD_CAP), initial)


def _send_response(sock: socket.socket, status: int, headers: dict,
                   body: bytes) -> None:
    try:
        reason = _http.HTTPStatus(status).phrase
    except ValueError:
        reason = ""
    lines = [f"HTTP/1.1 {status} {reason}".rstrip()]
    for k, v in headers.items():
        if k.lower() in ("transfer-encoding", "connection",
                         "content-length", "keep-alive"):
            continue
        lines.append(f"{k}: {v}")
    lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1",
                                                          "replace") + body)


# --------------------------------------------------------------------------- #
# Live intercept rules (Burp-shaped match-and-replace / drop / delay)
# --------------------------------------------------------------------------- #
#
# Rules are evaluated ONLY after the scope gate passes, so a rule can
# never resurrect out-of-scope traffic, and the URL/host is never
# rewritable (a rule cannot redirect a request to another origin).
# Evaluation order is list order (lower ``priority`` first): every
# matching ``modify`` rule applies, the first matching ``drop`` drops,
# and a matching ``forward`` stops evaluation and forwards as-is from
# that point. Rules are live: the API swaps them atomically between
# requests, and a rules file is re-read when its mtime changes (a bad
# edit keeps the last good set and is reported in ``status()``).

import fnmatch as _fnmatch
import hashlib as _hashlib
import http as _http
import json as _json
from dataclasses import dataclass as _dataclass, field as _field

MAX_RULE_DELAY_MS = 30_000
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_RULE_KEYS = {"id", "name", "enabled", "priority", "match", "action",
              "delay_ms", "delay_seconds", "response_delay_ms",
              "drop_status", "drop_body", "drop_headers",
              "modify_request", "modify_response",
              # flat aliases
              "host", "path", "method", "methods", "headers",
              "request_headers", "remove_request_headers", "request_body",
              "request_replace", "response_status", "response_headers",
              "remove_response_headers", "response_body",
              "response_replace"}
_MATCH_KEYS = {"host", "path", "method", "methods", "headers", "scheme"}
_MODIFY_KEYS = {"headers", "remove_headers", "body", "replace",
                "replace_regex", "status"}


def _check_header(name, value) -> None:
    if not _HEADER_NAME_RE.match(str(name)):
        raise ValueError(f"bad header name in intercept rule: {name!r}")
    if value is not None and ("\r" in str(value) or "\n" in str(value)):
        raise ValueError(f"header value with CR/LF refused: {name!r}")
    if value is not None and len(str(value)) > 8192:
        raise ValueError(f"header value too long: {name!r}")


def _norm_replace(value, where: str) -> list[list[str]]:
    if value is None:
        return []
    pairs = value.items() if isinstance(value, dict) else value
    out = []
    for pair in pairs:
        if isinstance(pair, dict):
            find, repl = pair.get("find"), pair.get("replace", "")
        else:
            find, repl = pair[0], pair[1] if len(pair) > 1 else ""
        if not isinstance(find, str) or not find:
            raise ValueError(f"{where}: replace find must be non-empty text")
        out.append([find, str(repl)])
    return out


def _norm_modify(value, where: str, *, allow_status: bool) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{where} must be an object")
    unknown = set(value) - _MODIFY_KEYS
    if unknown:
        raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
    out: dict = {}
    headers = value.get("headers") or {}
    if not isinstance(headers, dict):
        raise ValueError(f"{where}.headers must be an object")
    for k, v in headers.items():
        _check_header(k, v)
    if headers:
        out["headers"] = {str(k): (None if v is None else str(v))
                          for k, v in headers.items()}
    remove = value.get("remove_headers") or []
    if isinstance(remove, str):
        remove = [remove]
    for k in remove:
        _check_header(k, "")
    if remove:
        out["remove_headers"] = [str(k) for k in remove]
    if value.get("body") is not None:
        body = value["body"]
        if not isinstance(body, str):
            raise ValueError(f"{where}.body must be text")
        if len(body.encode()) > FORWARD_CAP:
            raise ValueError(f"{where}.body exceeds forward cap")
        out["body"] = body
    replace = _norm_replace(value.get("replace"), where)
    if replace:
        out["replace"] = replace
    replace_re = _norm_replace(value.get("replace_regex"), where)
    for find, _repl in replace_re:
        try:
            re.compile(find)  # invalid regex fails the whole rule set
        except re.error as e:
            raise ValueError(f"{where}: bad replace_regex {find!r}: {e}")
    if replace_re:
        out["replace_regex"] = replace_re
    if value.get("status") is not None:
        if not allow_status:
            raise ValueError(f"{where}.status only applies to responses")
        status = int(value["status"])
        if not 100 <= status <= 599 or status == 101:
            raise ValueError(f"{where}.status out of range: {status}")
        out["status"] = status
    return out


@_dataclass
class InterceptRule:
    id: str
    action: str = "forward"          # forward | drop | modify
    enabled: bool = True
    priority: int = 0
    host: str = ""                   # fnmatch on host (or host:port)
    path: str = ""                   # glob, or prefix if no glob chars
    methods: list = _field(default_factory=list)
    scheme: str = ""
    match_headers: dict = _field(default_factory=dict)  # name -> regex
    delay_ms: int = 0
    response_delay_ms: int = 0
    drop_status: int | None = None   # None = close, no response (true drop)
    drop_body: str = ""
    drop_headers: dict = _field(default_factory=dict)
    modify_request: dict = _field(default_factory=dict)
    modify_response: dict = _field(default_factory=dict)

    def as_dict(self) -> dict:
        out = {"id": self.id, "action": self.action,
               "enabled": self.enabled, "priority": self.priority,
               "match": {}}
        if self.host:
            out["match"]["host"] = self.host
        if self.path:
            out["match"]["path"] = self.path
        if self.methods:
            out["match"]["methods"] = list(self.methods)
        if self.scheme:
            out["match"]["scheme"] = self.scheme
        if self.match_headers:
            out["match"]["headers"] = dict(self.match_headers)
        if self.delay_ms:
            out["delay_ms"] = self.delay_ms
        if self.response_delay_ms:
            out["response_delay_ms"] = self.response_delay_ms
        if self.drop_status is not None:
            out["drop_status"] = self.drop_status
        if self.drop_body:
            out["drop_body"] = self.drop_body
        if self.drop_headers:
            out["drop_headers"] = dict(self.drop_headers)
        if self.modify_request:
            out["modify_request"] = self.modify_request
        if self.modify_response:
            out["modify_response"] = self.modify_response
        return out

    def matches(self, *, method: str, url: str, headers: dict) -> bool:
        if not self.enabled:
            return False
        parts = urlsplit(url)
        if self.scheme and parts.scheme.lower() != self.scheme:
            return False
        if self.methods and method.upper() not in self.methods:
            return False
        if self.host:
            host = (parts.hostname or "").lower()
            authority = host if not parts.port else f"{host}:{parts.port}"
            pattern = self.host.lower()
            target = authority if ":" in pattern else host
            if not _fnmatch.fnmatchcase(target, pattern):
                return False
        if self.path:
            path = parts.path or "/"
            full = path + (("?" + parts.query) if parts.query else "")
            if any(c in self.path for c in "*?["):
                if not (_fnmatch.fnmatchcase(path, self.path)
                        or _fnmatch.fnmatchcase(full, self.path)):
                    return False
            elif not path.startswith(self.path):
                return False
        lower = {k.lower(): v for k, v in (headers or {}).items()}
        for name, pattern in self.match_headers.items():
            value = lower.get(name.lower())
            if value is None:
                return False
            if pattern and not re.search(pattern, value, re.IGNORECASE):
                return False
        return True


def parse_intercept_rule(data, index: int = 0) -> InterceptRule:
    """Validate one rule (dict) fail-closed. See docs/mitm-ca.md."""
    if isinstance(data, InterceptRule):
        return data
    if not isinstance(data, dict):
        raise ValueError(f"intercept rule #{index} must be an object")
    unknown = set(data) - _RULE_KEYS
    if unknown:
        raise ValueError(f"intercept rule #{index}: unknown keys "
                         f"{sorted(unknown)}")
    match = data.get("match") or {}
    if not isinstance(match, dict):
        raise ValueError(f"intercept rule #{index}: match must be an object")
    unknown = set(match) - _MATCH_KEYS
    if unknown:
        raise ValueError(f"intercept rule #{index}: unknown match keys "
                         f"{sorted(unknown)}")
    methods = match.get("methods") or match.get("method") \
        or data.get("methods") or data.get("method") or []
    if isinstance(methods, str):
        methods = [methods]
    match_headers = match.get("headers") or data.get("headers") or {}
    if isinstance(match_headers, list):      # presence-only list
        match_headers = {str(h): "" for h in match_headers}
    if not isinstance(match_headers, dict):
        raise ValueError(f"intercept rule #{index}: match.headers object")
    for name, pattern in match_headers.items():
        _check_header(name, "")
        if pattern:
            try:
                re.compile(str(pattern))
            except re.error as e:
                raise ValueError(
                    f"intercept rule #{index}: bad header regex "
                    f"{pattern!r}: {e}")
    modify_request = _norm_modify(data.get("modify_request"),
                                  "modify_request", allow_status=False)
    flat_req = {}
    if data.get("request_headers"):
        flat_req["headers"] = data["request_headers"]
    if data.get("remove_request_headers"):
        flat_req["remove_headers"] = data["remove_request_headers"]
    if data.get("request_body") is not None:
        flat_req["body"] = data["request_body"]
    if data.get("request_replace"):
        flat_req["replace"] = data["request_replace"]
    if flat_req:
        modify_request = {**_norm_modify(flat_req, "modify_request",
                                         allow_status=False),
                          **modify_request}
    modify_response = _norm_modify(data.get("modify_response"),
                                   "modify_response", allow_status=True)
    flat_resp = {}
    if data.get("response_headers"):
        flat_resp["headers"] = data["response_headers"]
    if data.get("remove_response_headers"):
        flat_resp["remove_headers"] = data["remove_response_headers"]
    if data.get("response_body") is not None:
        flat_resp["body"] = data["response_body"]
    if data.get("response_replace"):
        flat_resp["replace"] = data["response_replace"]
    if data.get("response_status") is not None:
        flat_resp["status"] = data["response_status"]
    if flat_resp:
        modify_response = {**_norm_modify(flat_resp, "modify_response",
                                          allow_status=True),
                           **modify_response}
    delay_ms = int(data.get("delay_ms") or 0)
    if data.get("delay_seconds") is not None:
        delay_ms = int(float(data["delay_seconds"]) * 1000)
    response_delay_ms = int(data.get("response_delay_ms") or 0)
    for label, value in (("delay_ms", delay_ms),
                         ("response_delay_ms", response_delay_ms)):
        if not 0 <= value <= MAX_RULE_DELAY_MS:
            raise ValueError(f"{label} must be 0..{MAX_RULE_DELAY_MS}")
    drop_status = data.get("drop_status")
    if drop_status is not None:
        drop_status = int(drop_status)
        if not 100 <= drop_status <= 599 or drop_status == 101:
            raise ValueError(f"drop_status out of range: {drop_status}")
    drop_headers = data.get("drop_headers") or {}
    for k, v in drop_headers.items():
        _check_header(k, v)
    action = str(data.get("action") or "").lower()
    if not action:
        action = "modify" if (modify_request or modify_response
                              or delay_ms or response_delay_ms) \
            else "forward"
    if action not in ("forward", "drop", "modify"):
        raise ValueError(f"intercept rule #{index}: bad action {action!r} "
                         "(forward|drop|modify)")
    rule_id = str(data.get("id") or data.get("name")
                  or f"rule-{index + 1}").strip()
    if not rule_id or len(rule_id) > 128 or \
            any(c in rule_id for c in "\r\n"):
        raise ValueError(f"intercept rule #{index}: bad id")
    return InterceptRule(
        id=rule_id, action=action,
        enabled=bool(data.get("enabled", True)),
        priority=int(data.get("priority") or 0),
        host=str(match.get("host") or data.get("host") or ""),
        path=str(match.get("path") or data.get("path") or ""),
        methods=[str(m).upper() for m in methods],
        scheme=str(match.get("scheme") or "").lower(),
        match_headers={str(k): str(v or "")
                       for k, v in match_headers.items()},
        delay_ms=delay_ms, response_delay_ms=response_delay_ms,
        drop_status=drop_status,
        drop_body=str(data.get("drop_body") or ""),
        drop_headers={str(k): str(v) for k, v in drop_headers.items()},
        modify_request=modify_request, modify_response=modify_response)


def parse_intercept_rules(data) -> list[InterceptRule]:
    """Parse a rule list, ``{"rules": [...]}``, or a JSON string.
    Atomic: any invalid rule rejects the whole set."""
    if isinstance(data, (str, bytes)):
        data = _json.loads(data)
    if isinstance(data, dict):
        data = data.get("rules")
    if data is None:
        return []
    if not isinstance(data, list):
        raise ValueError("intercept rules must be a list or {\"rules\": [...]}")
    rules = [parse_intercept_rule(r, i) for i, r in enumerate(data)]
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError(f"duplicate intercept rule ids: {ids}")
    return sorted(rules, key=lambda r: r.priority)  # stable within priority


def load_intercept_rules_file(path: str | Path) -> list[InterceptRule]:
    return parse_intercept_rules(Path(path).read_text(encoding="utf-8"))


def _apply_modify(headers: dict, body: bytes, modify: dict):
    headers = dict(headers)
    for name in modify.get("remove_headers") or []:
        for existing in list(headers):
            if existing.lower() == name.lower():
                del headers[existing]
    for name, value in (modify.get("headers") or {}).items():
        for existing in list(headers):
            if existing.lower() == name.lower():
                del headers[existing]
        if value is not None:
            headers[name] = value
    if modify.get("body") is not None:
        body = modify["body"].encode()
    for find, repl in modify.get("replace") or []:
        body = body.replace(find.encode(), repl.encode())
    for find, repl in modify.get("replace_regex") or []:
        body = re.sub(find.encode(), repl.encode(), body)
    return headers, body[:FORWARD_CAP]


@_dataclass
class _InterceptDecision:
    action: str = "forward"          # forward | drop
    applied: list = _field(default_factory=list)
    request_headers: dict = _field(default_factory=dict)
    request_body: bytes = b""
    response_rules: list = _field(default_factory=list)
    delay_ms: int = 0
    response_delay_ms: int = 0
    drop_rule: InterceptRule | None = None


def evaluate_intercept_rules(rules, *, method: str, url: str,
                             headers: dict, body: bytes
                             ) -> _InterceptDecision:
    decision = _InterceptDecision(request_headers=dict(headers),
                                  request_body=body or b"")
    for rule in rules:
        if not rule.matches(method=method, url=url,
                            headers=decision.request_headers):
            continue
        decision.applied.append(rule.id)
        decision.delay_ms = min(MAX_RULE_DELAY_MS,
                                decision.delay_ms + rule.delay_ms)
        decision.response_delay_ms = min(
            MAX_RULE_DELAY_MS,
            decision.response_delay_ms + rule.response_delay_ms)
        if rule.action == "drop":
            decision.action = "drop"
            decision.drop_rule = rule
            return decision
        if rule.modify_request:
            decision.request_headers, decision.request_body = \
                _apply_modify(decision.request_headers,
                              decision.request_body, rule.modify_request)
        if rule.modify_response:
            decision.response_rules.append(rule)
        if rule.action == "forward":
            break
    return decision


def apply_response_rules(decision: _InterceptDecision, status: int,
                         headers: dict, body: bytes):
    for rule in decision.response_rules:
        modify = rule.modify_response
        headers, body = _apply_modify(headers, body, modify)
        if modify.get("status") is not None:
            status = int(modify["status"])
    if status in (204, 304):
        body = b""
    return status, headers, body


# --------------------------------------------------------------------------- #
# WebSocket frame capture (relay untouched, record metadata + hash)
# --------------------------------------------------------------------------- #

def is_websocket_upgrade(headers: dict) -> bool:
    lower = {k.lower(): v.lower() for k, v in (headers or {}).items()}
    return "websocket" in lower.get("upgrade", "") and \
        "upgrade" in lower.get("connection", "")


class WebSocketFrameParser:
    """Incremental RFC 6455 frame parser for capture only.

    Bytes are forwarded by the caller untouched; the parser unmasks a
    copy, hashes the payload incrementally (large frames are never
    buffered whole) and keeps a small text preview."""

    PREVIEW_CAP = 2048

    def __init__(self, direction: str) -> None:
        self.direction = direction
        self._buf = bytearray()
        self._stage = "head"         # head | extlen | mask | payload
        self._fin = True
        self._opcode = 0
        self._masked = False
        self._payload_len = 0
        self._remaining = 0
        self._extlen = 0
        self._mask = b""
        self._mask_pos = 0
        self._hash = _hashlib.sha256()
        self._preview = bytearray()

    def feed(self, data: bytes) -> list[dict]:
        frames: list[dict] = []
        self._buf += data
        while True:
            if self._stage == "head":
                if len(self._buf) < 2:
                    break
                b0, b1 = self._buf[0], self._buf[1]
                del self._buf[:2]
                self._fin = bool(b0 & 0x80)
                self._opcode = b0 & 0x0F
                self._masked = bool(b1 & 0x80)
                length = b1 & 0x7F
                self._hash = _hashlib.sha256()
                self._preview = bytearray()
                self._mask_pos = 0
                if length == 126:
                    self._stage, self._extlen = "extlen", 2
                elif length == 127:
                    self._stage, self._extlen = "extlen", 8
                else:
                    self._payload_len = self._remaining = length
                    self._stage = "mask" if self._masked else "payload"
            elif self._stage == "extlen":
                if len(self._buf) < self._extlen:
                    break
                self._payload_len = int.from_bytes(
                    self._buf[:self._extlen], "big")
                del self._buf[:self._extlen]
                self._remaining = self._payload_len
                self._stage = "mask" if self._masked else "payload"
            elif self._stage == "mask":
                if len(self._buf) < 4:
                    break
                self._mask = bytes(self._buf[:4])
                del self._buf[:4]
                self._stage = "payload"
            else:  # payload
                if self._remaining == 0:
                    frames.append(self._finish())
                    self._stage = "head"
                    continue
                if not self._buf:
                    break
                take = min(len(self._buf), self._remaining)
                chunk = bytes(self._buf[:take])
                del self._buf[:take]
                if self._masked:
                    chunk = bytes(
                        b ^ self._mask[(self._mask_pos + i) % 4]
                        for i, b in enumerate(chunk))
                    self._mask_pos = (self._mask_pos + take) % 4
                self._hash.update(chunk)
                if len(self._preview) < self.PREVIEW_CAP:
                    self._preview += chunk[:self.PREVIEW_CAP
                                           - len(self._preview)]
                self._remaining -= take
                if self._remaining == 0:
                    frames.append(self._finish())
                    self._stage = "head"
        return frames

    def _finish(self) -> dict:
        preview = ""
        if self._opcode in (0, 1):      # text / continuation
            preview = bytes(self._preview).decode("utf-8", "replace")
        return {"direction": self.direction, "opcode": self._opcode,
                "fin": self._fin, "masked": self._masked,
                "payload_len": self._payload_len,
                "payload_sha256": self._hash.hexdigest(),
                "payload_preview": preview}


def parse_response_head(data: bytes) -> tuple[int, dict, bytes]:
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", "replace").splitlines()
    if not lines:
        raise ValueError("empty response")
    parts = lines[0].split()
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return status, headers, rest


class RecordingProxy:
    """Threaded loopback recording proxy. ``start()``/``stop()`` for tests
    and chat; ``serve_forever()`` for the CLI."""

    def __init__(self, target: str, *, port: int = 8080,
                 bind: str = "127.0.0.1", store: TrafficStore | None = None,
                 allow_hosts: list[str] | None = None, mitm: bool = False,
                 ca_dir: str | Path | None = None,
                 upstream_ca: str | None = None, on_event=None,
                 timeout: float = 20.0, intercept_rules=None,
                 intercept_rules_file: str | Path | None = None) -> None:
        if bind not in _LOOPBACK_BINDS:
            raise ValueError(
                f"refusing non-loopback bind {bind!r}: the recording proxy "
                "is a local capture point, never an open proxy")
        self.target = target
        self.scope = Scope.from_target(target, extra_allowed=allow_hosts)
        self.port = int(port)
        self.bind = bind
        self.store = store or TrafficStore()
        self._own_store = store is None
        self.mitm = bool(mitm)
        self.ca = MitmCA(ca_dir) if mitm else None
        self.upstream_ca = upstream_ca
        self.on_event = on_event
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stopping = threading.Event()
        self.captured = 0
        self.blocked = 0
        self.intercepted = 0
        self.dropped_by_rule = 0
        self.websocket_sessions = 0
        self.websocket_frames = 0
        self._count_lock = threading.Lock()
        self._rules_lock = threading.RLock()
        self._rules: list[InterceptRule] = []
        self._rules_file: Path | None = None
        self._rules_mtime: float | None = None
        self.last_rule_error = ""
        if intercept_rules_file is not None:
            # Initial load is fail-closed: a bad file refuses startup.
            self.load_intercept_rules_file(intercept_rules_file)
        if intercept_rules is not None:
            self.set_intercept_rules(intercept_rules)


    # ------------------------------------------------- intercept rules API
    def _rules_snapshot(self) -> list[InterceptRule]:
        with self._rules_lock:
            return list(self._rules)

    def list_intercept_rules(self) -> list[dict]:
        return [r.as_dict() for r in self._rules_snapshot()]

    def export_intercept_rules(self) -> dict:
        return {"rules": self.list_intercept_rules()}

    def set_intercept_rules(self, rules) -> list[dict]:
        """Atomically replace the live rule set (list / {"rules": [...]}
        / JSON string). Any invalid rule rejects the whole set and the
        previous rules stay live."""
        parsed = parse_intercept_rules(rules)
        with self._rules_lock:
            self._rules = parsed
            self.last_rule_error = ""
        return self.list_intercept_rules()

    def add_intercept_rule(self, rule) -> dict:
        parsed = parse_intercept_rule(rule, len(self._rules_snapshot()))
        with self._rules_lock:
            if any(r.id == parsed.id for r in self._rules):
                raise ValueError(f"duplicate intercept rule id {parsed.id!r}")
            self._rules = sorted([*self._rules, parsed],
                                 key=lambda r: r.priority)
        return parsed.as_dict()

    def remove_intercept_rule(self, rule_id: str) -> bool:
        with self._rules_lock:
            before = len(self._rules)
            self._rules = [r for r in self._rules if r.id != rule_id]
            return len(self._rules) != before

    def clear_intercept_rules(self) -> None:
        with self._rules_lock:
            self._rules = []

    def load_intercept_rules(self, source) -> list[dict]:
        """Load from a dict/list/JSON string, or a path to a JSON file
        (a file source is then watched for live edits)."""
        if isinstance(source, (str, Path)) and Path(source).exists():
            return self.load_intercept_rules_file(source)
        return self.set_intercept_rules(source)

    def load_intercept_rules_file(self, path: str | Path) -> list[dict]:
        path = Path(path).expanduser()
        parsed = load_intercept_rules_file(path)   # raises if invalid
        with self._rules_lock:
            self._rules = parsed
            self._rules_file = path
            try:
                self._rules_mtime = path.stat().st_mtime
            except OSError:
                self._rules_mtime = None
            self.last_rule_error = ""
        return self.list_intercept_rules()

    def _maybe_reload_rules(self) -> None:
        """Live JSON: re-read the rules file when it changes. A bad
        edit keeps the last good set (never silently un-intercepts)."""
        if self._rules_file is None:
            return
        try:
            mtime = self._rules_file.stat().st_mtime
        except OSError as e:
            self.last_rule_error = f"rules file unreadable: {e}"
            return
        if self._rules_mtime is not None and mtime <= self._rules_mtime:
            return
        try:
            parsed = load_intercept_rules_file(self._rules_file)
        except Exception as e:
            self.last_rule_error = f"rules reload failed: {e}"
            self._rules_mtime = mtime
            return
        with self._rules_lock:
            self._rules = parsed
            self._rules_mtime = mtime
            self.last_rule_error = ""

    # ------------------------------------------------------------ lifecycle
    @property
    def address(self) -> tuple[str, int]:
        if self._sock is not None:
            host, port = self._sock.getsockname()[:2]
            return host, int(port)
        return self.bind, self.port

    @property
    def url(self) -> str:
        host, port = self.address
        return f"http://{host}:{port}"

    def start(self) -> "RecordingProxy":
        family = socket.AF_INET6 if self.bind == "::1" else socket.AF_INET
        self._sock = socket.socket(family, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.bind, self.port))
        self._sock.listen(64)
        self._sock.settimeout(0.5)
        self._thread = threading.Thread(target=self._accept_loop,
                                        daemon=True, name="zeroday-proxy")
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stopping.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._own_store:
            self.store.close()

    def serve_forever(self) -> None:
        self.start()
        try:
            while not self._stopping.is_set():
                time.sleep(0.25)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def status(self) -> dict:
        return {"url": self.url, "target": self.target,
                "scope": self.scope.as_ledger(), "mitm": self.mitm,
                "captured": self.captured, "blocked": self.blocked,
                "intercepted": self.intercepted,
                "dropped_by_rule": self.dropped_by_rule,
                "intercept_rules": [r.id for r in self._rules_snapshot()],
                "intercept_rules_file": str(self._rules_file or ""),
                "last_rule_error": self.last_rule_error,
                "websocket_sessions": self.websocket_sessions,
                "websocket_frames": self.websocket_frames,
                "ca_cert": str(self.ca.ca_cert) if self.ca else "",
                **mitm_status(self.ca.dir if self.ca else None)}

    def _emit(self, text: str) -> None:
        if self.on_event:
            try:
                self.on_event(text)
            except Exception:
                pass

    def _accept_loop(self) -> None:
        while not self._stopping.is_set():
            try:
                client, _addr = self._sock.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client,),
                             daemon=True).start()

    # -------------------------------------------------------------- handling
    def _record(self, **kw):
        ex = self.store.record(scope=self.scope, **kw)
        with self._count_lock:
            if kw.get("status") == 403 and "blocked" in (kw.get("note") or ""):
                self.blocked += 1
            else:
                self.captured += 1
        self._emit(ex.summary())
        return ex

    def _handle(self, client: socket.socket) -> None:
        client.settimeout(self.timeout)
        try:
            head, rest = _read_until(client, b"\r\n\r\n")
            if not head.strip():
                return
            method, target, headers, _ = parse_request_head(head)
            if method == "CONNECT":
                self._handle_connect(client, target, headers)
            elif is_websocket_upgrade(headers):
                self._forward_http(client, method, target, headers, b"",
                                   initial=rest)
            else:
                body = _read_body(client, headers, rest)
                self._forward_http(client, method, target, headers, body)
        except Exception:
            try:
                _send_response(client, 400, {"Content-Type": "text/plain"},
                               b"zeroday proxy: bad request\n")
            except Exception:
                pass
        finally:
            try:
                client.close()
            except Exception:
                pass

    def _absolute_url(self, target: str, headers: dict) -> str:
        if target.startswith(("http://", "https://")):
            return target
        host = headers.get("Host") or headers.get("host") or ""
        scheme = urlsplit(self.target).scheme or "http"
        path = target if target.startswith("/") else "/" + target
        return f"{scheme}://{host}{path}"

    def _forward_http(self, client, method, target, headers, body,
                      *, forced_url: str | None = None,
                      initial: bytes = b"") -> None:
        url = forced_url or self._absolute_url(target, headers)
        # Scope gate FIRST: intercept rules can never resurrect
        # out-of-scope traffic or rewrite the origin.
        if not self.scope.allows(url) or not self.scope.egress_allowed(url):
            ok, reason = self.scope.check_url(url)
            msg = (f"zeroday proxy: blocked out-of-scope {url} ({reason})\n"
                   ).encode()
            self._record(method=method, url=url, request_headers=headers,
                         request_body=body, status=403,
                         response_headers={"Content-Type": "text/plain"},
                         response_body=msg, source="proxy",
                         note="blocked out-of-scope (not forwarded)")
            _send_response(client, 403, {"Content-Type": "text/plain"}, msg)
            return
        self._maybe_reload_rules()
        decision = evaluate_intercept_rules(
            self._rules_snapshot(), method=method, url=url,
            headers=headers, body=body)
        if decision.applied:
            with self._count_lock:
                self.intercepted += 1
        intercept_note = ("intercept:" + ",".join(decision.applied)) \
            if decision.applied else ""
        if decision.action == "drop":
            rule = decision.drop_rule
            with self._count_lock:
                self.dropped_by_rule += 1
            drop_body = (rule.drop_body or "").encode()
            drop_headers = dict(rule.drop_headers) or \
                {"Content-Type": "text/plain"}
            self._record(
                method=method, url=url,
                request_headers=decision.request_headers,
                request_body=decision.request_body,
                status=rule.drop_status,
                response_headers=drop_headers if rule.drop_status else {},
                response_body=drop_body if rule.drop_status else b"",
                source="proxy",
                note=f"intercept-drop:{rule.id} (not forwarded)")
            if rule.drop_status is not None:
                _send_response(client, rule.drop_status, drop_headers,
                               drop_body)
            # No drop_status = true drop: close with no response.
            return
        if decision.delay_ms:
            time.sleep(decision.delay_ms / 1000)
        if is_websocket_upgrade(decision.request_headers):
            self._handle_websocket(client, method, url, decision,
                                   initial=initial, forced=bool(forced_url),
                                   intercept_note=intercept_note)
            return
        try:
            resp = send_request(method, url, decision.request_headers,
                                decision.request_body,
                                timeout=self.timeout,
                                upstream_ca=self.upstream_ca)
        except Exception as e:
            msg = (f"zeroday proxy: upstream failed: "
                   f"{type(e).__name__}: {redact_text(e)[:160]}\n").encode()
            self._record(method=method, url=url,
                         request_headers=decision.request_headers,
                         request_body=decision.request_body, status=502,
                         response_headers={"Content-Type": "text/plain"},
                         response_body=msg, source="proxy",
                         note=("upstream error (TLS verified, never "
                               "downgraded) " + intercept_note).strip())
            _send_response(client, 502, {"Content-Type": "text/plain"}, msg)
            return
        status, resp_headers, resp_body = apply_response_rules(
            decision, resp["status"], resp["headers"], resp["body"])
        if decision.response_delay_ms:
            time.sleep(decision.response_delay_ms / 1000)
        notes = ["mitm" if forced_url else "", intercept_note]
        if resp.get("truncated"):
            notes.append("response truncated at forward cap")
        self._record(method=method, url=url,
                     request_headers=decision.request_headers,
                     request_body=decision.request_body, status=status,
                     response_headers=resp_headers,
                     response_body=resp_body, source="proxy",
                     duration_ms=resp["duration_ms"],
                     note=" ".join(n for n in notes if n))
        _send_response(client, status, resp_headers, resp_body)

    # ---------------------------------------------------------- websocket
    def _handle_websocket(self, client, method, url, decision, *,
                          initial: bytes = b"", forced: bool = False,
                          intercept_note: str = "") -> None:
        """Relay a WebSocket upgrade + frames untouched, capturing frame
        metadata. Intercept drop/delay/request-header rules already
        applied to the handshake; frame payloads are never modified."""
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        headers = {k: v for k, v in decision.request_headers.items()
                   if k.lower() not in ("host", "content-length",
                                        "proxy-connection",
                                        "proxy-authorization")}
        authority = host if (parts.scheme, port) in \
            (("https", 443), ("http", 80)) else f"{host}:{port}"
        head_lines = [f"{method} {path} HTTP/1.1", f"Host: {authority}"]
        head_lines += [f"{k}: {v}" for k, v in headers.items()]
        request_head = ("\r\n".join(head_lines) + "\r\n\r\n").encode(
            "iso-8859-1", "replace")
        t0 = time.monotonic()
        try:
            upstream = socket.create_connection((host, port),
                                                timeout=self.timeout)
            if parts.scheme == "https":
                ctx = ssl.create_default_context(cafile=self.upstream_ca)
                ctx.set_alpn_protocols(["http/1.1"])
                upstream = ctx.wrap_socket(upstream, server_hostname=host)
            upstream.settimeout(self.timeout)
            upstream.sendall(request_head)
            resp_head, resp_rest = _read_until(upstream, b"\r\n\r\n")
            status, resp_headers, _ = parse_response_head(resp_head)
        except Exception as e:
            msg = (f"zeroday proxy: websocket upstream failed: "
                   f"{type(e).__name__}: {redact_text(e)[:160]}\n").encode()
            self._record(method=method, url=url,
                         request_headers=decision.request_headers,
                         status=502,
                         response_headers={"Content-Type": "text/plain"},
                         response_body=msg, source="proxy",
                         note=("websocket upstream error (TLS verified) "
                               + intercept_note).strip())
            try:
                _send_response(client, 502, {"Content-Type": "text/plain"},
                               msg)
            except Exception:
                pass
            return
        if status != 101:
            # Upgrade refused: relay as a normal HTTP response.
            resp_body = _read_body(upstream, resp_headers, resp_rest)
            try:
                upstream.close()
            except Exception:
                pass
            status, resp_headers, resp_body = apply_response_rules(
                decision, status, resp_headers, resp_body)
            self._record(method=method, url=url,
                         request_headers=decision.request_headers,
                         status=status, response_headers=resp_headers,
                         response_body=resp_body, source="proxy",
                         duration_ms=(time.monotonic() - t0) * 1000,
                         note=("websocket upgrade refused "
                               + intercept_note).strip())
            _send_response(client, status, resp_headers, resp_body)
            return
        # 101: response header rules may apply; status/body may not.
        for rule in decision.response_rules:
            modify = {k: v for k, v in rule.modify_response.items()
                      if k in ("headers", "remove_headers")}
            if modify:
                resp_headers, _ = _apply_modify(resp_headers, b"", modify)
        reason = "Switching Protocols"
        lines = [f"HTTP/1.1 101 {reason}"]
        lines += [f"{k}: {v}" for k, v in resp_headers.items()
                  if k.lower() not in ("content-length",
                                       "transfer-encoding")]
        client.sendall(("\r\n".join(lines) + "\r\n\r\n").encode(
            "iso-8859-1", "replace"))
        ex = self._record(
            method=method, url=url,
            request_headers=decision.request_headers, status=101,
            response_headers=resp_headers, source="proxy",
            note=("websocket upgrade " + ("mitm " if forced else "")
                  + intercept_note).strip())
        with self._count_lock:
            self.websocket_sessions += 1
        parsers = {id(client): WebSocketFrameParser("client->server"),
                   id(upstream): WebSocketFrameParser("server->client")}
        peers = {id(client): upstream, id(upstream): client}

        def capture(parser, data):
            for frame in parser.feed(data):
                try:
                    self.store.record_websocket_frame(ex.id, **frame)
                except Exception:
                    pass
                with self._count_lock:
                    self.websocket_frames += 1

        try:
            if initial:
                capture(parsers[id(client)], initial)
                upstream.sendall(initial)
            if resp_rest:
                capture(parsers[id(upstream)], resp_rest)
                client.sendall(resp_rest)
            socks = [client, upstream]
            while not self._stopping.is_set():
                readable, _, _ = select.select(socks, [], [], self.timeout)
                if not readable:
                    break
                done = False
                for sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        done = True
                        break
                    capture(parsers[id(sock)], data)
                    peers[id(sock)].sendall(data)
                if done:
                    break
        except Exception:
            pass
        finally:
            try:
                upstream.close()
            except Exception:
                pass
            self._emit(f"websocket {url} closed "
                       f"({self.websocket_frames} frames captured)")


    def _handle_connect(self, client, target, headers) -> None:
        host, _, port_s = target.rpartition(":")
        host = host.strip("[]").lower()
        try:
            port = int(port_s or 443)
        except ValueError:
            port = 443
        url = f"https://{host}:{port}/"
        if not self.scope.allows(url) or not self.scope.egress_allowed(url):
            ok, reason = self.scope.check_url(url)
            msg = (f"zeroday proxy: blocked out-of-scope CONNECT {target} "
                   f"({reason})\n").encode()
            self._record(method="CONNECT", url=url, request_headers=headers,
                         status=403, response_body=msg, source="proxy",
                         note="blocked out-of-scope CONNECT (not forwarded)")
            _send_response(client, 403, {"Content-Type": "text/plain"}, msg)
            return
        if self.mitm and self.ca is not None:
            self._handle_mitm(client, host, port, headers)
            return
        # Tunnel: relay bytes untouched, record metadata only.
        t0 = time.monotonic()
        try:
            upstream = socket.create_connection((host, port),
                                                timeout=self.timeout)
        except Exception as e:
            msg = f"zeroday proxy: connect failed: {redact_text(e)[:120]}\n".encode()
            self._record(method="CONNECT", url=url, request_headers=headers,
                         status=502, response_body=msg, source="proxy",
                         note="connect failed")
            _send_response(client, 502, {"Content-Type": "text/plain"}, msg)
            return
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        up_bytes = down_bytes = 0
        socks = [client, upstream]
        try:
            while True:
                readable, _, _ = select.select(socks, [], [], self.timeout)
                if not readable:
                    break
                done = False
                for sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        done = True
                        break
                    if sock is client:
                        upstream.sendall(data)
                        up_bytes += len(data)
                    else:
                        client.sendall(data)
                        down_bytes += len(data)
                if done:
                    break
        except Exception:
            pass
        finally:
            try:
                upstream.close()
            except Exception:
                pass
        self._record(
            method="CONNECT", url=url, request_headers=headers, status=200,
            source="proxy", duration_ms=(time.monotonic() - t0) * 1000,
            note=(f"tls tunnel metadata only (no decryption): "
                  f"{up_bytes}B up, {down_bytes}B down"))

    def _handle_mitm(self, client, host, port, headers) -> None:
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        try:
            ctx = self.ca.server_context(host)
            tls_client = ctx.wrap_socket(client, server_side=True)
        except Exception as e:
            self._record(method="CONNECT", url=f"https://{host}:{port}/",
                         request_headers=headers, status=502, source="proxy",
                         note=f"mitm TLS handshake failed: "
                              f"{type(e).__name__} (pinning or untrusted CA?)")
            return
        # One or more HTTP/1.1 requests inside the tunnel.
        buf = b""
        try:
            while True:
                head, buf = _read_until(tls_client, b"\r\n\r\n", initial=buf)
                if not head.strip():
                    return
                method, target, req_headers, _ = parse_request_head(head)
                if is_websocket_upgrade(req_headers):
                    body, initial = b"", buf
                else:
                    body, initial = _read_body(tls_client, req_headers,
                                               buf), b""
                buf = b""
                path = target if target.startswith("/") else \
                    (urlsplit(target).path or "/") + \
                    (("?" + urlsplit(target).query)
                     if urlsplit(target).query else "")
                authority = host if port == 443 else f"{host}:{port}"
                self._forward_http(tls_client, method, path, req_headers,
                                   body, initial=initial,
                                   forced_url=f"https://{authority}{path}")
                # _send_response says Connection: close; honour it.
                return
        except Exception:
            return
        finally:
            try:
                tls_client.close()
            except Exception:
                pass
