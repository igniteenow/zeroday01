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
    reason = {200: "OK", 403: "Forbidden", 400: "Bad Request",
              502: "Bad Gateway"}.get(status, "")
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


class RecordingProxy:
    """Threaded loopback recording proxy. ``start()``/``stop()`` for tests
    and chat; ``serve_forever()`` for the CLI."""

    def __init__(self, target: str, *, port: int = 8080,
                 bind: str = "127.0.0.1", store: TrafficStore | None = None,
                 allow_hosts: list[str] | None = None, mitm: bool = False,
                 ca_dir: str | Path | None = None,
                 upstream_ca: str | None = None, on_event=None,
                 timeout: float = 20.0) -> None:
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
        self._count_lock = threading.Lock()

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
                      *, forced_url: str | None = None) -> None:
        url = forced_url or self._absolute_url(target, headers)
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
        try:
            resp = send_request(method, url, headers, body,
                                timeout=self.timeout,
                                upstream_ca=self.upstream_ca)
        except Exception as e:
            msg = (f"zeroday proxy: upstream failed: "
                   f"{type(e).__name__}: {redact_text(e)[:160]}\n").encode()
            self._record(method=method, url=url, request_headers=headers,
                         request_body=body, status=502,
                         response_headers={"Content-Type": "text/plain"},
                         response_body=msg, source="proxy",
                         note="upstream error (TLS verified, never downgraded)")
            _send_response(client, 502, {"Content-Type": "text/plain"}, msg)
            return
        note = "mitm" if forced_url else ""
        if resp.get("truncated"):
            note = (note + " response truncated at forward cap").strip()
        self._record(method=method, url=url, request_headers=headers,
                     request_body=body, status=resp["status"],
                     response_headers=resp["headers"],
                     response_body=resp["body"], source="proxy",
                     duration_ms=resp["duration_ms"], note=note)
        _send_response(client, resp["status"], resp["headers"], resp["body"])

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
                body = _read_body(tls_client, req_headers, buf)
                buf = b""
                path = target if target.startswith("/") else \
                    (urlsplit(target).path or "/") + \
                    (("?" + urlsplit(target).query)
                     if urlsplit(target).query else "")
                authority = host if port == 443 else f"{host}:{port}"
                self._forward_http(tls_client, method, path, req_headers,
                                   body,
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
