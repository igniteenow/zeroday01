"""Raw (verbatim) HTTP transport for attacks ``requests`` cannot express.

``requests`` rewrites hop-by-hop framing. Two attack families need byte-exact
control over the wire format:

* **HTTP request smuggling** — a request whose ``Content-Length`` and
  ``Transfer-Encoding`` headers deliberately disagree, so a front-end and a
  back-end disagree about where one request ends and the next begins.
* **Race conditions / desync** — sending several requests in parallel, or
  pipelined on one connection, to exploit TOCTOU windows.

This module opens a raw ``socket`` (TLS-wrapped for https), sends the exact
bytes the caller provides, and parses one or more responses back. It never
follows redirects and never rewrites headers. It is used only against the
authorized target the agent was pointed at.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

# Fail-closed accumulation bounds: a peer that never terminates its headers
# (or streams an endless body) must not grow memory without limit.
MAX_HEADER_BYTES = 1 * 1024 * 1024   # 1 MiB of response headers
MAX_BODY_BYTES = 16 * 1024 * 1024    # 16 MiB of response body


@dataclass
class RawResponse:
    """One parsed HTTP/1.x response (status line, headers, body, raw bytes)."""

    status: int
    reason: str
    headers: dict[str, str]
    body: bytes
    raw: bytes
    elapsed: float


@dataclass
class RawExchange:
    """A single raw request and everything read back on that connection."""

    request: bytes
    responses: list[RawResponse] = field(default_factory=list)
    error: str | None = None
    elapsed: float = 0.0


def parse_responses(raw: bytes) -> list[RawResponse]:
    """Split a raw byte stream into as many HTTP responses as it contains."""
    out: list[RawResponse] = []
    pos = 0
    while pos < len(raw):
        if raw[pos : pos + 4] != b"HTTP":
            # Garbage / partial response — stop parsing.
            break
        head_end = raw.find(b"\r\n\r\n", pos)
        if head_end == -1:
            break
        head = raw[pos:head_end]
        lines = head.split(b"\r\n")
        status = 0
        reason = ""
        headers: dict[str, str] = {}
        if lines:
            parts = lines[0].split(b" ", 2)
            if len(parts) >= 2:
                try:
                    status = int(parts[1])
                except ValueError:
                    status = 0
            reason = parts[2].decode("latin1", "replace") if len(parts) >= 3 else ""
        for line in lines[1:]:
            if b":" in line:
                k, v = line.split(b":", 1)
                headers[k.decode("latin1", "replace").strip().lower()] = (
                    v.decode("latin1", "replace").strip()
                )
        body_start = head_end + 4
        body_end = len(raw)
        cl = headers.get("content-length")
        if cl is not None:
            try:
                n = int(cl)
                body_end = body_start + n
            except ValueError:
                n = 0
        elif headers.get("transfer-encoding", "").lower() == "chunked":
            # Walk chunked encoding to find the true end of this response body.
            body_end = _chunked_end(raw, body_start)
        body = raw[body_start:body_end]
        out.append(RawResponse(status, reason, headers, body, raw[pos:body_end], 0.0))
        pos = body_end
    return out


def _chunked_end(raw: bytes, start: int) -> int:
    """Given the start of a chunked body, return the offset just past it."""
    pos = start
    while True:
        line_end = raw.find(b"\r\n", pos)
        if line_end == -1:
            return pos
        try:
            size = int(raw[pos:line_end].split(b";", 1)[0].strip(), 16)
        except ValueError:
            return pos
        pos = line_end + 2
        if size == 0:
            # Trailer + terminating CRLF.
            trail = raw.find(b"\r\n\r\n", pos)
            return (trail + 4) if trail != -1 else pos
        pos += size + 2


class RawHTTP:
    """Byte-exact transport used by the smuggling and race attack modules."""

    def __init__(self, base_url: str, timeout: float = 8.0,
                 verify_tls: bool = False, budget=None) -> None:
        split = urlsplit(base_url)
        self.host = split.hostname or ""
        self.port = split.port or (443 if split.scheme == "https" else 80)
        self.scheme = split.scheme
        self.timeout = timeout
        self.verify_tls = verify_tls
        # Budget-counted (phase 6) but NOT governor-spaced: race/smuggling
        # probes are meaningless if their sends are serialized by spacing.
        # The modules themselves are serialized in parallel dispatch.
        self.budget = budget

    def _consume_budget(self) -> None:
        if self.budget is not None:
            self.budget.consume_request()

    def _connect(self) -> socket.socket:
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        if self.scheme == "https":
            ctx = ssl.create_default_context()
            if not self.verify_tls:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=self.host)
        return sock

    def exchange(self, request: bytes, read_timeout: float | None = None, drain: bool = False) -> RawExchange:
        """Send raw bytes and read the response(s).

        With ``drain=False`` (default) we stop after one complete response — the
        common case for fast probes. With ``drain=True`` we keep reading until the
        socket closes or ``read_timeout`` elapses, which is required to observe a
        second (smuggled) response on the same connection.
        """
        self._consume_budget()
        ex = RawExchange(request=request)
        sock = self._connect()
        try:
            t0 = time.monotonic()
            sock.sendall(request)
            chunks: list[bytes] = []
            sock.settimeout(read_timeout if read_timeout is not None else self.timeout)
            while True:
                try:
                    chunk = sock.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                if not drain:
                    joined = b"".join(chunks)
                    if b"\r\n\r\n" in joined:
                        break
            ex.elapsed = time.monotonic() - t0
            ex.responses = parse_responses(b"".join(chunks))
        except OSError as e:
            ex.error = str(e)
        finally:
            try:
                sock.close()
            except OSError:
                pass
        return ex

    @property
    def host_header(self) -> str:
        default = 443 if self.scheme == "https" else 80
        return self.host if self.port == default else f"{self.host}:{self.port}"


    def request(self, request: bytes, read_timeout: float | None = None) -> RawResponse | None:
        """Convenience: return the first response of an exchange (or None)."""
        ex = self.exchange(request, read_timeout=read_timeout)
        if ex.error and not ex.responses:
            return None
        return ex.responses[0] if ex.responses else None

    def connection(self, read_timeout: float | None = None) -> "RawConnection":
        """Open a persistent connection for send/read interleaving (smuggling)."""
        return RawConnection(self, read_timeout=read_timeout)

    @staticmethod
    def build(
        method: str,
        path: str,
        host: str,
        *,
        headers: list[tuple[str, str]] | None = None,
        body: bytes = b"",
        http_version: str = "HTTP/1.1",
    ) -> bytes:
        """Construct a raw request string with verbatim header control.

        ``headers`` is a list of (name, value) tuples — duplicates are
        preserved on purpose, which is exactly what smuggling probes need.
        """
        lines = [f"{method} {path} {http_version}".encode("latin1"), f"Host: {host}".encode("latin1")]
        for name, value in headers or []:
            lines.append(f"{name}: {value}".encode("latin1"))
        head = b"\r\n".join(lines) + b"\r\n\r\n"
        return head + body


class RawConnection:
    """One persistent socket where the caller interleaves send() and read().

    This is what request-smuggling detection needs: poison a connection, then
    observe that a later innocent request returns a *different* (smuggled)
    response than it would on a fresh connection.
    """

    def __init__(self, raw: "RawHTTP", read_timeout: float | None = None) -> None:
        self.raw = raw
        self.read_timeout = read_timeout if read_timeout is not None else raw.timeout
        self.sock = raw._connect()
        self.sock.settimeout(self.read_timeout)
        self.closed = False

    def send(self, request: bytes) -> RawResponse | None:
        """Send one request and read exactly one response (CL- or chunked-aware)."""
        self.raw._consume_budget()
        try:
            self.sock.sendall(request)
            data = self._read_until_headers()
            if data is None:
                # Header bytes exceeded MAX_HEADER_BYTES — fail closed.
                self.closed = True
                return None
            if not data:
                return None
            head, _, rest = data.partition(b"\r\n\r\n")
            if not head.startswith(b"HTTP"):
                return None
            lines = head.split(b"\r\n")
            parts = lines[0].split(b" ", 2)
            status = int(parts[1]) if len(parts) >= 2 else 0
            reason = parts[2].decode("latin1", "replace") if len(parts) >= 3 else ""
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if b":" in line:
                    k, v = line.split(b":", 1)
                    headers[k.decode("latin1", "replace").strip().lower()] = v.decode("latin1", "replace").strip()
            body = self._read_body(rest, headers)
            if body is None:
                # Body exceeded MAX_BODY_BYTES — fail closed.
                self.closed = True
                return None
            return RawResponse(status, reason, headers, body, data + body, 0.0)
        except (OSError, ValueError):
            # OSError: socket failure. ValueError: malformed status line
            # (int(parts[1])) — fail closed instead of escaping.
            self.closed = True
            return None

    def _read_until_headers(self) -> bytes | None:
        """Accumulate header bytes up to MAX_HEADER_BYTES.

        Returns the buffer, or None (fail closed) if the cap is exceeded so a
        peer that never terminates its headers cannot grow memory without bound.
        """
        buf = b""
        while b"\r\n\r\n" not in buf:
            if len(buf) > MAX_HEADER_BYTES:
                return None
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
        return buf

    def _read_body(self, rest: bytes, headers: dict[str, str]) -> bytes | None:
        """Read the response body up to MAX_BODY_BYTES; None if the cap is hit."""
        body = rest
        if len(body) > MAX_BODY_BYTES:
            return None
        te = headers.get("transfer-encoding", "").lower()
        if te == "chunked":
            while True:
                if len(body) > MAX_BODY_BYTES:
                    return None
                line_end = body.find(b"\r\n")
                if line_end == -1:
                    more = self._recv_more()
                    if not more:
                        break
                    body += more
                    continue
                try:
                    size = int(body[:line_end].split(b";", 1)[0].strip(), 16)
                except ValueError:
                    break
                if size == 0:
                    break
                needed = line_end + 2 + size + 2
                if needed > MAX_BODY_BYTES:
                    return None
                while len(body) < needed:
                    more = self._recv_more()
                    if not more:
                        return body
                    body += more
                    if len(body) > MAX_BODY_BYTES:
                        return None
                body = body[needed:]
                # after a 0-size chunk there may be a trailer + CRLF; stop there
        else:
            cl = headers.get("content-length")
            if cl is not None:
                try:
                    n = int(cl)
                except ValueError:
                    n = 0
                if n > MAX_BODY_BYTES:
                    return None
                while len(body) < n:
                    more = self._recv_more()
                    if not more:
                        break
                    body += more
                    if len(body) > MAX_BODY_BYTES:
                        return None
                body = body[:n]
        return body

    def _recv_more(self) -> bytes:
        try:
            return self.sock.recv(65536)
        except socket.timeout:
            return b""

    def close(self) -> None:
        if not self.closed:
            try:
                self.sock.close()
            except OSError:
                pass
            self.closed = True
