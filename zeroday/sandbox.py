"""Sandboxed subprocess execution for shell / tool-creation tools.

Phase 13 hardening. Every model-issued command (``run_command``) and every
model-written script (``create_tool``) runs through here instead of a bare
``subprocess.run`` inheriting the operator's full environment:

* **Timeout, clamped.** Caller/model timeouts are clamped to
  ``[1, MAX_TIMEOUT_S]`` — a model cannot ask for a 10-hour command.
  On timeout the whole process group is killed (POSIX ``killpg``;
  Windows ``taskkill /T`` best-effort), so children do not linger.
* **Environment scrub.** The child sees an allow-list only (PATH, HOME,
  locale, temp dirs, proxy vars the recording proxy needs). LLM API keys,
  identity credentials (``ZERODAY_ID_*``), and every other secret-shaped
  variable are *never* inherited — the classic ARTEX honeypot failure was
  agent-run commands reading the operator's keys from the environment.
  Extra variables must be passed explicitly by code, and secret-shaped
  names are refused even then.
* **cwd jail.** The working directory must resolve inside a jail root
  (the engagement output dir). A requested cwd outside the jail is
  refused, not silently honored. ``HOME``/``TMPDIR`` point inside the
  jail so tools that write dotfiles stay contained.
* **Approval hook.** When an ``approve`` callback is configured it is
  consulted with a description of the exact command before anything
  spawns; a refusal (or an exception in the callback) blocks execution.
  The chat layer already gates these tools with operator yes/no; this
  hook gives the autonomous ReAct loop the same seam.
* **Output caps.** stdout/stderr are truncated to bounded tails so a
  noisy tool cannot blow up the transcript or the model's context.
* **Egress allowlist** (scorecard lose #17). When a scope is known —
  ``run_sandboxed(..., scope=...)``, :func:`set_default_egress_scope`,
  or the operator env ``ZERODAY_EGRESS_TARGET`` — the child's network
  egress is forced through a local allowlist proxy (:class:`EgressProxy`)
  that only dials hosts in scope:

  - Best mechanism wins. On Linux where ``unshare`` user+network
    namespaces actually work (probed, not assumed), the child runs in a
    fresh network namespace whose only route out is a loopback
    forwarder to the proxy over a Unix socket — raw sockets, custom
    resolvers, and proxy-env-ignoring tools get *network unreachable*,
    not a bypass. Where namespaces are unavailable (Windows, macOS,
    locked-down Linux), the proxy listens on loopback TCP and is
    injected via ``http_proxy``/``https_proxy``/``all_proxy`` env.
  - Inherited proxy variables are stripped and replaced with ours
    (``NO_PROXY`` is emptied, so an inherited loopback exemption cannot
    route around the proxy); explicit ``env_extra`` cannot override
    them back.
  - The proxy speaks ``CONNECT`` (HTTPS / arbitrary TCP to an
    allowlisted host:port) and absolute-form HTTP. Every destination is
    checked with ``Scope.allows`` and then
    ``Scope.egress_resolved_allowed`` — the hostname is resolved
    **once**, the resolved addresses are validated (loopback-only
    scopes stay loopback; metadata/private answers are refused unless
    the target itself is private), and the proxy dials a pinned
    resolved IP, never the hostname again. That is the DNS-rebinding /
    TOCTOU defense: a second, different DNS answer is never consulted.
  - Non-allowlisted destinations get ``403`` and are logged
    (``zeroday.sandbox`` logger) and recorded in the result's
    ``egress.denied`` list. If enforcement was requested but cannot be
    set up, the command is blocked — fail closed, never silently
    downgraded to unenforced.

Honest limits — read before trusting this as isolation:

* **Proxy-only mode is cooperative, not kernel enforcement.** Without a
  network namespace, a command that ignores proxy env and opens a raw
  socket (or uses its own resolver) can still egress directly; the
  scope gate on the command string and the approval prompt are the
  backstop there. Only netns mode closes the raw-socket path, and the
  result dict always names which mechanism actually ran
  (``egress.mechanism``: ``netns+proxy`` / ``proxy`` / ``none``).
* Same UID as the operator, no mount namespace. A command can still
  read any file the operator can read (absolute paths are not blocked
  by the cwd jail) and can reach filesystem Unix sockets it has
  permission for (e.g. a Docker socket) even in netns mode — abstract
  sockets and IP egress are namespace-isolated, the filesystem is not.
* The allowlist is host-based, not port-based: an allowlisted host may
  be contacted on any port (matching ``Scope.allows`` semantics).
  Loopback scopes allow any loopback port, i.e. other local services.
* No CPU/memory rlimits beyond the wall-clock timeout (POSIX
  ``RLIMIT_CPU``/``RLIMIT_FSIZE`` are set best-effort where available;
  memory limits are deliberately not set because legitimate tools
  like nuclei/sqlmap have wildly varying footprints).
* For real isolation run zeroday itself in a container/VM with only
  the engagement directory mounted and no operator credentials inside.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from urllib.parse import urlsplit

logger = logging.getLogger("zeroday.sandbox")

MAX_TIMEOUT_S = 600
DEFAULT_TIMEOUT_S = 120
STDOUT_CAP = 8000
STDERR_CAP = 2000

# Variables a child tool legitimately needs. Everything else is dropped.
_ENV_ALLOW = (
    "PATH", "PATHEXT", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT", "WINDIR", "COMSPEC",
    "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS",
    "PYTHONIOENCODING", "PYTHONUTF8",
)
# Every proxy-shaped variable a tool might honor. When egress enforcement
# is on, all of these are stripped (inherited *and* env_extra) and replaced
# with the allowlist proxy, so no inherited upstream proxy or NO_PROXY
# exemption can route around it.
_PROXY_VARS = (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "FTP_PROXY", "RSYNC_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "ftp_proxy", "rsync_proxy",
)
_SECRET_NAME_RE = re.compile(
    r"(?i)(key|token|secret|password|passwd|credential|auth|cookie|"
    r"session|private|bearer)")


def scrub_env(extra: dict | None = None, *, jail: str | None = None,
              proxy_url: str | None = None,
              egress_mechanism: str | None = None) -> dict:
    """Allow-listed child environment; secret-shaped names never pass.

    ``proxy_url=None`` keeps the legacy behavior (inherited proxy vars
    pass through for the recording proxy). Passing a URL strips every
    inherited/extra proxy variable and injects the egress allowlist
    proxy instead, with ``NO_PROXY`` emptied. Passing ``""`` strips
    proxy variables without injecting any.
    """
    env = {k: os.environ[k] for k in _ENV_ALLOW if k in os.environ}
    if jail:
        env["HOME"] = jail
        env["TMPDIR"] = jail
        env["TEMP"] = jail
        env["TMP"] = jail
        env["ZERODAY_SANDBOX_JAIL"] = jail
    for k, v in (extra or {}).items():
        if _SECRET_NAME_RE.search(str(k)):
            continue  # explicit extras still cannot smuggle secrets in
        env[str(k)] = str(v)
    if proxy_url is not None:
        for k in _PROXY_VARS:
            env.pop(k, None)
        if proxy_url:
            for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                      "http_proxy", "https_proxy", "all_proxy"):
                env[k] = proxy_url
            env["NO_PROXY"] = ""
            env["no_proxy"] = ""
        env["ZERODAY_EGRESS_PROXY"] = proxy_url
        if egress_mechanism:
            env["ZERODAY_EGRESS_MECHANISM"] = egress_mechanism
    return env


def clamp_timeout(timeout, default: int = DEFAULT_TIMEOUT_S) -> int:
    try:
        t = int(timeout)
    except (TypeError, ValueError):
        t = default
    return max(1, min(t, MAX_TIMEOUT_S))


def _resolve_jail(jail_root: str, cwd: str | None) -> tuple[str | None, str | None]:
    """(cwd, error): cwd must resolve inside jail_root (created if needed)."""
    root = os.path.realpath(jail_root)
    os.makedirs(root, exist_ok=True)
    if not cwd:
        return root, None
    candidate = (os.path.realpath(cwd) if os.path.isabs(cwd)
                 else os.path.realpath(os.path.join(root, cwd)))
    try:
        if os.path.commonpath([root, candidate]) != root:
            return None, (f"cwd {cwd!r} escapes the sandbox jail {root}")
    except ValueError:
        return None, f"cwd {cwd!r} escapes the sandbox jail {root}"
    os.makedirs(candidate, exist_ok=True)
    return candidate, None


def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        elif sys.platform.startswith("win"):
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           capture_output=True, timeout=10)
        else:
            proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _preexec(timeout: int):
    """POSIX: new session (own process group) + best-effort rlimits."""
    def _setup():  # pragma: no cover - runs in the child
        os.setsid()
        try:
            import resource
            resource.setrlimit(resource.RLIMIT_CPU,
                               (timeout + 5, timeout + 10))
            resource.setrlimit(resource.RLIMIT_FSIZE,
                               (256 * 1024 * 1024, 256 * 1024 * 1024))
        except Exception:
            pass
    return _setup


# --------------------------------------------------------------------- #
# Egress allowlist proxy
# --------------------------------------------------------------------- #

_HEADER_CAP = 65536
_CONNECT_TIMEOUT_S = 10
_RELAY_IDLE_TIMEOUT_S = 120
_MAX_PROXY_CONNS = 64


def _bracket(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _parse_authority(authority: str, default_port: int):
    """(host, port) from ``host[:port]`` / ``[v6][:port]``; None if junk."""
    authority = (authority or "").strip()
    if not authority or "@" in authority or any(c.isspace() for c in authority):
        return None
    host, port = authority, default_port
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            return None
        host, rest = authority[1:end], authority[end + 1:]
        if rest:
            if not rest.startswith(":"):
                return None
            try:
                port = int(rest[1:])
            except ValueError:
                return None
    elif authority.count(":") == 1:
        host, _, port_s = authority.partition(":")
        try:
            port = int(port_s)
        except ValueError:
            return None
    elif ":" in authority:
        host = authority  # bare IPv6 literal, default port
    if not host or not (1 <= port <= 65535):
        return None
    return host.rstrip(".").lower(), port


def _pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class EgressProxy:
    """Local allowlist proxy: the only egress path for sandboxed commands.

    Speaks ``CONNECT host:port`` and absolute-form HTTP. A destination is
    dialed only if ``scope.allows(host)`` and
    ``scope.egress_resolved_allowed`` both pass; the dial uses the pinned
    resolved IP from that single resolution, never the hostname again.
    Everything else gets ``403``, a log line, and an entry in
    :attr:`events`. Binds loopback TCP by default, or a Unix socket when
    ``unix_path`` is given (netns mode: the in-namespace forwarder bridges
    to it, and it is the child's only way out).
    """

    def __init__(self, scope, *, unix_path: str | None = None,
                 on_event=None) -> None:
        self.scope = scope
        self.unix_path = unix_path
        self.on_event = on_event
        self.events: list[dict] = []
        self._listener: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._conns: set[socket.socket] = set()
        self._lock = threading.Lock()
        self._sem = threading.BoundedSemaphore(_MAX_PROXY_CONNS)
        self.port: int | None = None

    # -- lifecycle ---------------------------------------------------- #
    @property
    def url(self) -> str | None:
        return f"http://127.0.0.1:{self.port}" if self.port else None

    @property
    def denied(self) -> list[dict]:
        return [e for e in self.events if e["decision"] == "deny"]

    def start(self) -> "EgressProxy":
        if self.unix_path:
            if os.path.exists(self.unix_path):
                os.unlink(self.unix_path)
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(self.unix_path)
            try:
                os.chmod(self.unix_path, 0o600)
            except OSError:
                pass
        else:
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))  # loopback only, never LAN
            self.port = listener.getsockname()[1]
        listener.listen(64)
        listener.settimeout(0.5)
        self._listener = listener
        self._thread = threading.Thread(
            target=self._accept_loop, name="zeroday-egress-proxy",
            daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        listener, self._listener = self._listener, None
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        with self._lock:
            conns = list(self._conns)
        for conn in conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
        if self.unix_path and os.path.exists(self.unix_path):
            try:
                os.unlink(self.unix_path)
            except OSError:
                pass

    def __enter__(self) -> "EgressProxy":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    # -- decision ----------------------------------------------------- #
    def _record(self, decision: str, host: str, port, reason: str) -> None:
        event = {"decision": decision, "host": host, "port": port,
                 "reason": reason}
        with self._lock:
            self.events.append(event)
        if decision == "deny":
            logger.warning("egress denied: %s:%s (%s)", host, port, reason)
        if self.on_event is not None:
            try:
                self.on_event(event)
            except Exception:
                pass

    def authorize(self, host: str, port: int):
        """(pinned_ips, reason): resolve-once allowlist decision.

        ``pinned_ips`` is empty when denied. The hostname is resolved
        exactly once, inside ``egress_resolved_allowed``; callers dial
        only the returned addresses.
        """
        if self.port and port == self.port and host in (
                "127.0.0.1", "localhost", "::1"):
            return [], "refusing to proxy to the egress proxy itself"
        if not self.scope.allows(_bracket(host)):
            return [], (f"{host} outside egress allowlist "
                        f"{sorted(self.scope.allowed)}")
        ok, ips, reason = self.scope.egress_resolved_allowed(
            f"http://{_bracket(host)}")
        if not ok:
            return [], reason
        return ips, "ok"

    @staticmethod
    def _dial_pinned(ips: list[str], port: int) -> socket.socket:
        """Dial a pinned resolved IP. The hostname is never re-resolved."""
        last: OSError | None = None
        for ip in ips:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(_CONNECT_TIMEOUT_S)
            try:
                if family == socket.AF_INET6:
                    sock.connect((ip, port, 0, 0))
                else:
                    sock.connect((ip, port))
                return sock
            except OSError as e:
                last = e
                sock.close()
        raise last or OSError("no pinned addresses to dial")

    # -- serving ------------------------------------------------------ #
    def _accept_loop(self) -> None:
        while self._listener is not None:
            try:
                conn, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if not self._sem.acquire(blocking=False):
                self._reply(conn, 503, "egress proxy busy")
                conn.close()
                continue
            with self._lock:
                self._conns.add(conn)
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    @staticmethod
    def _reply(conn: socket.socket, status: int, message: str) -> None:
        reason = {400: "Bad Request", 403: "Forbidden",
                  502: "Bad Gateway", 503: "Service Unavailable"}.get(
                      status, "Error")
        body = f"zeroday egress: {message}\n".encode()
        try:
            conn.sendall(
                f"HTTP/1.1 {status} {reason}\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n".encode() + body)
        except OSError:
            pass

    def _handle(self, conn: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            conn.settimeout(30)
            raw = b""
            while b"\r\n\r\n" not in raw and len(raw) <= _HEADER_CAP:
                chunk = conn.recv(16384)
                if not chunk:
                    return
                raw += chunk
            if b"\r\n\r\n" not in raw:
                self._reply(conn, 400, "request headers too large/incomplete")
                return
            head, _, rest = raw.partition(b"\r\n\r\n")
            lines = head.decode("iso-8859-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) != 3:
                self._reply(conn, 400, "malformed request line")
                return
            method, target, version = parts
            headers = []
            for line in lines[1:]:
                if ":" in line:
                    name, _, value = line.partition(":")
                    headers.append((name.strip(), value.strip()))
            header_map = {n.lower(): v for n, v in headers}

            if method.upper() == "CONNECT":
                parsed = _parse_authority(target, 443)
                if parsed is None:
                    self._record("deny", target, None, "unparseable CONNECT")
                    self._reply(conn, 400, "unparseable CONNECT authority")
                    return
                host, port = parsed
                ips, reason = self.authorize(host, port)
                if not ips:
                    self._record("deny", host, port, reason)
                    self._reply(conn, 403, f"blocked {host}:{port} — {reason}")
                    return
                try:
                    upstream = self._dial_pinned(ips, port)
                except OSError as e:
                    self._record("error", host, port, f"dial failed: {e}")
                    self._reply(conn, 502, f"cannot reach {host}:{port}")
                    return
                self._record("allow", host, port, f"pinned {ips}")
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)
                self._relay(conn, upstream)
                return

            # Plain HTTP: absolute-form (proxy style) or origin-form+Host.
            if "://" in target:
                split = urlsplit(target)
                if split.scheme.lower() != "http":
                    self._record("deny", split.hostname or target, None,
                                 "non-http absolute-form; use CONNECT")
                    self._reply(conn, 403,
                                "only http absolute-form or CONNECT")
                    return
                host = (split.hostname or "").lower()
                try:
                    port = split.port or 80
                except ValueError:
                    port = -1
                path = split.path or "/"
                if split.query:
                    path += "?" + split.query
            else:
                parsed = _parse_authority(header_map.get("host", ""), 80)
                if parsed is None:
                    self._reply(conn, 400, "missing/unparseable Host")
                    return
                host, port = parsed
                path = target or "/"
            if not host or not (1 <= port <= 65535):
                self._record("deny", host or target, port, "unparseable host")
                self._reply(conn, 400, "unparseable destination")
                return
            ips, reason = self.authorize(host, port)
            if not ips:
                self._record("deny", host, port, reason)
                self._reply(conn, 403, f"blocked {host}:{port} — {reason}")
                return
            try:
                upstream = self._dial_pinned(ips, port)
            except OSError as e:
                self._record("error", host, port, f"dial failed: {e}")
                self._reply(conn, 502, f"cannot reach {host}:{port}")
                return
            self._record("allow", host, port, f"pinned {ips}")
            forwarded = [f"{method} {path} {version}"]
            for name, value in headers:
                if name.lower() in ("proxy-authorization",
                                    "proxy-connection", "connection"):
                    continue
                forwarded.append(f"{name}: {value}")
            if "host" not in header_map:
                forwarded.append(f"Host: {_bracket(host)}:{port}")
            forwarded.append("Connection: close")
            upstream.sendall(
                ("\r\n".join(forwarded) + "\r\n\r\n").encode("iso-8859-1")
                + rest)
            self._relay(conn, upstream)
        except (OSError, UnicodeError):
            pass
        finally:
            for sock in (upstream, conn):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
            with self._lock:
                self._conns.discard(conn)
            self._sem.release()

    @staticmethod
    def _relay(conn: socket.socket, upstream: socket.socket) -> None:
        conn.settimeout(_RELAY_IDLE_TIMEOUT_S)
        upstream.settimeout(_RELAY_IDLE_TIMEOUT_S)
        thread = threading.Thread(target=_pump, args=(conn, upstream),
                                  daemon=True)
        thread.start()
        _pump(upstream, conn)
        # Unblock the other direction instead of waiting out its timeout.
        for sock in (conn, upstream):
            try:
                sock.shutdown(socket.SHUT_RD)
            except OSError:
                pass
        thread.join(timeout=2)


# --------------------------------------------------------------------- #
# Mechanism detection: netns (kernel) if it really works, else proxy
# --------------------------------------------------------------------- #

_LO_UP_SNIPPET = r"""
def _lo_up():
    import fcntl, socket, struct
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    req = struct.pack("16sh", b"lo", 0)
    flags = struct.unpack("16sh", fcntl.ioctl(s.fileno(), 0x8913, req))[1]
    # IFF_UP | IFF_RUNNING
    fcntl.ioctl(s.fileno(), 0x8914, struct.pack("16sh", b"lo", flags | 1 | 64))
"""

# Probed inside the namespace: lo must come up and loopback must work,
# otherwise the forwarder the child depends on cannot run either.
_NETNS_PROBE = _LO_UP_SNIPPET + r"""
import socket
_lo_up()
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
cli = socket.create_connection(srv.getsockname(), timeout=5)
conn, _ = srv.accept(); cli.sendall(b"x"); assert conn.recv(1) == b"x"
"""

# Runs inside the network namespace: brings lo up, listens on loopback,
# bridges every connection over the Unix socket to the parent-process
# EgressProxy (the only way out), then execs the real command as a child
# and exits with its status. Pre-spawn failures exit 126 with a marker.
_NETNS_HELPER = _LO_UP_SNIPPET + r"""
import os, socket, subprocess, sys, threading

def _fail(msg):
    sys.stderr.write("zeroday-egress-helper: " + msg + "\n")
    sys.exit(126)

def _pump(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def _main():
    unix_path, port = sys.argv[1], int(sys.argv[2])
    argv = sys.argv[4:]  # sys.argv[3] == "--"
    try:
        _lo_up()
    except Exception as e:
        _fail(f"cannot bring loopback up: {e}")
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind(("127.0.0.1", port))
        listener.listen(64)
    except OSError as e:
        _fail(f"cannot bind egress forwarder: {e}")
    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            def handle(conn=conn):
                try:
                    up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    up.connect(unix_path)
                except OSError:
                    conn.close()
                    return
                threading.Thread(target=_pump, args=(conn, up),
                                 daemon=True).start()
                _pump(up, conn)
                conn.close(); up.close()
            threading.Thread(target=handle, daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    try:
        rc = subprocess.run(argv).returncode
    except OSError as e:
        _fail(f"cannot exec command: {e}")
    sys.exit(rc if rc >= 0 else 128 - rc)

_main()
"""


def _probe_netns():
    """(unshare_prefix, detail): probe, don't assume. None = unavailable."""
    if not sys.platform.startswith("linux"):
        return None, f"network namespaces need Linux (this is {sys.platform})"
    unshare = shutil.which("unshare")
    if not unshare:
        return None, "unshare(1) not found"
    detail = "unshare probe failed"
    # -Urn: unprivileged user+net namespace, current user mapped to root
    # inside (files it creates in the jail stay owned by the operator).
    # -n alone: already-root operators where userns is disabled.
    for flags in (["-Urn"], ["-n"]):
        try:
            proc = subprocess.run(
                [unshare, *flags, sys.executable, "-c", _NETNS_PROBE],
                capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired) as e:
            detail = f"unshare {' '.join(flags)} probe error: {e}"
            continue
        if proc.returncode == 0:
            return [unshare, *flags], f"unshare {' '.join(flags)} verified"
        detail = (f"unshare {' '.join(flags)} probe failed: "
                  f"{(proc.stderr or '').strip()[:160]}")
    return None, detail


_MECHANISM_CACHE: dict | None = None


def detect_egress_mechanism(force: bool = False) -> dict:
    """Best available egress mechanism on this machine (cached probe).

    Returns ``{mechanism, netns_available, unshare_prefix, detail}``
    where mechanism is ``netns+proxy`` (kernel-enforced) or ``proxy``
    (cooperative, proxy-env based).
    """
    global _MECHANISM_CACHE
    if _MECHANISM_CACHE is None or force:
        prefix, detail = _probe_netns()
        _MECHANISM_CACHE = {
            "mechanism": "netns+proxy" if prefix else "proxy",
            "netns_available": bool(prefix),
            "unshare_prefix": prefix,
            "detail": detail,
        }
    return dict(_MECHANISM_CACHE)


# --------------------------------------------------------------------- #
# Scope resolution: explicit > registered default > operator env
# --------------------------------------------------------------------- #

_DEFAULT_SCOPE = None


def set_default_egress_scope(scope) -> None:
    """Register the engagement scope every sandboxed command inherits.

    Accepts a ``Scope``, a target string/URL, or ``None`` to clear.
    Callers that already hold the engagement scope (agent_shell) can
    register it once instead of threading it through every call; an
    explicit ``scope=`` on :func:`run_sandboxed` still wins.
    """
    global _DEFAULT_SCOPE
    _DEFAULT_SCOPE = _coerce_scope(scope) if scope is not None else None


def _coerce_scope(scope):
    if scope is None or hasattr(scope, "allows"):
        return scope
    from .scope import Scope
    extra = [h.strip() for h in
             os.environ.get("ZERODAY_EGRESS_EXTRA", "").split(",")
             if h.strip()]
    return Scope.from_target(str(scope), extra_allowed=extra or None)


def _resolve_scope(explicit):
    """Explicit scope, else registered default, else operator env target.

    The env fallback (``ZERODAY_EGRESS_TARGET``) is read from the
    *operator* process only — it is not in the child env allow-list, so
    a sandboxed command cannot widen its own egress.
    """
    if explicit is not None:
        return _coerce_scope(explicit)
    if _DEFAULT_SCOPE is not None:
        return _DEFAULT_SCOPE
    target = os.environ.get("ZERODAY_EGRESS_TARGET", "").strip()
    if target:
        return _coerce_scope(target)
    return None


def _free_loopback_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run_sandboxed(command, *, jail_root: str, cwd: str | None = None,
                  timeout=None, approve=None, description: str = "",
                  env_extra: dict | None = None, scope=None,
                  egress: str | None = None) -> dict:
    """Run ``command`` (str = shell, list = argv, no shell) in the jail.

    ``scope`` (a ``Scope`` or target string) turns on egress allowlist
    enforcement; without it, a registered default scope
    (:func:`set_default_egress_scope`) or ``ZERODAY_EGRESS_TARGET`` is
    used, and with none of those the command runs unenforced exactly as
    before. ``egress`` is ``"auto"`` (default: netns+proxy where the
    namespace probe passes, else proxy), ``"netns"``, ``"proxy"``, or
    ``"off"``; requesting ``netns``/``proxy`` without a scope, or
    ``netns`` where namespaces do not work, blocks the command
    (fail closed). The result always carries an ``egress`` dict naming
    the mechanism that actually ran and any denied destinations.

    Returns ``{exit, stdout, stderr, timeout_s, cwd, sandboxed: True,
    egress: {...}}`` or ``{blocked: True, error, egress: {...}}`` when
    approval/jail/egress checks refuse. Never raises for ordinary
    command failure.
    """
    timeout_s = clamp_timeout(timeout)
    egress_info: dict = {"mechanism": "none", "enforced": False,
                         "denied": [], "allowed": 0}
    workdir, err = _resolve_jail(jail_root, cwd)
    if err or workdir is None:
        return {"blocked": True, "error": f"sandbox jail: {err}",
                "exit": -1, "sandboxed": True, "egress": egress_info}

    mode = (egress or os.environ.get("ZERODAY_EGRESS_MODE")
            or "auto").strip().lower()
    if mode not in ("auto", "proxy", "netns", "off"):
        return {"blocked": True,
                "error": f"sandbox egress: unknown mode {mode!r}",
                "exit": -1, "sandboxed": True, "egress": egress_info}
    try:
        resolved_scope = _resolve_scope(scope) if mode != "off" else None
    except ValueError as e:
        return {"blocked": True,
                "error": f"sandbox egress: unparseable scope: {e}",
                "exit": -1, "sandboxed": True, "egress": egress_info}
    if mode in ("proxy", "netns") and resolved_scope is None:
        return {"blocked": True,
                "error": (f"sandbox egress: egress={mode!r} requires a "
                          "scope (scope=, set_default_egress_scope(), or "
                          "ZERODAY_EGRESS_TARGET) — refusing unenforced"),
                "exit": -1, "sandboxed": True, "egress": egress_info}

    mechanism = "none"
    unshare_prefix = None
    if resolved_scope is not None:
        detected = detect_egress_mechanism()
        egress_info["detail"] = detected["detail"]
        if mode == "proxy":
            mechanism = "proxy"
        elif detected["netns_available"]:
            mechanism = "netns+proxy"
            unshare_prefix = detected["unshare_prefix"]
        elif mode == "netns":
            return {"blocked": True,
                    "error": ("sandbox egress: netns requested but "
                              f"unavailable ({detected['detail']}) — "
                              "refusing to downgrade silently"),
                    "exit": -1, "sandboxed": True, "egress": egress_info}
        else:
            mechanism = "proxy"
        egress_info.update({
            "mechanism": mechanism, "enforced": True,
            "scope_allowed": sorted(resolved_scope.allowed),
        })

    if approve is not None:
        try:
            ok = bool(approve({
                "command": command if isinstance(command, str)
                else " ".join(str(a) for a in command),
                "cwd": workdir, "timeout_s": timeout_s,
                "description": description or "sandboxed command",
                "egress_mechanism": mechanism,
                "scope_allowed": egress_info.get("scope_allowed")}))
        except Exception:
            ok = False  # a broken approval hook fails closed
        if not ok:
            return {"blocked": True,
                    "error": "sandbox approval refused — command not run",
                    "exit": -1, "sandboxed": True, "egress": egress_info}

    proxy: EgressProxy | None = None
    proxy_url: str | None = None
    unix_dir: str | None = None
    spawn_command = command
    shell = isinstance(command, str)
    try:
        if resolved_scope is not None:
            if mechanism == "netns+proxy":
                # Short path: Unix socket paths cap at ~108 bytes.
                unix_dir = tempfile.mkdtemp(prefix="zd-egress-")
                unix_path = os.path.join(unix_dir, "proxy.sock")
                proxy = EgressProxy(resolved_scope, unix_path=unix_path)
                proxy.start()
                inside_port = _free_loopback_port()
                proxy_url = f"http://127.0.0.1:{inside_port}"
                argv = ([shutil.which("sh") or "/bin/sh", "-c", command]
                        if shell else [str(a) for a in command])
                spawn_command = [
                    *unshare_prefix, sys.executable, "-c", _NETNS_HELPER,
                    unix_path, str(inside_port), "--", *argv]
                shell = False
            else:
                proxy = EgressProxy(resolved_scope)
                proxy.start()
                proxy_url = proxy.url
            egress_info["proxy"] = proxy_url

        kwargs: dict = {
            "stdout": subprocess.PIPE, "stderr": subprocess.PIPE,
            "text": True, "cwd": workdir,
            "env": scrub_env(env_extra, jail=workdir, proxy_url=proxy_url,
                             egress_mechanism=mechanism
                             if resolved_scope is not None else None),
            "stdin": subprocess.DEVNULL,
        }
        if os.name == "posix":
            kwargs["preexec_fn"] = _preexec(timeout_s)
        elif sys.platform.startswith("win"):
            kwargs["creationflags"] = getattr(
                subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        try:
            proc = subprocess.Popen(spawn_command, shell=shell, **kwargs)
        except Exception as e:
            return {"exit": -1, "error": f"{type(e).__name__}: {e}",
                    "sandboxed": True, "egress": egress_info}
        try:
            stdout, stderr = proc.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            _kill_tree(proc)
            try:
                stdout, stderr = proc.communicate(timeout=5)
            except Exception:
                stdout, stderr = "", ""
            return {"exit": -1, "error": f"timed out after {timeout_s}s",
                    "stdout": (stdout or "")[-STDOUT_CAP:],
                    "stderr": (stderr or "")[-STDERR_CAP:],
                    "timeout_s": timeout_s, "cwd": workdir,
                    "sandboxed": True, "egress": egress_info}
        return {"exit": proc.returncode,
                "stdout": (stdout or "")[-STDOUT_CAP:],
                "stderr": (stderr or "")[-STDERR_CAP:],
                "timeout_s": timeout_s, "cwd": workdir,
                "sandboxed": True, "egress": egress_info}
    except Exception as e:
        # Egress setup failure must fail closed, not run unenforced.
        if resolved_scope is not None:
            return {"blocked": True,
                    "error": (f"sandbox egress setup failed "
                              f"({type(e).__name__}: {e}) — command not run"),
                    "exit": -1, "sandboxed": True, "egress": egress_info}
        raise
    finally:
        if proxy is not None:
            egress_info["denied"] = proxy.denied
            egress_info["allowed"] = sum(
                1 for e in proxy.events if e["decision"] == "allow")
            proxy.stop()
        if unix_dir:
            shutil.rmtree(unix_dir, ignore_errors=True)
