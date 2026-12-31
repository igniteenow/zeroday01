"""Built-in OAST canary — out-of-band proof for blind bug classes.

Blind SSRF/XXE cannot be confirmed from the response (there is none);
the only honest proof is the target itself phoning home. This module is
that phone: a loopback HTTP listener (127.0.0.1, ephemeral or configured
port) issuing a unique unguessable token per probe and recording every
callback with timestamp and source. A blind finding is confirmed ONLY on
a token-matched callback — no callback, no confirmation, it stays a lead.

Real engagements: point ``ZERODAY_OAST_BASE_URL`` (legacy alias
``PENTEST_CALLBACK_URL``) at a public base URL that reaches this listener
(tunnel / reverse proxy to 127.0.0.1:<port>); probe URLs are built on
that base while callbacks are still observed locally. The listener itself
never binds beyond loopback on its own — exposing it is the operator's
explicit choice. ``ZERODAY_OAST_PORT`` pins the port, ``ZERODAY_OAST=off``
disables the canary (blind classes then stay leads).
"""
from __future__ import annotations

import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .findings import redact_headers, redact_text

STATE_PATH = Path.home() / ".zeroday" / "oast.json"


def oast_enabled() -> bool:
    return os.environ.get("ZERODAY_OAST", "").strip().lower() not in (
        "off", "0", "false", "no")


def configured_base_url() -> str:
    return (os.environ.get("ZERODAY_OAST_BASE_URL")
            or os.environ.get("PENTEST_CALLBACK_URL") or "").rstrip("/")


def configured_port() -> int:
    try:
        return int(os.environ.get("ZERODAY_OAST_PORT") or 0)
    except ValueError:
        return 0


@dataclass
class Callback:
    token: str
    matched: bool
    label: str = ""
    method: str = "GET"
    path: str = ""
    source: str = ""
    timestamp: str = ""
    epoch: float = 0.0
    headers: dict = field(default_factory=dict)
    body: str = ""

    def as_dict(self) -> dict:
        return {"token": self.token, "matched": self.matched,
                "label": self.label, "method": self.method,
                "path": self.path, "source": self.source,
                "timestamp": self.timestamp,
                "headers": redact_headers(self.headers),
                "body": redact_text(self.body)[:500]}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _handle(self) -> None:
        length = 0
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 65536)
        except ValueError:
            length = 0
        body = self.rfile.read(length).decode("utf-8", "replace") \
            if length else ""
        self.server.oast.record(
            method=self.command, path=self.path,
            source=self.client_address[0] if self.client_address else "",
            headers=dict(self.headers), body=body)
        payload = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle
    do_PUT = _handle

    def log_message(self, *args) -> None:
        pass


class OastServer:
    """Loopback canary listener + token registry. Thread-safe."""

    def __init__(self, port: int | None = None,
                 external_base_url: str | None = None,
                 on_callback=None) -> None:
        self.requested_port = configured_port() if port is None else port
        self.external_base_url = (configured_base_url()
                                  if external_base_url is None
                                  else external_base_url.rstrip("/"))
        self.on_callback = on_callback
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._probes: dict[str, dict] = {}   # token -> {label, created}
        self._callbacks: list[Callback] = []
        self._cond = threading.Condition(self._lock)

    # ------------------------------------------------------------ lifecycle
    def start(self) -> "OastServer":
        if self._httpd is not None:
            return self
        self._httpd = ThreadingHTTPServer(
            ("127.0.0.1", self.requested_port), _Handler)
        self._httpd.oast = self
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, daemon=True,
            name="zeroday-oast")
        self._thread.start()
        self._write_state()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        self._clear_state()

    def __enter__(self) -> "OastServer":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    @property
    def running(self) -> bool:
        return self._httpd is not None

    @property
    def port(self) -> int | None:
        return self._httpd.server_address[1] if self._httpd else None

    @property
    def base_url(self) -> str:
        """Base probe URLs are built on: external base when configured
        (real engagement), else the loopback listener."""
        if self.external_base_url:
            return self.external_base_url
        return f"http://127.0.0.1:{self.port}" if self.port else ""

    # --------------------------------------------------------------- probes
    def new_probe(self, label: str = "") -> tuple[str, str]:
        """(token, callback_url) — unique unguessable token per probe, so
        a callback attributes to exactly one sink (no cross-probe FPs)."""
        if not self.running:
            self.start()
        token = secrets.token_urlsafe(18)
        with self._lock:
            self._probes[token] = {
                "label": label, "created": time.time()}
        return token, f"{self.base_url}/oast/{token}"

    def record(self, *, method: str, path: str, source: str,
               headers: dict | None = None, body: str = "") -> Callback:
        """Register one inbound callback; match against issued tokens.
        The token may arrive in the path or query (entity/fetch quirks)."""
        token = ""
        label = ""
        with self._lock:
            for known, info in self._probes.items():
                if known in path or known in (body or ""):
                    token, label = known, info.get("label", "")
                    break
            cb = Callback(
                token=token, matched=bool(token), label=label,
                method=method, path=path, source=source,
                timestamp=datetime.now(timezone.utc).isoformat(),
                epoch=time.time(), headers=headers or {}, body=body or "")
            self._callbacks.append(cb)
            self._cond.notify_all()
        if cb.matched and self.on_callback is not None:
            try:
                self.on_callback(cb)
            except Exception:
                pass
        return cb

    def hits(self, token: str) -> list[Callback]:
        with self._lock:
            return [c for c in self._callbacks
                    if c.matched and c.token == token]

    def hit(self, token: str) -> bool:
        return bool(self.hits(token))

    def wait_for(self, token: str, timeout: float = 5.0) -> Callback | None:
        deadline = time.monotonic() + max(0.0, timeout)
        with self._cond:
            while True:
                for c in self._callbacks:
                    if c.matched and c.token == token:
                        return c
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._cond.wait(remaining)

    def wait_any(self, tokens, timeout: float = 5.0) -> dict[str, Callback]:
        """Wait up to ``timeout`` for callbacks; returns {token: callback}
        for every token matched by then (early-exits when all matched)."""
        wanted = set(tokens or [])
        deadline = time.monotonic() + max(0.0, timeout)
        with self._cond:
            while True:
                found = {c.token: c for c in self._callbacks
                         if c.matched and c.token in wanted}
                if len(found) >= len(wanted):
                    return found
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return found
                self._cond.wait(remaining)

    # --------------------------------------------------------------- status
    def status(self) -> dict:
        with self._lock:
            probes = len(self._probes)
            callbacks = list(self._callbacks)
        matched = [c for c in callbacks if c.matched]
        return {
            "running": self.running,
            "listen": f"127.0.0.1:{self.port}" if self.port else None,
            "base_url": self.base_url or None,
            "external_base_url": self.external_base_url or None,
            "mode": "external" if self.external_base_url else "loopback",
            "probes_issued": probes,
            "callbacks": len(callbacks),
            "matched_callbacks": len(matched),
            "unmatched_callbacks": len(callbacks) - len(matched),
            "recent": [c.as_dict() for c in callbacks[-5:]],
        }

    def status_text(self) -> str:
        st = self.status()
        if not st["running"]:
            return ("canary: not running"
                    + (f" (external base configured: {st['external_base_url']})"
                       if st["external_base_url"] else
                       " — starts automatically on hunt, or `zeroday oast serve`"))
        lines = [f"canary: listening on {st['listen']} · base {st['base_url']} "
                 f"({st['mode']})",
                 f"probes issued: {st['probes_issued']} · callbacks: "
                 f"{st['callbacks']} ({st['matched_callbacks']} matched, "
                 f"{st['unmatched_callbacks']} unmatched)"]
        for c in st["recent"]:
            lines.append(f"  {'✓' if c['matched'] else '?'} {c['timestamp']} "
                         f"{c['method']} {c['path'][:80]} from {c['source']}"
                         + (f" [{c['label']}]" if c["label"] else ""))
        return "\n".join(lines)

    # ------------------------------------------------------------ state file
    def _write_state(self) -> None:
        try:
            STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
            STATE_PATH.write_text(json.dumps({
                "pid": os.getpid(), "port": self.port,
                "base_url": self.base_url,
                "external_base_url": self.external_base_url or None,
                "started": datetime.now(timezone.utc).isoformat(),
            }, indent=2), encoding="utf-8")
        except OSError:
            pass

    def _clear_state(self) -> None:
        try:
            data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
            if data.get("pid") == os.getpid():
                STATE_PATH.unlink(missing_ok=True)
        except Exception:
            pass


def read_state() -> dict | None:
    """State left by a running hunt/serve process, if its pid is alive."""
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return None
    pid = data.get("pid")
    if isinstance(pid, int) and pid != os.getpid():
        try:
            os.kill(pid, 0)
        except OSError:
            return None
    return data


def status_text() -> str:
    """`zeroday oast status` / chat 'canary status' (no listener started)."""
    state = read_state()
    base = configured_base_url()
    if state:
        return (f"canary: running (pid {state.get('pid')}) on "
                f"127.0.0.1:{state.get('port')} · base {state.get('base_url')}"
                + (f" · external {state['external_base_url']}"
                   if state.get("external_base_url") else ""))
    if not oast_enabled():
        return "canary: disabled (ZERODAY_OAST=off) — blind classes stay leads"
    return ("canary: not running in another process — a hunt starts it "
            "automatically; standalone: `zeroday oast serve`"
            + (f"\nexternal base configured: {base}" if base else
               "\nno external base configured (loopback only; set "
               "ZERODAY_OAST_BASE_URL for real engagements)"))
