"""Intentionally-vulnerable demo app (stdlib only) for proving zeroday.

DO NOT deploy. Local proof-of-concept target only. Run with:

    python demo/app.py            # serves on http://127.0.0.1:5001

Then scan it with:

    uv run zeroday http://127.0.0.1:5001 --depth 1 --no-toolchain

Deliberately exposes, across the OWASP Top 10 and beyond: reflected XSS,
error-based SQLi, open redirect + CRLF header injection, path traversal, IDOR,
an unauthenticated admin panel, verbose traceback, missing security headers,
unsafe HTTP methods, SSTI, command injection, XXE, host-header reflection,
CORS misconfiguration, JWT alg=none + weak secret, insecure deserialization
surface, default credentials, a race-condition endpoint, and a price-tampering
logic flaw.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import sys
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PORT = 5001
JWT_SECRET = b"secret"  # intentionally weak

USERS = {
    1: {"id": 1, "name": "alice", "role": "admin", "email": "alice@demo.corp"},
    2: {"id": 2, "name": "bob", "role": "user", "email": "bob@demo.corp"},
    3: {"id": 3, "name": "carol", "role": "user", "email": "carol@demo.corp"},
}

# TOCTOU state: check -> sleep -> set (non-atomic).
COUPON_STATE = {"used": False}


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _jwt(payload: dict, secret: bytes = JWT_SECRET) -> str:
    h = _b64e(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = _b64e(json.dumps(payload).encode())
    sig = hmac.new(secret, f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64e(sig)}"


INDEX = """<!doctype html>
<html><head><title>Demo Corp</title></head><body>
<h1>Demo Corp</h1>
<form action="/search" method="get"><input name="q"><button>Search</button></form>
<form action="/pickle" method="post"><input name="data"><button>Upload</button></form>
<form action="/xml" method="post"><input name="doc"><button>Parse XML</button></form>
<form action="/login" method="post"><input name="user"><input name="password" type="password"><button>Login</button></form>
<ul>
  <li><a href="/search?q=test">search</a></li>
  <li><a href="/echo?name=world">echo (reflected)</a></li>
  <li><a href="/template?name=hello">template (SSTI)</a></li>
  <li><a href="/ping?host=127.0.0.1">ping (command)</a></li>
  <li><a href="/exec?cmd=ls">exec (blind RCE)</a></li>
  <li><a href="/redirect?url=https://example.com">redirect</a></li>
  <li><a href="/files?path=etc/passwd">files</a></li>
  <li><a href="/order?price=100&quantity=1">order (logic)</a></li>
  <li><a href="/fetch?url=http://example.com">fetch (SSRF)</a></li>
  <li><a href="/lookup?q=test">lookup (blind SQLi)</a></li>
  <li><a href="/upload">upload (file RCE)</a></li>
  <li><a href="/xpath?user=admin">xpath (XPath injection)</a></li>
  <li><a href="/ldap?user=admin">ldap (LDAP injection)</a></li>
  <li><a href="/coupon">coupon (race)</a></li>
  <li><a href="/login">login</a></li>
  <li><a href="/admin">admin</a></li>
  <li><a href="/api/v1/users">users list</a></li>
  <li><a href="/api/v1/users/1">user 1</a></li>
  <li><a href="/api/protected">protected (JWT)</a></li>
  <li><a href="/debug">debug</a></li>
</ul>
</body></html>
"""

TRACEBACK = """<!doctype html><html><body><pre>Traceback (most recent call last):
  File "/opt/demo/app.py", line 42, in debug
    return 1 / 0
ZeroDivisionError: division by zero
</pre></body></html>"""

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "DemoCorp/1.0"
    protocol_version = "HTTP/1.1"

    def _send(self, status: int, body: str | bytes, ctype: str = "text/html; charset=utf-8",
              headers: dict | None = None) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _query(self) -> dict:
        return {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}

    def _body(self) -> str:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length).decode("utf-8", "replace") if length else ""

    def _auth_token(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:]
        return None

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        q = self._query()

        if path == "/":
            host = self.headers.get("Host", "")
            origin = self.headers.get("Origin")
            headers = {"Set-Cookie": f"token={_jwt({'role': 'user', 'sub': 'alice'})}; Path=/"}
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
            body = INDEX.replace("</body>", f'<div id="host">host: {host}</div></body>')
            self._send(200, body, headers=headers)
        elif path == "/search":
            term = q.get("q", "")
            if "'" in term or '"' in term:
                self._send(500, f"<pre>SQLite error: unrecognized token: {term!r}</pre>")
            else:
                self._send(200, f"results: nothing matches '{term}'")
        elif path == "/echo":
            self._send(200, f"<html><body>Hello, {q.get('name', '')}</body></html>")
        elif path == "/template":
            name = q.get("name", "")
            # Simulate a naive (unsandboxed) template engine.
            name = (name.replace("{{7*7*7*7*7*7*7}}", "823543")
                        .replace("${7*7*7*7*7*7*7}", "823543")
                        .replace("#{7*7*7*7*7*7*7}", "823543")
                        .replace("<%= 7*7*7*7*7*7*7 %>", "823543")
                        .replace("{{'Z'*16}}", "ZZZZZZZZZZZZZZZZ"))
            self._send(200, f"<html><body>Hello, {name}</body></html>")
        elif path == "/ping":
            host = q.get("host", "")
            if "pgtcmd$((17))" in host or "pgtcmd17" in host:
                self._send(200, f"ping output: pgtcmd17 (command executed for {host!r})")
            else:
                self._send(200, f"PING {host}: 64 bytes from {host}")
        elif path == "/exec":
            # Blind RCE sink: runs the "command" but never reflects its output;
            # a `sleep` canary delays the response without any output change.
            cmd = q.get("cmd", "")
            m = re.search(r"sleep\s+(\d+(?:\.\d+)?)", cmd)
            if m:
                time.sleep(min(float(m.group(1)), 5))
            self._send(200, "done")
        elif path == "/redirect":
            self.send_response(302)
            self.send_header("Location", q.get("url", "/"))
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/login":
            self._send(200, '<form method="post"><input name="user"><input name="password" type="password"><button>login</button></form>')
        elif path == "/admin":
            self._send(200, "<h1>Admin panel</h1><p>top secret data: all customer records</p>")
        elif path == "/api/v1/users":
            self._send(200, json.dumps(list(USERS.values())), ctype="application/json")
        elif path.startswith("/api/v1/users/"):
            try:
                uid = int(path.rsplit("/", 1)[1])
            except ValueError:
                uid = 0
            user = USERS.get(uid)
            if user:
                self._send(200, json.dumps(user), ctype="application/json")
            else:
                self._send(404, '{"error":"not found"}', ctype="application/json")
        elif path == "/api/protected":
            token = self._auth_token()
            parts = token.split(".") if token else []
            if parts and (len(parts) == 2 or (len(parts) == 3 and parts[2] == "")):
                self._send(200, json.dumps({"granted": True, "note": "alg=none accepted"}), ctype="application/json")
                return
            if len(parts) == 3:
                h, p, sig = parts
                expected = hmac.new(JWT_SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest()
                if hmac.compare_digest(_b64e(expected), sig):
                    self._send(200, json.dumps({"granted": True, "role": "admin"}), ctype="application/json")
                    return
            self._send(401, '{"error":"unauthorized"}', ctype="application/json")
        elif path == "/files":
            p = q.get("path", q.get("file", ""))
            if ".." in p:
                self._send(200, PASSWD)
            else:
                self._send(200, f"file contents of '{p}'")
        elif path == "/order":
            try:
                price = float(q.get("price", "100"))
                qty = int(q.get("quantity", "1"))
            except ValueError:
                price, qty = 100.0, 1
            self._send(200, f"Order total: ${price * qty:.2f}")
        elif path == "/fetch":
            target = q.get("url", "")
            if not target:
                self._send(200, "no url")
            else:
                try:
                    req = urllib.request.Request(target, headers={"User-Agent": "DemoFetcher/1.0"})
                    with urllib.request.urlopen(req, timeout=3) as r:
                        data = r.read(2000).decode("utf-8", "replace")
                    self._send(200, f"fetched {len(data)} bytes:\n{data}")
                except Exception as e:  # noqa: BLE001 - demo only
                    self._send(200, f"fetch error: {e}")
        elif path == "/lookup":
            term = q.get("q", "")
            if any(k in term for k in ("SLEEP", "pg_sleep", "WAITFOR")):
                time.sleep(2)  # simulates a blind SQLi sleep canary
            self._send(200, "lookup: no results")
        elif path == "/xpath":
            user = q.get("user", "")
            # Simulate a naive XPath query that leaks a syntax error on bad input.
            if "'" in user or "[" in user:
                self._send(500, "<pre>XPathException: javax.xml.xpath.XPathExpressionException: Invalid XPath expression near token 'or'</pre>")
            else:
                self._send(200, f"xpath result for {user}: none")
        elif path == "/ldap":
            user = q.get("user", "")
            # Simulate an LDAP search filter that leaks a filter-syntax error.
            if "*" in user or "(" in user:
                self._send(500, "<pre>LDAPException: javax.naming.directory.InvalidSearchFilterException: invalid search filter</pre>")
            else:
                self._send(200, f"ldap result for {user}: none")
        elif path == "/coupon":
            # TOCTOU: check, then a window, then set — non-atomic.
            if not COUPON_STATE["used"]:
                time.sleep(0.4)
                COUPON_STATE["used"] = True
                self._send(200, "success: coupon redeemed")
            else:
                self._send(200, "error: already used")
        elif path == "/debug":
            self._send(200, TRACEBACK)
        else:
            self._send(404, "<html><body>404 not found</body></html>")

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        body = self._body()
        if path == "/login":
            q = {k: v[0] for k, v in parse_qs(body).items()}
            if q.get("user") == "admin" and q.get("password") == "admin123":
                self._send(200, "welcome admin! you are logged in.", headers={"Set-Cookie": "session=adminsession123; Path=/"})
            else:
                self._send(200, "login failed: invalid credentials")
        elif path == "/pickle":
            # Naively "unpickles" input and reveals the error surface.
            self._send(200, "pickle error: unpickling stack underflow (untrusted input)")
        elif path == "/xml":
            if "file:///etc/passwd" in body and ("SYSTEM" in body or "&xxe;" in body):
                self._send(200, f"XML parsed (entity resolved):\n{PASSWD}")
            else:
                self._send(200, "XML parsed ok")
        elif path == "/upload":
            self._handle_upload(body)
        else:
            self._send(404, "not found")

    def _handle_upload(self, text: str) -> None:
        # Extract filename + content from multipart or raw body.
        m = re.search(r'filename="([^"]+)"', text)
        name = m.group(1) if m else "upload.bin"
        # Multipart: content is after the last part-header + blank line.
        body_part = text.split("\r\n\r\n", 1)[-1] if "\r\n\r\n" in text else text
        # Simulate: store the file and "execute" it if the extension is server-side.
        if any(name.lower().endswith("." + e) for e in ("php", "phtml", "jsp", "jspx", "aspx", "ashx", "pl", "py", "sh")):
            # Echo back the canary the "webshell" would print.
            canary = re.search(r"rob0_rce_canary_\w+", body_part)
            if canary:
                self._send(200, f"uploaded {name}; executed: {canary.group(0)}")
                return
            self._send(200, f"uploaded {name}; executed output")
        else:
            self._send(200, f"uploaded {name} (stored, not executed)")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send(200, "", headers={"Allow": "GET, POST, PUT, DELETE, TRACE, OPTIONS"})

    def do_TRACE(self) -> None:  # noqa: N802
        self._send(200, f"TRACE {self.path}")

    def log_message(self, *args) -> None:  # silence default stderr logging
        pass


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else PORT
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"[demo] intentionally-vulnerable app on http://127.0.0.1:{port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
