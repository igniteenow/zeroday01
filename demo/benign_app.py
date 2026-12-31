"""Hardened negative-control fixture — the app zeroday must NOT flag.

Every classic false-positive trap is present and handled safely:
an XML/complaint endpoint returning an ordinary HTML page (">Benign<"),
missing some hardening headers, sensitive paths that redirect to login,
a URL parameter that is ignored, encoded reflection, an upload that
accepts files, and auth that rejects weak/empty credentials.
A correct hunt yields 0 confirmed vulnerabilities and 0 high/critical;
leads/hardening observations are acceptable.

Run: python demo/benign_app.py [port]   (default 5002, loopback only)
"""
from __future__ import annotations

import html
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PORT = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 5002

INDEX = """<!doctype html><html><head><title>Benign Corp</title></head><body>
<h1>Benign Corp</h1>
<form action="/search" method="get"><input name="q"><button>Search</button></form>
<form action="/login" method="post"><input name="email"><input name="password" type="password"></form>
<form action="/register" method="post"><input name="email"><input name="password" type="password"></form>
<ul>
<li><a href="/search?q=test">search</a></li>
<li><a href="/fetch?url=https://example.com">fetch</a></li>
<li><a href="/redirect?url=/home">redirect</a></li>
<li><a href="/files?path=readme.txt">files</a></li>
<li><a href="/api/users/1">user</a></li>
<li><a href="/admin">admin</a></li>
<li><a href="/upload">upload</a></li>
</ul></body></html>"""

PAGE = "<!doctype html><html><head><title>Benign</title></head><body><h1>Benign</h1><p>OK</p></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "BenignCorp/1.0"
    protocol_version = "HTTP/1.1"

    def _send(self, status, body, ctype="text/html; charset=utf-8", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        # Some hardening headers present, some deliberately absent:
        # absence must be info/hardening, never a vulnerability.
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode("utf-8", "replace") if n else ""

    def _route(self, method):
        parts = urlsplit(self.path)
        path, q = parts.path, {k: v[0] for k, v in parse_qs(parts.query).items()}
        body = self._body() if method in ("POST", "PUT", "PATCH") else ""
        if path in ("/", "/home"):
            return self._send(200, INDEX)
        if path == "/search":
            return self._send(200, f"<html><body><h1>Results</h1>"
                              f"<p>{html.escape(q.get('q', ''))}</p></body></html>")
        if path in ("/api/Complaints", "/complaint", "/xml", "/upload",
                    "/file-upload", "/b2b/v2/orders"):
            # Safely ignores XML/entities/uploads; ordinary HTML page back.
            return self._send(200, PAGE)
        if path == "/fetch":
            return self._send(200, PAGE)  # URL parameter ignored entirely
        if path == "/redirect":
            return self._send(302, "", headers={"Location": "/home"})
        if path == "/files":
            return self._send(200, "readme contents", "text/plain")
        if path.startswith("/api/users/") or path in ("/admin", "/api/protected"):
            return self._send(401, json.dumps({"error": "unauthorized"}),
                              "application/json")
        if path in ("/login", "/rest/user/login"):
            return self._send(401, json.dumps({"error": "invalid credentials"}),
                              "application/json")
        if path in ("/register", "/api/Users"):
            return self._send(400, json.dumps({"error": "validation failed"}),
                              "application/json")
        if path.startswith(("/.env", "/.git", "/support/logs", "/backup",
                            "/config", "/phpinfo", "/server-status", "/metrics")):
            return self._send(302, "", headers={"Location": "/login-page"})
        if path == "/login-page":
            return self._send(200, "<html><body><form>login "
                              "<input type=password></form></body></html>")
        return self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_GET(self): self._route("GET")
    def do_POST(self): self._route("POST")
    def do_PUT(self): self._route("PUT")
    def do_PATCH(self): self._route("PATCH")
    def do_DELETE(self): self._route("DELETE")
    def do_OPTIONS(self):
        self._send(200, "", headers={"Allow": "GET, POST"})
    def log_message(self, *args): pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
