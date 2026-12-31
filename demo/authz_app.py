"""Identity-diff fixture — private records, one IDOR, one anon hole.

Loopback-only teaching target for `zeroday authz-matrix` (phase 3).
Demo credentials (fake, local only) — send as Cookie or Bearer:

    userA  session=usera-demo-session    marker alice@example.test
    userB  session=userb-demo-session    marker bob@example.test
    admin  session=admin-demo-session    marker admin@example.test

Endpoints:
    /api/public          identical for everyone (public — never flagged)
    /api/users/1         alice's private record; userB can read it (IDOR),
                         anon is denied, admin allowed
    /api/users/2         bob's private record; properly protected
                         (userA 403, anon 401, owner + admin allowed)
    /api/private/notes/1 alice's private note; anon can read it (broken
                         access), userB is denied, owner + admin allowed
    /api/admin/stats     admin only; everyone else denied

Run: python demo/authz_app.py [port]   (default 5003, loopback only)
"""
from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

PORT = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 5003

# Demo-only fake sessions -> identity name.
SESSIONS = {
    "usera-demo-session": "userA",
    "userb-demo-session": "userB",
    "admin-demo-session": "admin",
}

RECORDS = {
    "1": {"id": 1, "owner": "userA", "name": "alice",
          "email": "alice@example.test", "balance": 4200,
          "private_note": "alice-private-note"},
    "2": {"id": 2, "owner": "userB", "name": "bob",
          "email": "bob@example.test", "balance": 1300,
          "private_note": "bob-private-note"},
}

INDEX = """<!doctype html><html><head><title>Authz Demo</title></head><body>
<h1>Authz Demo</h1><ul>
<li><a href="/api/public">public</a></li>
<li><a href="/api/users/1">user 1</a></li>
<li><a href="/api/users/2">user 2</a></li>
<li><a href="/api/private/notes/1">private note 1</a></li>
<li><a href="/api/admin/stats">admin stats</a></li>
</ul></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "AuthzDemo/1.0"
    protocol_version = "HTTP/1.1"

    def _identity(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "session" and value in SESSIONS:
                return SESSIONS[value]
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return SESSIONS.get(auth[7:].strip())
        return None

    def _send(self, status, body, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _deny(self, identity):
        if identity is None:
            return self._send(401, json.dumps({"error": "unauthorized"}))
        return self._send(403, json.dumps({"error": "forbidden"}))

    def _route(self, method):
        path = urlsplit(self.path).path
        identity = self._identity()
        if path in ("/", "/home"):
            return self._send(200, INDEX, "text/html; charset=utf-8")
        if path == "/api/public":
            return self._send(200, json.dumps(
                {"message": "hello public", "service": "authz-demo"}))
        if path.startswith("/api/users/"):
            record = RECORDS.get(path.rsplit("/", 1)[-1])
            if record is None:
                return self._send(404, json.dumps({"error": "not found"}))
            if identity is None:
                return self._deny(identity)
            # The bug: record 1 checks authentication, not ownership —
            # any logged-in user (userB included) can read alice's data.
            # Record 2 is the correctly-protected control.
            if record["id"] == 2 and identity not in ("userB", "admin"):
                return self._deny(identity)
            return self._send(200, json.dumps(record))
        if path == "/api/private/notes/1":
            # The anon hole: userB is denied, but a missing session is
            # treated as trusted and alice's note is served.
            if identity == "userB":
                return self._deny(identity)
            return self._send(200, json.dumps(
                {"id": 1, "owner": "userA", "email": "alice@example.test",
                 "private_note": "alice-private-note"}))
        if path == "/api/admin/stats":
            if identity != "admin":
                return self._deny(identity)
            return self._send(200, json.dumps(
                {"owner": "admin", "email": "admin@example.test",
                 "users": 2, "revenue": 9999}))
        return self._send(404, json.dumps({"error": "not found"}))

    def do_GET(self): self._route("GET")
    def do_POST(self): self._route("POST")
    def do_PUT(self): self._route("PUT")
    def do_PATCH(self): self._route("PATCH")
    def do_DELETE(self): self._route("DELETE")
    def log_message(self, *args): pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
