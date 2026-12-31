"""Intentionally-vulnerable SPA/API demo (stdlib only, localhost).

DO NOT deploy. This fixture proves phase-4 input-surface depth: the
HTML shell exposes NO forms and NO links (0 input surface from HTML),
so a form/link crawler finds nothing to attack. The real surface —
register/login, search, user records, comments — exists only in the
JS bundle's fetch/axios calls, exactly like a modern SPA.

Run:  python demo/spa_app.py          # http://127.0.0.1:5002
Then: uv run zeroday http://127.0.0.1:5002 --depth 1 --no-toolchain

Deliberate bugs: error-based SQLi + reflected XSS on /api/search?q=,
unauthenticated IDOR on /api/users/<id>, secret-shaped value in the
bundle, sensitive paths that redirect to /login (grouped, not exposed).
"""
from __future__ import annotations

import json
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PORT = 5002

SHELL = """<!doctype html>
<html><head><title>SPA Demo</title></head><body>
<div id="root"></div>
<script src="/static/app.js"></script>
</body></html>
"""

BUNDLE = """
const cfg = { apiKey: "spa-fixture-secret-1234567890", env: "demo" };
async function register(email, password) {
  return fetch('/api/auth/register', {method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({email, password})});
}
async function login(email, password) {
  return fetch('/api/auth/login', {method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({email, password})});
}
async function search(q) { return fetch('/api/search?q=' + q); }
async function user(id) { return axios.get(`/api/users/${id}`); }
async function comment(body, author) {
  return axios.post('/api/comments', {body, author});
}
async function profile() { return fetch('/api/profile', {method: 'GET'}); }
const routes = [{path: '/dashboard/:id'}, {path: '/settings'}];
"""

USERS = {
    1: {"id": 1, "name": "alice", "email": "alice@spa.demo",
        "note": "alice private note"},
    2: {"id": 2, "name": "bob", "email": "bob@spa.demo",
        "note": "bob private note"},
    3: {"id": 3, "name": "carol", "email": "carol@spa.demo",
        "note": "carol private note"},
}
ACCOUNTS: dict[str, str] = {}


def _search(q: str) -> tuple[int, str]:
    """Real sqlite, string-interpolated (deliberate SQLi) + reflection."""
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE items (name TEXT)")
    db.executemany("INSERT INTO items VALUES (?)",
                   [("apple",), ("banana",), ("cherry",)])
    try:
        rows = db.execute(
            f"SELECT name FROM items WHERE name LIKE '%{q}%'").fetchall()
    except sqlite3.Error as e:
        return 500, (f"<html><body>sqlite3.OperationalError: {e} "
                     f"near \"{q}\": syntax error</body></html>")
    items = "".join(f"<li>{r[0]}</li>" for r in rows)
    # Deliberate reflected XSS: q echoed unescaped into HTML.
    return 200, (f"<html><body><h1>Results for {q}</h1>"
                 f"<ul>{items}</ul></body></html>")


class Handler(BaseHTTPRequestHandler):
    server_version = "SpaDemo/1.0"
    protocol_version = "HTTP/1.1"

    def _send(self, status, body, ctype="application/json", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json_body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") \
            if length else ""
        try:
            return json.loads(raw) if raw else {}
        except Exception:
            return {}

    def do_GET(self):  # noqa: N802
        parts = urlsplit(self.path)
        path, query = parts.path, parse_qs(parts.query)
        if path == "/":
            return self._send(200, SHELL, "text/html; charset=utf-8")
        if path == "/static/app.js":
            return self._send(200, BUNDLE, "application/javascript")
        if path == "/api/search":
            status, body = _search((query.get("q") or [""])[0])
            return self._send(status, body, "text/html; charset=utf-8")
        if path.startswith("/api/users/"):
            try:
                uid = int(path.rsplit("/", 1)[1])
            except ValueError:
                return self._send(404, json.dumps({"error": "no user"}))
            user = USERS.get(uid)
            if user is None:
                return self._send(404, json.dumps({"error": "no user"}))
            # Deliberate IDOR: any caller reads any user's private note.
            return self._send(200, json.dumps(user))
        if path == "/api/profile":
            auth = self.headers.get("Authorization") or ""
            if not auth.startswith("Bearer spa-token-"):
                return self._send(401, json.dumps({"error": "login required"}))
            return self._send(200, json.dumps({"email": "me@spa.demo"}))
        if path in ("/.env", "/.git/config", "/config.json", "/backup.sql",
                    "/admin", "/metrics"):
            return self._send(302, "", "text/html",
                              {"Location": "/login"})
        if path == "/openapi.json":
            return self._send(200, json.dumps(OPENAPI))
        # SPA fallback shell for client routes.
        return self._send(200, SHELL, "text/html; charset=utf-8")

    def do_POST(self):  # noqa: N802
        path = urlsplit(self.path).path
        body = self._json_body()
        if path == "/api/auth/register":
            email, pw = body.get("email"), body.get("password")
            if not email or not pw:
                return self._send(400, json.dumps({"error": "missing"}))
            ACCOUNTS[email] = pw
            return self._send(201, json.dumps({"ok": True, "email": email}))
        if path == "/api/auth/login":
            email, pw = body.get("email"), body.get("password")
            if ACCOUNTS.get(email) != pw or not pw:
                return self._send(401, json.dumps({"error": "bad login"}))
            token = "spa-token-" + email.replace("@", "-at-")
            return self._send(200, json.dumps(
                {"token": token, "email": email}))
        if path == "/api/comments":
            return self._send(201, json.dumps(
                {"ok": True, "body": body.get("body", "")}))
        return self._send(404, json.dumps({"error": "not found"}))

    def log_message(self, *args):
        pass


OPENAPI = {
    "openapi": "3.0.0",
    "info": {"title": "SPA Demo API", "version": "1"},
    "servers": [{"url": "/"}],
    "paths": {
        "/api/search": {"get": {"parameters": [
            {"name": "q", "in": "query"}]}},
        "/api/users/{id}": {
            "parameters": [{"name": "id", "in": "path"}],
            "get": {"security": [{"bearer": []}]}},
        "/api/comments": {"post": {"requestBody": {"content": {
            "application/json": {"schema": {
                "type": "object",
                "properties": {"body": {"type": "string"},
                               "author": {"type": "string"}}}}}}}},
    },
}


def make_server(port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else PORT
    server = make_server(port)
    print(f"SPA demo on http://127.0.0.1:{port} (Ctrl+C to stop)")
    server.serve_forever()


if __name__ == "__main__":
    main()
