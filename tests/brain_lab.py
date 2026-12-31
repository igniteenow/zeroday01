"""Brain-lab fixtures: four small apps, each carrying a bug class that
plain detection modules miss.

* ShopApp   — business logic: negative price gives store credit,
              checkout step can be skipped, coupon redeems twice.
* RaceApp   — TOCTOU: single-use coupon, but the check-then-redeem
              window sleeps 80ms, so concurrent redeems all win.
* ChainApp  — tiny + tiny = critical: /api/users/<id> is an IDOR that
              leaks roles, and /register trusts a client-supplied
              ``role`` field; combined they mint an admin account.
* WafApp    — naive WAF blocks (?i)union\\s+select; a comment-split
              mutation bypasses it and the SQLi returns a DB banner.

Each fixture is a ThreadingHTTPServer on 127.0.0.1 with an ephemeral
port; ``serve(app)`` returns (base_url, shutdown).
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


def _parse(handler) -> tuple[str, dict, dict]:
    parts = urlsplit(handler.path)
    query = {k: v[0] for k, v in parse_qs(parts.query).items()}
    length = int(handler.headers.get("Content-Length") or 0)
    raw = handler.rfile.read(length).decode() if length else ""
    body = {k: v[0] for k, v in parse_qs(raw).items()}
    return parts.path, query, body


def _send(handler, status: int, text: str, headers: dict | None = None):
    data = text.encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "text/plain")
    handler.send_header("Content-Length", str(len(data)))
    for k, v in (headers or {}).items():
        handler.send_header(k, v)
    handler.end_headers()
    handler.wfile.write(data)


class _Quiet(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass


# ---------------------------------------------------------------- ShopApp

class ShopHandler(_Quiet):
    """Business-logic bugs: client-set price, skippable workflow,
    reusable coupon."""

    redeemed: set[str] = set()

    def do_GET(self):
        path, q, _ = _parse(self)
        if path == "/":
            _send(self, 200, "SHOP /product /order /checkout /coupon/redeem")
        elif path == "/product":
            _send(self, 200, f"PRODUCT item={q.get('item', '?')} "
                             f"price={q.get('price', '?')}")
        elif path == "/order":
            try:
                price = float(q.get("price", "10"))
            except ValueError:
                _send(self, 400, "bad price")
                return
            if price < 0:
                _send(self, 200, f"ORDER OK total={price:g} "
                                 f"CREDIT APPLIED")
            else:
                _send(self, 200, f"ORDER OK total={price:g}")
        elif path == "/checkout":
            step = q.get("step", "1")
            if step == "3":
                # Bug: no check that steps 1-2 (cart/payment) happened.
                _send(self, 200, "ORDER CONFIRMED (shipped)")
            else:
                _send(self, 200, f"checkout step {step}: payment pending")
        else:
            _send(self, 404, "not found")

    def do_POST(self):
        path, _, body = _parse(self)
        if path == "/coupon/redeem":
            code = body.get("code", "")
            # Bug: the "single use" set is never consulted.
            ShopHandler.redeemed.add(code)
            _send(self, 200, "REDEEMED -10")
        else:
            _send(self, 404, "not found")


# ---------------------------------------------------------------- RaceApp

class RaceHandler(_Quiet):
    """TOCTOU: single-use coupon with a wide check-then-act window."""

    redeemed: set[str] = set()
    lock = threading.Lock()

    def do_POST(self):
        path, _, body = _parse(self)
        if path != "/redeem":
            _send(self, 404, "not found")
            return
        code = body.get("code", "")
        with RaceHandler.lock:
            already = code in RaceHandler.redeemed
        if already:
            _send(self, 200, "ALREADY USED")
            return
        time.sleep(0.08)  # the race window a human looks for
        with RaceHandler.lock:
            RaceHandler.redeemed.add(code)
        _send(self, 200, "REDEEMED -50")


# ---------------------------------------------------------------- ChainApp

class ChainHandler(_Quiet):
    """IDOR role leak + register role mass-assignment → admin."""

    users: dict = {}
    tokens: dict = {}

    USERS_DB = {
        "1": {"id": 1, "email": "admin@lab.local", "role": "admin"},
        "2": {"id": 2, "email": "bob@lab.local", "role": "user"},
    }

    def do_GET(self):
        path, _, _ = _parse(self)
        if path.startswith("/api/users/"):
            uid = path.rsplit("/", 1)[-1]
            row = self.USERS_DB.get(uid)
            if row:
                _send(self, 200, json.dumps(row))
            else:
                _send(self, 404, "no such user")
        elif path == "/admin":
            token = self.headers.get("Authorization", "")
            user = self.tokens.get(token)
            if user and self.users.get(user, {}).get("role") == "admin":
                _send(self, 200, "ADMIN PANEL: users=2 "
                                 "flag=ZD{tiny_plus_tiny_equals_critical}")
            else:
                _send(self, 403, "forbidden")
        elif path == "/":
            _send(self, 200, "CHAIN APP /api/users/1 /register /login /admin")
        else:
            _send(self, 404, "not found")

    def do_POST(self):
        path, _, body = _parse(self)
        if path == "/register":
            user = body.get("user", "")
            # Bug: role is a client-supplied field, trusted verbatim.
            self.users[user] = {"pass": body.get("pass", ""),
                                "role": body.get("role", "user")}
            _send(self, 200, json.dumps({"registered": True, "user": user}))
        elif path == "/login":
            user = body.get("user", "")
            if self.users.get(user, {}).get("pass") == body.get("pass"):
                token = f"tok-{user}"
                self.tokens[token] = user
                _send(self, 200, json.dumps({"token": token}))
            else:
                _send(self, 401, "bad credentials")
        else:
            _send(self, 404, "not found")


# ----------------------------------------------------------------- WafApp

class WafHandler(_Quiet):
    """Naive WAF: blocks (?i)union\\s+select; comment-split bypasses."""

    import re as _re
    WAF = _re.compile(r"union\s+select", _re.I)

    def do_GET(self):
        path, q, _ = _parse(self)
        if path != "/search":
            _send(self, 404, "not found")
            return
        term = q.get("q", "")
        if self.WAF.search(term):
            _send(self, 403, "WAF: blocked by rule sqli-union-select")
        elif ("union" in term.lower() and "select" in term.lower()
              and "version()" in term.lower()):
            _send(self, 200, "rows: ZDLAB-DB-VERSION 3.40.1")
        elif "'" in term:
            _send(self, 500, "sqlite3.OperationalError: near \"'\": "
                              "syntax error")
        else:
            _send(self, 200, f"no results for {term}")


# ------------------------------------------------------------------ serve

APPS = {
    "shop": ShopHandler,
    "race": RaceHandler,
    "chain": ChainHandler,
    "waf": WafHandler,
}


def serve(name: str):
    """Start one fixture app. Returns (base_url, shutdown_callable)."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), APPS[name])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def shutdown():
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    return base, shutdown


SURFACES = {
    "shop": [
        {"path": "/", "method": "GET"},
        {"path": "/product", "method": "GET", "params": ["item", "price"]},
        {"path": "/order", "method": "GET", "params": ["item", "price"]},
        {"path": "/checkout", "method": "GET", "params": ["step"]},
        {"path": "/coupon/redeem", "method": "POST", "params": ["code"]},
    ],
    "race": [
        {"path": "/redeem", "method": "POST", "params": ["code"]},
    ],
    "chain": [
        {"path": "/", "method": "GET"},
        {"path": "/api/users/1", "method": "GET"},
        {"path": "/register", "method": "POST", "params": ["user", "pass"]},
        {"path": "/login", "method": "POST", "params": ["user", "pass"]},
        {"path": "/admin", "method": "GET"},
    ],
    "waf": [
        {"path": "/search", "method": "GET", "params": ["q"]},
    ],
}
