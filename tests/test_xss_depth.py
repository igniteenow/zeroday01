"""XSS depth: CSP bypass, cross-site imaging (OAST), client-side
sanitization bypass, DOM/reflected browser execution.

Mock-HTTP only — a stateful fake app reproducing the relevant behaviours
(profile page CSP built from image URL, cookie-auth profile, registration
field stored raw, one-pass feedback sanitizer). No live target.
"""

from __future__ import annotations

import json
import re
import urllib.parse

from zeroday.attack import AttackContext, get_module
from zeroday.attacks.browser import (SANITIZER_BYPASS_PAYLOADS,
                                     browser_visit_payloads, bypass_payload)


class FakeResp:
    def __init__(self, body="", status=200, headers=None):
        self.status_code = status
        self.headers = headers or {"Content-Type": "application/json"}
        self.text = body if isinstance(body, str) else json.dumps(body)

    def json(self):
        return json.loads(self.text)


class FakeApp:
    """Stateful fake: users, profile image/username, CSP-from-image-URL."""

    def __init__(self, base, *, sink=True, csp_injectable=True,
                 external_images=True, sanitize_username=False):
        self.base_url = base
        self.sink = sink
        self.csp_injectable = csp_injectable
        self.external_images = external_images
        self.sanitize_username = sanitize_username
        self.users = {}          # email -> record
        self.tokens = {}         # token -> email
        self.feedback = []
        self.requests = []       # (method, path, headers, body-dict)
        self._n = 0

    # -- helpers ---------------------------------------------------------
    def _user(self, headers):
        tok = (headers or {}).get("Authorization", "").replace("Bearer ", "")
        if not tok and headers and "token=" in headers.get("Cookie", ""):
            tok = headers["Cookie"].split("token=", 1)[1].split(";")[0]
        email = self.tokens.get(tok)
        return self.users.get(email) if email else None

    @staticmethod
    def _field(kw, name):
        for key in ("data", "json"):
            if isinstance(kw.get(key), dict) and name in kw[key]:
                return kw[key][name]
        files = kw.get("files") or {}
        if name in files:
            v = files[name]
            return v[1] if isinstance(v, tuple) else v
        return None

    # -- HTTP ------------------------------------------------------------
    def get(self, url, headers=None, **kw):
        path = urllib.parse.urlsplit(url).path
        self.requests.append(("GET", path, headers or {}, {}))
        if path == "/":
            return FakeResp('<html><script src="/main.js"></script></html>',
                            headers={"Content-Type": "text/html"})
        if path == "/main.js":
            code = ("el.innerHTML = location.search + user.username;"
                    if self.sink else "el.textContent = user.name;")
            return FakeResp(code, headers={"Content-Type": "text/javascript"})
        if path == "/api/Users":
            return FakeResp({"data": []})
        if path == "/api/Feedbacks":
            return FakeResp({"data": self.feedback})
        if path == "/rest/user/whoami":
            user = self._user(headers)
            if not user:
                return FakeResp({"error": "unauth"}, 401)
            return FakeResp({"user": {"email": user["email"],
                                      "username": user.get("username", "")}})
        if path == "/profile":
            user = self._user(headers)
            if not user:
                return FakeResp("<html>login</html>", 401,
                                {"Content-Type": "text/html"})
            img = user.get("imageUrl", "")
            csp = "default-src 'self'; img-src 'self'"
            if self.csp_injectable and img:
                csp += " " + img
            body = (f"<html><img src=\"{img}\">"
                    f"<h1>{user.get('username', '')}</h1></html>")
            return FakeResp(body, headers={
                "Content-Type": "text/html",
                "Content-Security-Policy": csp})
        if path == "/redirect":
            # Substring allowlist (live behaviour): any `to` containing an
            # allowlisted URL redirects, even to a cross-domain prefix.
            to = urllib.parse.parse_qs(
                urllib.parse.urlsplit(url).query).get("to", [""])[0]
            if "github.com/juice-shop/juice-shop" in to:
                return FakeResp("", 302, {"Location": to})
            return FakeResp({"error": "not acceptable"}, 406)
        if path.startswith("/rest/track-order/"):
            tid = urllib.parse.unquote(path.rsplit("/", 1)[1])
            return FakeResp({"data": {"id": tid, "status": "shipped"}})
        return FakeResp({"error": "not found"}, 404)

    def post(self, url, headers=None, **kw):
        path = urllib.parse.urlsplit(url).path
        body = kw.get("json") or kw.get("data") or {}
        self.requests.append(("POST", path, headers or {}, body))
        if path in ("/api/Users", "/rest/user/register"):
            email = body.get("email", "")
            if email in self.users:
                return FakeResp({"error": "exists"}, 400)
            self.users[email] = dict(body)
            return FakeResp({"status": "success"}, 201)
        if path == "/rest/user/login":
            email = body.get("email", "")
            if email not in self.users:
                return FakeResp({"error": "no"}, 401)
            self._n += 1
            token = f"tok{self._n}"
            self.tokens[token] = email
            return FakeResp({"authentication": {"token": token}})
        if path == "/api/Feedbacks":
            comment = body.get("comment", "")
            # One-pass sanitizer: strips the inner tag, re-forming it.
            self.feedback.append(
                {"comment": comment.replace("<<iframe>iframe", "<iframe")})
            return FakeResp({"status": "success"}, 201)
        if path == "/profile/image/url":
            user = self._user(headers)
            if not user:
                return FakeResp({"error": "unauth"}, 401)
            value = self._field(kw, "imageUrl") or ""
            if not self.external_images and (
                    "cataas" in value or "oast" in value
                    or value.startswith("//")):
                return FakeResp({"error": "blocked"}, 400)
            user["imageUrl"] = value
            # Live endpoint redirects (302) on success — and can 500
            # when its server-side fetch fails — yet stores the value.
            # Modules must verify storage by readback, not status.
            return FakeResp("", 302, {"Location": "/profile"})
        if path == "/profile":
            user = self._user(headers)
            if not user:
                return FakeResp({"error": "unauth"}, 401)
            value = self._field(kw, "username") or ""
            if self.sanitize_username:
                # Live one-pass stripper: eats "<tag" + next two chars
                # ("<script>alert" -> "lert", "<b>hello" -> "ello").
                value = re.sub(r"<[A-Za-z0-9][^\s>]*..", "", value,
                               flags=re.S)
            user["username"] = value
            return FakeResp("", 302, {"Location": "/profile"})
        return FakeResp({"error": "not found"}, 404)


class FakeBrowser:
    """Executes a payload iff the URL carries an active bypass shape, or
    (for /profile) the app state would execute: script username + CSP
    unsafe-inline."""

    def __init__(self, app=None, leak=False):
        self.app = app
        self.leak = leak
        self.flag = 0
        self.visited = []

    def detect_dom_xss(self, surface):
        return []

    def _goto(self, url, settle_ms=2000, fresh=False):
        self.visited.append(url)
        self.flag = 1 if self.leak else 0
        decoded = urllib.parse.unquote(url)
        if "__zd_xss_hit" in decoded and (
                "javascript:" in decoded or "onerror" in decoded
                or "onload" in decoded):
            self.flag = 1
        if self.app is not None and url.endswith("/profile"):
            for user in self.app.users.values():
                if ("<script>" in user.get("username", "")
                        and "unsafe-inline" in user.get("imageUrl", "")):
                    self.flag = 1
        return True

    def evaluate(self, js):
        if "__zd_xss_hit" in js:
            return self.flag
        return None


class FakeOast:
    def __init__(self, app):
        self.app = app
        self.token = "oasttok123"
        self.url = "http://127.0.0.1:9999/oast/oasttok123"

    def new_probe(self, label=""):
        return self.token, self.url

    def wait_for(self, token, timeout=5.0):
        # Callback iff some profile now points at the canary (render fetch).
        for user in self.app.users.values():
            if token in user.get("imageUrl", ""):
                return type("CB", (), {"method": "GET",
                                       "path": f"/oast/{token}",
                                       "source": "127.0.0.1"})()
        return None


def _ctx(app, browser=None, oast=None):
    return AttackContext(client=app, surface=[], endpoints=[], info={},
                         target=app.base_url, browser=browser, oast=oast)


# ---------------------------------------------------------------- payloads

def test_bypass_payload_parent_flag_for_iframe():
    p = bypass_payload(SANITIZER_BYPASS_PAYLOADS[0])
    assert "javascript:parent.__zd_xss_hit=1;alert(`xss`)" in p
    p2 = bypass_payload(SANITIZER_BYPASS_PAYLOADS[1])
    assert 'onerror="window.__zd_xss_hit=1;alert(`xss`)"' in p2


def test_browser_visit_negative_control_leak_blocks_proof():
    hit = browser_visit_payloads(FakeBrowser(leak=True), "http://t1.local",
                                 ["/#/search?q={payload}"])
    assert hit is None


def test_browser_visit_executes_bypass_payload():
    hit = browser_visit_payloads(FakeBrowser(), "http://t2.local",
                                 ["/#/search?q={payload}"])
    assert hit is not None and "javascript:" in hit["payload"]


# ---------------------------------------------------------------- DOM XSS

def test_dom_xss_browser_bypass_confirmed():
    app = FakeApp("http://dom.local")
    findings = get_module("dom_xss").run(_ctx(app, browser=FakeBrowser()))
    assert any(f.confidence == "confirmed" and "DOM XSS" in f.title
               for f in findings)


def test_dom_xss_no_browser_stays_suspected():
    app = FakeApp("http://dom2.local")  # bundle has innerHTML+username
    findings = get_module("dom_xss").run(_ctx(app))
    assert all(f.confidence != "confirmed" for f in findings)


# ------------------------------------------------------------ reflected XSS

def test_reflected_track_route_browser_confirmed():
    app = FakeApp("http://refl.local")
    findings = get_module("reflected_xss_html").run(_ctx(app, browser=FakeBrowser()))
    assert len(findings) == 1
    assert findings[0].confidence == "confirmed"
    assert "Reflected XSS" in findings[0].title


def test_reflected_json_only_is_suspected_never_confirmed():
    app = FakeApp("http://refl2.local")
    findings = get_module("reflected_xss_html").run(_ctx(app))
    assert findings, "track-order JSON reflection + sink should be a lead"
    assert all(f.confidence == "suspected" for f in findings)


# ------------------------------------------------- client-side stored XSS

def test_api_xss_runs_client_side_even_after_server_side_hit():
    app = FakeApp("http://api.local", sink=True)
    findings = get_module("api_xss").run(_ctx(app))
    titles = [f.title for f in findings]
    assert any("Server-side XSS protection bypass" in t for t in titles)
    client = [f for f in findings if "Client-side XSS protection" in f.title]
    assert client and client[0].confidence == "confirmed"  # sink evidence


def test_client_side_stored_json_without_sink_is_lead():
    app = FakeApp("http://api2.local", sink=False)
    findings = get_module("api_xss").run(_ctx(app))
    client = [f for f in findings if "Client-side XSS protection" in f.title]
    assert client and client[0].confidence == "suspected"


# ------------------------------------------------------- cross-site imaging

def test_cross_site_imaging_oast_callback_confirmed():
    app = FakeApp("http://img.local")
    findings = get_module("cross_site_imaging").run(_ctx(app, oast=FakeOast(app)))
    assert findings and findings[0].confidence == "confirmed"
    assert "callback hit" in findings[0].evidence.response_body


def test_cross_site_imaging_stored_without_callback_is_lead():
    app = FakeApp("http://img2.local")
    findings = get_module("cross_site_imaging").run(_ctx(app))  # no OAST, no browser
    assert findings and findings[0].confidence == "suspected"


def test_cross_site_imaging_blocked_external_no_finding():
    app = FakeApp("http://img3.local", external_images=False)
    findings = get_module("cross_site_imaging").run(_ctx(app, oast=FakeOast(app)))
    assert findings == []


# ----------------------------------------------------------------- CSP bypass

def test_csp_bypass_no_browser_is_lead_with_cookie_auth():
    app = FakeApp("http://csp.local")
    findings = get_module("username_csp_xss").run(_ctx(app))
    assert findings and findings[0].confidence == "suspected"
    assert "CSP bypass" in findings[0].title
    # Profile reads must carry the token cookie (cookie-auth page).
    profile_gets = [h for m, p, h, _ in app.requests
                    if m == "GET" and p == "/profile"]
    assert profile_gets and all("token=" in h.get("Cookie", "")
                                for h in profile_gets)


def test_csp_bypass_browser_execution_confirmed():
    app = FakeApp("http://csp2.local")
    findings = get_module("username_csp_xss").run(
        _ctx(app, browser=FakeBrowser(app=app)))
    assert findings and findings[0].confidence == "confirmed"


def test_csp_bypass_not_injectable_no_finding():
    app = FakeApp("http://csp3.local", csp_injectable=False)
    assert get_module("username_csp_xss").run(_ctx(app)) == []


def test_csp_bypass_sanitizer_reformation_confirmed():
    # Username stripper eats "<tag"+2 chars; the sacrificial-prefix
    # variant must re-form the script tag and execute.
    app = FakeApp("http://csp4.local", sanitize_username=True)
    findings = get_module("username_csp_xss").run(
        _ctx(app, browser=FakeBrowser(app=app)))
    assert findings and findings[0].confidence == "confirmed"
    assert "<<abc xscript>" in findings[0].evidence.request_body


class DecalBrowser(FakeBrowser):
    """Deluxe page whose SVG image hrefs carry the testDecal value."""

    def evaluate(self, js):
        if "querySelectorAll('image')" in js:
            for url in self.visited:
                if "testDecal=" in url:
                    decal = urllib.parse.unquote(
                        url.split("testDecal=", 1)[1])
                    return ["assets/public/images/deluxe/blankBoxes.png",
                            "assets/public/images/" + decal]
            return []
        return super().evaluate(js)


def test_cross_site_imaging_decal_chain_confirmed():
    app = FakeApp("http://img4.local")
    findings = get_module("cross_site_imaging").run(
        _ctx(app, browser=DecalBrowser(app=app), oast=FakeOast(app)))
    assert findings and findings[0].confidence == "confirmed"
    assert "decal" in findings[0].title
    assert "cataas.com/cat" in findings[0].evidence.response_headers["Location"]


def test_cross_site_imaging_decal_passes_validation_gate():
    from zeroday.validation import calibrate
    app = FakeApp("http://img5.local")
    findings = get_module("cross_site_imaging").run(
        _ctx(app, browser=DecalBrowser(app=app)))
    assert findings
    calibrate(findings[0])
    assert findings[0].confidence == "confirmed"
    assert findings[0].classification == "confirmed"
