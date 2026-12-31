"""Vulnerability probes.

Every probe is evidence-driven: it records the exact request and the observed
response, and only reports "confirmed" when the response actually demonstrates
the flaw (reflection, redirect to attacker host, SQL error string, etc.).
Payloads are benign detection canaries — no exploitation, no data exfiltration.
"""

from __future__ import annotations

import re
from urllib.parse import urlencode, urljoin, urlparse, urlsplit

from .findings import Evidence, Finding
from .http_client import HttpClient

# ---------------------------------------------------------------------------
# Security headers
# ---------------------------------------------------------------------------

# Missing hardening headers are observations, not vulnerabilities:
# info severity, hardening classification, never high/medium.
SECURITY_HEADERS = {
    "Content-Security-Policy": ("info", "Content-Security-Policy (CSP) missing"),
    "Strict-Transport-Security": ("info", "HTTP Strict-Transport-Security (HSTS) missing"),
    "X-Content-Type-Options": ("info", "X-Content-Type-Options missing (MIME sniffing enabled)"),
    "X-Frame-Options": ("info", "X-Frame-Options missing (clickjacking)"),
    "Referrer-Policy": ("info", "Referrer-Policy missing"),
    "Permissions-Policy": ("info", "Permissions-Policy missing"),
    "X-XSS-Protection": ("info", "X-XSS-Protection missing (legacy)"),
}

# ---------------------------------------------------------------------------
# Reflected XSS
# ---------------------------------------------------------------------------

XSS_CANARY = "pgxss<svg/onload=alert(1)>canary"
XSS_REFLECT_MARKER = "<svg/onload=alert(1)>"


def probe_reflected_xss(client: HttpClient, surface: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    base = client.base_url.rstrip("/")
    # Candidate sinks: real form/query params, plus common reflected param names.
    for sink in surface:
        params = list(sink["params"]) or ["q", "id", "name"]
        for param in params:
            url = f"{base}{sink['path']}?{urlencode({param: XSS_CANARY})}"
            resp = client.get(url)
            if resp is None:
                continue
            body = resp.text
            is_html = "html" in (resp.headers.get("Content-Type") or "").lower()
            if XSS_REFLECT_MARKER in body and is_html:
                findings.append(
                    Finding(confidence="confirmed", 
                        title="Reflected XSS (confirmed reflection)",
                        severity="high",
                        category="xss",
                        endpoint=url,
                        description=(
                            f"Parameter `{param}` reflects the injected HTML/JS canary "
                            "unescaped into the response body. Confirmed reflection; "
                            "exploitability depends on the surrounding context but is "
                            "treated as a reflected XSS risk."
                        ),
                        remediation="HTML-escape all user input at output boundaries (Jinja/Thymeleaf autoescape, `html.escape`, etc.).",
                        evidence=Evidence(
                            method="GET", url=url, status=resp.status_code,
                            response_headers=dict(resp.headers), response_body=body,
                        ),
                        tags=["xss", "reflected"],
                    )
                )
            elif XSS_CANARY in body or XSS_REFLECT_MARKER in body:
                findings.append(
                    Finding(
                        title="Reflected input (XSS — suspected, needs context check)",
                        severity="medium",
                        category="xss",
                        endpoint=url,
                        description=(
                            f"Parameter `{param}` reflects its value into the response, "
                            "but the canary tags were transformed (e.g. entity-encoded). "
                            "Possible XSS depending on output context."
                        ),
                        remediation="Verify output encoding; prefer context-aware autoescaping.",
                        evidence=Evidence(
                            method="GET", url=url, status=resp.status_code,
                            response_headers=dict(resp.headers), response_body=body,
                        ),
                        confidence="suspected",
                        tags=["xss", "reflected"],
                    )
                )
    return findings


# ---------------------------------------------------------------------------
# Open redirect
# ---------------------------------------------------------------------------

REDIRECT_PARAMS = ("url", "redirect", "next", "return", "returnUrl", "returnTo", "r", "goto", "target", "redirect_uri", "callback", "dest", "continue")
REDIRECT_TARGET = "https://evil.example.com/"


def probe_open_redirect(client: HttpClient, surface: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    base = client.base_url.rstrip("/")
    for sink in surface:
        params = list(sink["params"]) or []
        # Only params plausibly used as redirect targets, plus any named url/next/redirect.
        candidates = [p for p in params if p.lower() in REDIRECT_PARAMS]
        if not candidates:
            continue
        for param in candidates:
            url = f"{base}{sink['path']}?{urlencode({param: REDIRECT_TARGET})}"
            resp = client.get(url)
            if resp is None:
                continue
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "")
                # Proof: Location host is exactly the attacker host (not a
                # substring of a same-site URL), and a benign control value
                # does NOT also land there (param actually controls it).
                if urlsplit(loc).hostname == "evil.example.com":
                    control = client.get(
                        f"{base}{sink['path']}?{urlencode({param: '/zd-benign-control'})}")
                    if control is not None and urlsplit(
                            control.headers.get("Location", "")).hostname == "evil.example.com":
                        continue
                    findings.append(
                        Finding(confidence="confirmed", 
                            title="Open redirect (confirmed)",
                            severity="medium",
                            category="open-redirect",
                            endpoint=url,
                            description=(
                                f"Parameter `{param}` caused a redirect to the attacker-controlled "
                                f"URL `{REDIRECT_TARGET}`."
                            ),
                            remediation="Validate redirect targets against an allow-list; never forward raw user URLs into Location.",
                            evidence=Evidence(
                                method="GET", url=url, status=resp.status_code,
                                response_headers=dict(resp.headers),
                            ),
                            tags=["open-redirect"],
                        )
                    )
    return findings


# ---------------------------------------------------------------------------
# Error-based SQL injection
# ---------------------------------------------------------------------------

SQLI_PAYLOADS = ["'", '"', "' OR '1'='1", "1' ORDER BY 1-- -"]
SQLI_ERRORS = [
    r"SQL syntax.*MySQL", r"Warning.*mysql_", r"valid MySQL result",
    r"PostgreSQL.*ERROR", r"ERROR:.*syntax error", r"ORA-[0-9]{5}",
    r"SQLite3::", r"unrecognized token", r"near \"[^\"]+\": syntax error",
    r"Microsoft OLE DB", r"ODBC.*Driver", r"Unclosed quotation mark",
    r"quoted string not properly terminated", r"SQLSTATE\[",
    r"pg_query\(\)", r"mysql_fetch", r"mysqli_fetch", r"SQL Server",
]


def probe_sqli(client: HttpClient, surface: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    base = client.base_url.rstrip("/")
    for sink in surface:
        params = list(sink["params"]) or ["q", "id"]
        for param in params:
            control = client.get(
                f"{base}{sink['path']}?{urlencode({param: 'zd-benign-control'})}")
            control_text = control.text if control is not None else ""
            for payload in SQLI_PAYLOADS:
                url = f"{base}{sink['path']}?{urlencode({param: payload})}"
                resp = client.get(url)
                if resp is None:
                    continue
                for pattern in SQLI_ERRORS:
                    if re.search(pattern, resp.text, re.I) and not re.search(
                            pattern, control_text, re.I):
                        findings.append(
                            Finding(confidence="confirmed", 
                                title="SQL injection (error-based, confirmed)",
                                severity="critical",
                                category="sql-injection",
                                endpoint=url,
                                description=(
                                    f"Payload `{payload}` in parameter `{param}` produced a "
                                    f"SQL error string matching `{pattern}` in the response."
                                ),
                                remediation="Use parameterized queries / prepared statements; never concatenate input into SQL.",
                                evidence=Evidence(
                                    method="GET", url=url, status=resp.status_code,
                                    response_headers=dict(resp.headers), response_body=resp.text,
                                ),
                                tags=["sqli", "error-based"],
                            )
                        )
                        break
    return findings


# ---------------------------------------------------------------------------
# SSRF surface + out-of-band verification
# ---------------------------------------------------------------------------

import os
import secrets
import threading
import time as _time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

URL_PARAMS = ("url", "uri", "image", "src", "file", "path", "endpoint", "target")


class _CallbackHandler(BaseHTTPRequestHandler):
    """Records every request path so we can detect an SSRF callback."""

    def _handle(self) -> None:
        self.server.seen.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def do_POST(self) -> None:  # noqa: N802
        self._handle()

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle()

    def log_message(self, *args) -> None:
        pass


class _CallbackServer:
    """A throwaway loopback listener used to prove SSRF on localhost targets.

    For remote targets the loopback is wrong (it would probe the *target's* own
    machine); set ``PENTEST_CALLBACK_URL`` to a public collaborator URL instead.
    """

    def __init__(self) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _CallbackHandler)
        self.httpd.seen = []
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def hit(self, token: str) -> bool:
        return any(token in p for p in self.httpd.seen)

    def close(self) -> None:
        try:
            self.httpd.shutdown()
        except Exception:
            pass


def probe_ssrf_surface(client: HttpClient, surface: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    base = client.base_url.rstrip("/")
    sinks: list[tuple[dict, str]] = []
    for sink in surface:
        for k in sink["params"]:
            if k.lower() in URL_PARAMS:
                sinks.append((sink, k))
    if not sinks:
        return findings

    # Prefer an explicit collaborator URL (remote targets); otherwise a local
    # loopback callback can only prove SSRF against a localhost target.
    callback_url = os.environ.get("PENTEST_CALLBACK_URL", "").rstrip("/")
    server: _CallbackServer | None = None
    if not callback_url:
        try:
            server = _CallbackServer()
            callback_url = server.url
        except OSError:
            server = None

    # Per-sink token: each URL-accepting parameter gets its own unique token so
    # we can attribute the callback to exactly one sink (no cross-sink FPs).
    tokens: dict[int, str] = {}
    seen: set[str] = set()
    if callback_url:
        for sink, k in sinks:
            t = secrets.token_hex(8)
            tokens[id(sink)] = t
            url = f"{base}{sink['path']}?{urlencode({k: f'{callback_url}/{t}'})}"
            client.get(url)
        # Give any server-side fetch a moment to arrive.
        _time.sleep(0.8)
        if server is not None:
            seen = set(server.httpd.seen)
            server.close()

    for sink, k in sinks:
        t = tokens.get(id(sink))
        hit = bool(t) and any(t in p for p in seen)
        full = f"{callback_url}/{t}" if (callback_url and t) else ""
        if hit:
            findings.append(
                Finding(confidence="confirmed", 
                    title="Server-side request forgery (confirmed via OOB callback)",
                    severity="critical",
                    category="ssrf",
                    endpoint=f"{base}{sink['path']}",
                    description=(
                        f"Parameter `{k}` caused the server to fetch an attacker-controlled "
                        f"URL; our callback received the unique token `{t}` — the server "
                        "performs a request on our behalf (SSRF)."
                    ),
                    remediation="Allow-list schemes/hosts for any server-side fetch; block internal/metadata addresses.",
                    evidence=Evidence(
                        method="GET", url=f"{base}{sink['path']}?{urlencode({k: full})}",
                        status=None,
                        response_body=f"callback hit: /{t} on {callback_url}",
                    ),
                    tags=["ssrf", "oob", "confirmed"],
                )
            )
        else:
            # No OOB callback — go deeper than a bare surface note: a blind
            # internal sweep. A closed-port control is compared against real
            # internal services and the cloud-metadata endpoint; a materially
            # different response proves the server fetched it for us.
            sweep = _ssrf_internal_sweep(client, base, sink, k)
            if sweep is not None:
                findings.append(sweep)
            else:
                findings.append(
                    Finding(
                        title="SSRF surface (URL-accepting parameter)",
                        severity="info",
                        category="ssrf",
                        endpoint=f"{base}{sink['path']}",
                        description=(
                            f"Parameter `{k}` appears to accept a URL value and may reach a "
                            "server-side fetcher (SSRF). No out-of-band callback was observed, "
                            "so it is reported as a surface, not a confirmed flaw."
                        ),
                        remediation="Allow-list schemes/hosts for any server-side fetch; block internal addresses.",
                        evidence=Evidence(method=sink["method"], url=f"{base}{sink['path']}", status=None),
                        confidence="suspected",
                        tags=["ssrf"],
                    )
                )
    return findings


# Internal targets for the blind SSRF sweep. The control port must be one no
# sane host listens on; any successful fetch against it would be a false
# baseline, so it is probed first and the sweep is skipped when it answers.
_SSRF_INTERNAL = [
    ("http://127.0.0.1/", "web server on loopback:80"),
    ("http://127.0.0.1:8080/", "alt web server on loopback:8080"),
    ("http://127.0.0.1:3000/", "dev server on loopback:3000"),
    ("http://127.0.0.1:6379/", "Redis on loopback:6379"),
    ("http://169.254.169.254/latest/meta-data/", "cloud instance metadata"),
]
_SSRF_CONTROL = "http://127.0.0.1:9/"  # discard port — almost certainly closed
_METADATA_MARKERS = (
    "ami-id", "instance-id", "local-hostname", "availability-zone",
    "security-credentials", "public-ipv4", "computeMetadata",
)


def _resp_sig(resp) -> tuple | None:
    if resp is None:
        return None
    return (resp.status_code, len(resp.text or ""))


def _ssrf_internal_sweep(client: HttpClient, base: str,
                         sink: dict, param: str) -> Finding | None:
    """Blind SSRF confirmation via differential internal probing.

    Fires a closed-port control plus a small set of internal targets through
    the URL-accepting parameter. Cloud-metadata markers in the body are
    instant proof; otherwise a response that materially differs from the
    control (an internal service answered where a dead port could not)
    confirms blind SSRF. Returns a Finding or None.
    """
    path = sink["path"]
    url_for = lambda u: f"{base}{path}?{urlencode({param: u})}"

    # Two negative controls: a dead port and a nonexistent host. If the
    # endpoint ignores the URL parameter, every response looks the same and
    # no differential exists — that is the benign case and must yield
    # nothing. Blind SSRF is confirmed only when an internal target answers
    # materially differently from BOTH controls while the controls agree
    # with each other (both failed fetches look alike).
    controls = [client.get(url_for(_SSRF_CONTROL)),
                client.get(url_for("http://nonexistent-zd-control.invalid/"))]
    control_sigs = [_resp_sig(c) for c in controls if c is not None]
    control_texts = [(c.text or "") for c in controls if c is not None]

    def _differs(sig) -> bool:
        if not control_sigs:
            return False
        return all(sig[0] != cs[0] or abs(sig[1] - cs[1]) > 60
                   for cs in control_sigs)

    for probe_url, label in _SSRF_INTERNAL:
        resp = client.get(url_for(probe_url))
        if resp is None:
            continue
        body = resp.text or ""
        marker = next((m for m in _METADATA_MARKERS if m in body), None)
        if marker and not any(marker in t for t in control_texts):
            return Finding(confidence="confirmed",
                title="SSRF — cloud instance metadata read (confirmed)",
                severity="critical",
                category="ssrf",
                endpoint=f"{base}{path}",
                description=(
                    f"Parameter `{param}` fetched the cloud metadata endpoint and the "
                    f"response contains `{marker}` (absent from negative controls) — "
                    "the server reaches link-local infrastructure on our behalf. "
                    "Instance identity and (on AWS) temporary IAM credentials are exposed."
                ),
                remediation="Block link-local/metadata ranges for server-side fetches; require IMDSv2 on AWS.",
                evidence=Evidence(method="GET", url=f"{base}{path}?{urlencode({param: probe_url})}",
                                  status=resp.status_code, response_body=body[:400]),
                tags=["ssrf", "metadata", "confirmed"],
            )
        sig = (resp.status_code, len(resp.text or ""))
        if _differs(sig):
            return Finding(confidence="confirmed",
                title=f"SSRF — internal service reachable: {label} (confirmed, blind)",
                severity="high",
                category="ssrf",
                endpoint=f"{base}{path}",
                description=(
                    f"Parameter `{param}` produced a materially different response for "
                    f"`{probe_url}` ({label}) than for dead-port and nonexistent-host "
                    "negative controls — the server fetches internal addresses on "
                    "our behalf, and the internal network can be mapped blind "
                    "through this differential."
                ),
                remediation="Allow-list schemes/hosts for any server-side fetch; block internal address ranges.",
                evidence=Evidence(method="GET", url=f"{base}{path}?{urlencode({param: probe_url})}",
                                  status=resp.status_code, response_body=body[:300]),
                tags=["ssrf", "internal", "blind", "confirmed"],
            )
    return None


# ---------------------------------------------------------------------------
# Cookie flags
# ---------------------------------------------------------------------------

def probe_cookie_flags(client: HttpClient) -> list[Finding]:
    findings: list[Finding] = []
    resp = client.get(client.base_url + "/")
    if resp is None:
        return findings
    for cookie in resp.cookies:
        flags = []
        if not cookie.secure:
            flags.append("Secure missing")
        if not cookie.has_nonstandard_attr("HttpOnly"):
            flags.append("HttpOnly missing")
        samesite = cookie._rest.get("samesite") if hasattr(cookie, "_rest") else None
        if not samesite:
            flags.append("SameSite missing")
        if flags:
            findings.append(
                Finding(confidence="suspected", 
                    title=f"Session cookie `{cookie.name}` misconfigured",
                    severity="low",
                    category="misconfiguration",
                    endpoint=client.base_url + "/",
                    description=", ".join(flags) + ".",
                    remediation="Set Secure, HttpOnly, and SameSite=Lax/Strict on the session cookie.",
                    evidence=Evidence(
                        method="GET", url=client.base_url + "/",
                        status=resp.status_code, response_headers=dict(resp.headers),
                    ),
                    tags=["cookie-flags"],
                )
            )
    return findings


# ---------------------------------------------------------------------------
# HTTP methods / TRACE
# ---------------------------------------------------------------------------

def probe_http_methods(client: HttpClient) -> list[Finding]:
    findings: list[Finding] = []
    resp = client.options(client.base_url + "/")
    if resp is not None and resp.status_code == 200:
        allow = resp.headers.get("Allow", "")
        if allow:
            methods = [m.strip() for m in allow.split(",")]
            dangerous = [m for m in methods if m.upper() in ("PUT", "DELETE", "TRACE", "PATCH")]
            if dangerous:
                findings.append(
                    Finding(confidence="suspected", 
                        title="Unsafe HTTP methods allowed",
                        severity="low",
                        category="misconfiguration",
                        endpoint=client.base_url + "/",
                        description=f"Server allows: {', '.join(dangerous)}.",
                        remediation="Disable unused HTTP methods at the server layer.",
                        evidence=Evidence(method="OPTIONS", url=client.base_url + "/",
                                          status=resp.status_code,
                                          response_headers=dict(resp.headers)),
                        tags=["http-methods"],
                    )
                )
    # TRACE (XST) check.
    t = client.request("TRACE", client.base_url + "/")
    if t is not None and t.status_code == 200:
        findings.append(
            Finding(confidence="suspected", 
                title="TRACE method enabled (XST)",
                severity="low",
                category="misconfiguration",
                endpoint=client.base_url + "/",
                description="TRACE is enabled, which can reflect cookies (Cross-Site Tracing).",
                remediation="Disable the TRACE method.",
                evidence=Evidence(method="TRACE", url=client.base_url + "/",
                                  status=t.status_code, response_headers=dict(t.headers)),
                tags=["http-methods", "xst"],
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Path traversal / local file inclusion
# ---------------------------------------------------------------------------

TRAVERSAL_PAYLOADS = [
    "../../../../etc/passwd",
    "..%2f..%2f..%2f..%2fetc%2fpasswd",
    "....//....//....//....//etc/passwd",
]
TRAVERSAL_MARKERS = ["root:x:0:0:", "root:/root:/bin/bash", "[boot loader]"]


def probe_path_traversal(client: HttpClient, surface: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    base = client.base_url.rstrip("/")
    for sink in surface:
        params = list(sink["params"]) or ["file", "path", "page", "include", "doc"]
        for param in params:
            control = client.get(
                f"{base}{sink['path']}?{urlencode({param: 'zd-benign-control.txt'})}")
            control_text = control.text if control is not None else ""
            for payload in TRAVERSAL_PAYLOADS:
                url = f"{base}{sink['path']}?{urlencode({param: payload})}"
                resp = client.get(url)
                if resp is None:
                    continue
                if any(m in resp.text and m not in control_text
                       for m in TRAVERSAL_MARKERS):
                    findings.append(
                        Finding(confidence="confirmed", 
                            title="Path traversal / local file inclusion (confirmed)",
                            severity="critical",
                            category="path-traversal",
                            endpoint=url,
                            description=(
                                f"Parameter `{param}` returned a file-disclosure marker "
                                f"(`root:x:0:0:`) for payload `{payload}`."
                            ),
                            remediation="Resolve paths against a fixed base and allow-list filenames; never join raw user input into filesystem paths.",
                            evidence=Evidence(
                                method="GET", url=url, status=resp.status_code,
                                response_headers=dict(resp.headers), response_body=resp.text,
                            ),
                            tags=["lfi", "path-traversal"],
                        )
                    )
                    break
    return findings


# ---------------------------------------------------------------------------
# Insecure direct object reference (IDOR)
# ---------------------------------------------------------------------------

RESOURCE_ID_RE = re.compile(r"^(.*/)(\d+)/?$")


def probe_idor(client: HttpClient, endpoints: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    base = client.base_url.rstrip("/")
    seen_stems: set[str] = set()
    for ep in endpoints:
        m = RESOURCE_ID_RE.match(ep.rstrip("/"))
        if not m:
            continue
        stem, nid = m.group(1), int(m.group(2))
        if stem in seen_stems:
            continue
        seen_stems.add(stem)
        baseline = client.get(f"{base}{stem}{nid}")
        if baseline is None or baseline.status_code != 200:
            continue
        # Adjacent object ids: a different 200 body for a sibling id is the
        # observable demonstration that per-object data is served without an
        # authorization check (classic IDOR), not just an endpoint that exists.
        neighbor = None
        neighbor_id: int | None = None
        for cand in (nid - 1, nid + 1):
            if cand < 1:
                continue
            r = client.get(f"{base}{stem}{cand}")
            if r is not None and r.status_code == 200:
                neighbor = r
                neighbor_id = cand
                break
        if neighbor is None:
            continue
        # Negative control: a nonexistent id must NOT also return a similar
        # 200 — if it does, the endpoint serves a generic page for any id
        # and adjacent-object 200s prove nothing.
        ghost = client.get(f"{base}{stem}999999937")
        if ghost is not None and ghost.status_code == 200 and \
                abs(len(ghost.text) - len(baseline.text)) <= 60:
            continue
        bodies_differ = neighbor.text != baseline.text
        findings.append(
            Finding(
                title="Insecure direct object reference (IDOR)",
                severity="high",
                category="broken-access-control",
                endpoint=f"{base}{stem}<id>",
                description=(
                    f"Object `{stem}{nid}` and adjacent object `{stem}{neighbor_id}` "
                    f"both return HTTP 200 with {'different' if bodies_differ else 'the same'} "
                    "content and no observable authorization check."
                ),
                remediation="Authorize every object access against the current principal; prefer non-sequential identifiers.",
                evidence=Evidence(
                    method="GET", url=f"{base}{stem}{nid}", status=200,
                    response_headers=dict(neighbor.headers),
                    response_body=(baseline.text[:200] + "\n...\n" + neighbor.text[:200]) if bodies_differ else baseline.text[:200],
                ),
                confidence="confirmed" if bodies_differ else "suspected",
                tags=["idor", "broken-access-control"],
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Unauthenticated administrative interface
# ---------------------------------------------------------------------------

ADMIN_PATHS = ("admin", "administrator", "console")


def probe_admin_access(client: HttpClient, endpoints: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    base = client.base_url.rstrip("/")
    root = client.get(base + "/")
    root_body = root.text.strip() if root is not None else ""
    checked: set[str] = set()
    for ep in endpoints:
        norm = ep.lower().strip("/")
        if norm not in ADMIN_PATHS:
            continue
        if norm in checked:
            continue
        checked.add(norm)
        u = f"{base}{ep}"
        r = client.get(u)
        if r is None or r.status_code != 200:
            continue
        body = r.text
        # SPA fallback: an SPA serves its index shell for /admin too, so an
        # identical body to / is not an admin panel, it's the app shell.
        if root_body and body.strip() == root_body:
            continue
        if re.search(r"password|<form|login", body, re.I):
            continue  # looks like a login form => gated
        findings.append(
            Finding(confidence="suspected", 
                title="Administrative interface accessible without authentication",
                severity="high",
                category="broken-access-control",
                endpoint=u,
                description=f"`{ep}` returned HTTP 200 and does not appear to be a login form.",
                remediation="Require authentication and role checks for administrative endpoints.",
                evidence=Evidence(
                    method="GET", url=u, status=200,
                    response_headers=dict(r.headers), response_body=body[:400],
                ),
                tags=["admin", "broken-access-control"],
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Verbose error / stack trace disclosure
# ---------------------------------------------------------------------------

ERROR_PATHS = ("crash", "debug", "traceback", "error", "exception", "500")
TRACEBACK_MARKERS = (
    "Traceback (most recent call last)",
    "java.lang.",
    "at org.",
    "Server Error in '/' Application",
    "Stack trace:",
    "Unhandled exception",
)


def probe_verbose_errors(client: HttpClient, surface: list[dict]) -> list[Finding]:
    findings: list[Finding] = []
    base = client.base_url.rstrip("/")
    root = client.get(base + "/")
    root_text = root.text.lower() if root is not None else ""
    for path in ERROR_PATHS:
        u = f"{base}/{path}"
        r = client.get(u)
        if r is None:
            continue
        if any(m.lower() in r.text.lower() and m.lower() not in root_text
               for m in TRACEBACK_MARKERS):
            findings.append(
                Finding(confidence="suspected", 
                    title="Verbose error / stack trace disclosure",
                    severity="medium",
                    category="information-disclosure",
                    endpoint=u,
                    description=f"`/{path}` returned a stack trace / verbose error in the response body.",
                    remediation="Return generic error pages; log details server-side only.",
                    evidence=Evidence(
                        method="GET", url=u, status=r.status_code,
                        response_headers=dict(r.headers), response_body=r.text[:600],
                    ),
                    tags=["verbose-error", "information-disclosure"],
                )
            )
            break
    return findings
