"""Infrastructure attack modules: subdomain takeover, CSRF, WebSocket
security, and web cache poisoning.

These cover classes a pure parameter-fuzzing scanner misses:

* **Subdomain takeover** — a subdomain whose backing service (GitHub Pages,
  S3, Heroku, ...) was deprovisioned while the DNS record lives. Detection is
  signature-based on the *live* HTTP response, so a finding requires the
  provider's own "unclaimed" text — never an assumed match.
* **CSRF** — state-changing forms with no anti-CSRF token and no SameSite
  cookie defense. Reported as *suspected* by design: proving a cross-site
  request requires a browser context, so we report the missing defense
  honestly rather than over-claiming.
* **WebSocket security** — unauthenticated socket endpoints and Cross-Site
  WebSocket Hijacking (the server completing an upgrade with a foreign
  ``Origin``). Confirmed only on a real ``101 Switching Protocols``.
* **Cache poisoning** — unkeyed request headers (``X-Forwarded-Host``,
  ``X-Forwarded-Scheme``, ``X-Original-URL``) reflected into cacheable
  responses. Confirmed only when the poisoned value demonstrably reflects.
"""

from __future__ import annotations

import re
import socket
from urllib.parse import urlsplit

from ..attack import AttackContext, AttackModule, register
from ..findings import Evidence, Finding
from ..http_client import HttpClient


def _base(client: HttpClient) -> str:
    return client.base_url.rstrip("/")


def _root_domain(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


# ---------------------------------------------------------------------------
# Subdomain takeover
# ---------------------------------------------------------------------------

# Provider "unclaimed resource" signatures. A finding requires one of these
# literal strings in the live response — that is the provider telling us the
# resource behind the CNAME is gone.
TAKEOVER_SIGNATURES: list[tuple[str, str]] = [
    ("github-pages", "There isn't a GitHub Pages site here"),
    ("s3", "NoSuchBucket"),
    ("heroku", "herokucdn.com/error-pages/no-such-app.html"),
    ("heroku", "No such app"),
    ("shopify", "Sorry, this shop is currently unavailable"),
    ("fastly", "Fastly error: unknown domain"),
    ("azure", "404 Web Site not found"),
    ("netlify", "Not Found - Request ID"),
    ("vercel", "The deployment could not be found"),
    ("surge", "project not found"),
    ("bitbucket", "Repository not found"),
    ("wpengine", "The site you were looking for couldn't be found"),
    ("fly.io", "404 Not Found: No such app"),
    ("zendesk", "Help Center Closed"),
    ("tumblr", "There's nothing here"),
]


@register
class SubdomainTakeover(AttackModule):
    name = "subdomain_takeover"
    description = ("Dangling-DNS subdomain takeover: provider 'unclaimed' "
                   "signatures on enumerated subdomains.")
    category = "infrastructure"
    owasp = ["A05"]
    default_severity = "high"

    def run(self, ctx: AttackContext) -> list[Finding]:
        findings: list[Finding] = []
        subs = list(ctx.info.get("subdomains") or [])
        if not subs:
            # No OSINT run — derive a small candidate set from the root domain.
            host = urlsplit(ctx.target or _base(ctx.client)).hostname or ""
            root = _root_domain(host)
            subs = [f"{p}.{root}" for p in
                    ("dev", "staging", "test", "api", "beta", "old", "legacy")]

        for sub in subs[:150]:
            # Skip hosts that don't resolve at all *unless* they resolve to a
            # provider — an NXDOMAIN means nothing is serving, and the classic
            # case is a live CNAME to a dead provider resource.
            try:
                socket.gethostbyname(sub)
            except (socket.gaierror, socket.herror, OSError):
                continue
            for scheme in ("https", "http"):
                url = f"{scheme}://{sub}/"
                r = ctx.client.get(url)
                if r is None:
                    continue
                for provider, sig in TAKEOVER_SIGNATURES:
                    if sig in r.text:
                        findings.append(Finding(confidence="confirmed", 
                            title=f"Subdomain takeover: {sub} ({provider})",
                            severity="high",
                            category="infrastructure",
                            endpoint=url,
                            description=(
                                f"{sub} resolves but the backing {provider} resource "
                                f"is unclaimed — the response contains the provider's "
                                f"own signature ({sig!r}). An attacker can claim the "
                                "resource and serve content under the trusted domain."
                            ),
                            remediation=(
                                "Remove the dangling DNS record or reclaim the "
                                f"{provider} resource; audit CNAMEs pointing at "
                                "deprovisioned services."
                            ),
                            evidence=Evidence(
                                method="GET", url=url, status=r.status_code,
                                response_headers=dict(r.headers),
                                response_body=r.text[:600],
                            ),
                            tags=["subdomain-takeover", "dangling-dns", provider],
                        ))
                        break
                else:
                    continue
                break  # one scheme is enough per subdomain
        return findings


# ---------------------------------------------------------------------------
# CSRF — missing anti-forgery defenses on state-changing forms
# ---------------------------------------------------------------------------

CSRF_TOKEN_NAMES = re.compile(
    r"csrf|xsrf|authenticity_token|_token|anti[-_]?forgery|nonce|requestverification", re.I)


@register
class CSRF(AttackModule):
    name = "csrf"
    description = ("Cross-Site Request Forgery: state-changing forms without "
                   "anti-CSRF tokens or SameSite cookie defenses.")
    category = "client-side"
    owasp = ["A01"]
    default_severity = "medium"

    def run(self, ctx: AttackContext) -> list[Finding]:
        findings: list[Finding] = []
        base = _base(ctx.client)

        # Check whether session cookies carry a SameSite defense. If they do,
        # classic CSRF is largely mitigated and we should not report noise.
        r_root = ctx.client.get(base + "/")
        samesite_protected = False
        if r_root is not None:
            cookies = r_root.headers.get("Set-Cookie", "")
            if re.search(r"samesite=(lax|strict)", cookies, re.I):
                samesite_protected = True

        for sink in ctx.surface:
            if (sink.get("method") or "GET").upper() != "POST":
                continue
            path = sink.get("path", "")
            fields = [str(f) for f in (sink.get("params") or [])]
            if any(CSRF_TOKEN_NAMES.search(f) for f in fields):
                continue  # the form carries an anti-CSRF token
            if samesite_protected:
                continue  # SameSite cookies blunt the classic attack
            r = ctx.client.get(f"{base}{path}")
            body = r.text[:800] if r is not None else ""
            findings.append(Finding(
                title=f"State-changing form without anti-CSRF defense: {path}",
                severity="medium",
                category="csrf",
                endpoint=path,
                description=(
                    f"The POST form at {path} accepts state-changing input with "
                    "no anti-CSRF token and the session cookies carry no "
                    "SameSite=Lax/Strict attribute. A malicious site can replay "
                    "the victim's browser session against this action."
                ),
                remediation=(
                    "Issue per-session synchronizer tokens on all state-changing "
                    "forms and set SameSite=Lax (or Strict) on session cookies."
                ),
                evidence=Evidence(
                    method="GET", url=f"{base}{path}",
                    status=r.status_code if r is not None else None,
                    response_body=body,
                ),
                confidence="suspected",
                tags=["csrf", "missing-token"],
            ))
        return findings


# ---------------------------------------------------------------------------
# WebSocket security
# ---------------------------------------------------------------------------

WS_PATHS = ("/ws", "/websocket", "/wsapi", "/realtime", "/stream", "/feed",
            "/notifications", "/socket", "/ws/v1", "/api/ws")
SOCKIO_PATHS = ("/socket.io/?EIO=4&transport=polling",
                "/socket.io/?EIO=3&transport=polling")


@register
class WebSocketSecurity(AttackModule):
    name = "websocket"
    description = ("WebSocket endpoint discovery + Cross-Site WebSocket "
                   "Hijacking (origin not validated on the upgrade).")
    category = "infrastructure"
    owasp = ["A05", "A07"]
    default_severity = "medium"

    def run(self, ctx: AttackContext) -> list[Finding]:
        findings: list[Finding] = []
        base = _base(ctx.client)
        upgrade_headers = {
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version": "13",
        }

        for path in WS_PATHS:
            url = f"{base}{path}"
            r = ctx.client.request("GET", url, headers=dict(upgrade_headers))
            if r is None or r.status_code != 101:
                continue
            # A real 101 handshake. Now test origin enforcement (CSWSH).
            evil = dict(upgrade_headers)
            evil["Origin"] = "https://attacker.example"
            r2 = ctx.client.request("GET", url, headers=evil)
            if r2 is not None and r2.status_code == 101:
                findings.append(Finding(confidence="suspected", 
                    title=f"WebSocket endpoint accepts any Origin (CSWSH): {path}",
                    severity="high",
                    category="websocket",
                    endpoint=url,
                    description=(
                        f"The WebSocket upgrade at {path} completes with a "
                        "foreign Origin header (https://attacker.example). Any "
                        "website can open a socket as the victim and read/send "
                        "messages with the victim's session (Cross-Site "
                        "WebSocket Hijacking)."
                    ),
                    remediation="Validate the Origin header against an allow-list before completing the upgrade.",
                    evidence=Evidence(
                        method="GET", url=url, request_headers=evil,
                        status=r2.status_code,
                        response_headers=dict(r2.headers),
                    ),
                    tags=["websocket", "cswh", "origin-bypass"],
                ))
            else:
                findings.append(Finding(
                    title=f"Unauthenticated WebSocket endpoint: {path}",
                    severity="info",
                    category="websocket",
                    endpoint=url,
                    description=(
                        f"{path} completes a WebSocket upgrade (101) without "
                        "prior authentication. Verify the socket authorizes "
                        "messages per-user after the handshake."
                    ),
                    remediation="Require an authenticated session before the upgrade and authorize each message.",
                    evidence=Evidence(
                        method="GET", url=url,
                        request_headers=upgrade_headers, status=101,
                        response_headers=dict(r.headers),
                    ),
                    confidence="suspected",
                    tags=["websocket", "unauthenticated"],
                ))

        # Socket.IO servers answer a polling handshake with JSON, even over
        # plain HTTP — an unauthenticated realtime channel.
        for path in SOCKIO_PATHS:
            url = f"{base}{path}"
            r = ctx.client.get(url)
            if r is None or r.status_code != 200:
                continue
            if '"sid"' in r.text and '"upgrades"' in r.text:
                findings.append(Finding(
                    title=f"Socket.IO endpoint reachable without authentication: {path}",
                    severity="low",
                    category="websocket",
                    endpoint=url,
                    description=(
                        "The Socket.IO polling handshake returns a session id "
                        "without authentication. Confirm the channel "
                        "authenticates and authorizes messages."
                    ),
                    remediation="Authenticate the handshake and authorize each event.",
                    evidence=Evidence(
                        method="GET", url=url, status=r.status_code,
                        response_body=r.text[:400],
                    ),
                    confidence="suspected",
                    tags=["websocket", "socket.io"],
                ))
                break
        return findings


# ---------------------------------------------------------------------------
# Web cache poisoning — unkeyed headers
# ---------------------------------------------------------------------------

POISON_HEADERS = [
    ("X-Forwarded-Host", "zeroday-canary.example"),
    ("X-Forwarded-Scheme", "nothttp"),
    ("X-Forwarded-Server", "zeroday-canary.example"),
    ("X-Host", "zeroday-canary.example"),
]
OVERRIDE_HEADERS = [
    ("X-Original-URL", "/zeroday-canary-path"),
    ("X-Rewrite-URL", "/zeroday-canary-path"),
]
CACHE_MARKERS = re.compile(r"\b(age|x-cache|cf-cache-status|via|cache-control)\b", re.I)


@register
class CachePoisoning(AttackModule):
    name = "cache_poisoning"
    description = ("Web cache poisoning via unkeyed headers (X-Forwarded-Host/"
                   "Scheme, X-Original-URL) reflected into responses.")
    category = "infrastructure"
    owasp = ["A05", "A08"]
    default_severity = "medium"

    def run(self, ctx: AttackContext) -> list[Finding]:
        findings: list[Finding] = []
        base = _base(ctx.client)
        targets = ["/"] + [s.get("path", "/") for s in ctx.surface[:10]]

        seen: set[str] = set()
        for path in targets:
            if path in seen:
                continue
            seen.add(path)
            url = f"{base}{path}"
            baseline = ctx.client.get(url)
            if baseline is None:
                continue
            base_body = baseline.text or ""

            for header, value in POISON_HEADERS:
                r = ctx.client.request("GET", url, headers={header: value})
                if r is None:
                    continue
                body = r.text or ""
                # Confirmed: the poisoned value reflects where the baseline
                # didn't have it (a generated link, redirect Location, or
                # canonical URL built from the unkeyed header).
                reflects = value in body and value not in base_body
                reflects_loc = value in r.headers.get("Location", "")
                if reflects or reflects_loc:
                    cacheable = any(CACHE_MARKERS.match(h) for h in r.headers)
                    findings.append(Finding(confidence="suspected", 
                        title=f"Unkeyed header reflected in response: {header}",
                        severity="high" if cacheable else "medium",
                        category="cache-poisoning",
                        endpoint=url,
                        description=(
                            f"The response at {path} reflects the unkeyed "
                            f"`{header}: {value}` request header"
                            + (" into the body" if reflects else "")
                            + (" into the Location header" if reflects_loc else "")
                            + (". A caching layer marks this response cacheable "
                               "— an attacker can poison shared caches and serve "
                               "attacker-controlled content to every visitor."
                               if cacheable else
                               ". If a caching layer keys on URL only, this is "
                               "web cache poisoning.")
                        ),
                        remediation=(
                            "Strip or allow-list X-Forwarded-* headers at the "
                            "edge; include them in the cache key only when "
                            "trusted."
                        ),
                        evidence=Evidence(
                            method="GET", url=url,
                            request_headers={header: value},
                            status=r.status_code,
                            response_headers=dict(r.headers),
                            response_body=body[:600],
                        ),
                        tags=["cache-poisoning", "unkeyed-header", header.lower()],
                    ))
                    break  # one confirmed unkeyed header per path is enough

            for header, value in OVERRIDE_HEADERS:
                r = ctx.client.request("GET", url, headers={header: value})
                if r is None:
                    continue
                body = r.text or ""
                # A path-override header that changes the served content is an
                # override primitive (and a cache-poisoning vector at the edge).
                if body != base_body and r.status_code != baseline.status_code:
                    findings.append(Finding(confidence="suspected", 
                        title=f"Path override via {header}",
                        severity="medium",
                        category="cache-poisoning",
                        endpoint=url,
                        description=(
                            f"Sending `{header}: {value}` changes the response "
                            f"(status {baseline.status_code} → {r.status_code}, "
                            "body differs). The front end honors an override "
                            "header that can bypass routing/access rules and "
                            "poison caches."
                        ),
                        remediation="Strip X-Original-URL / X-Rewrite-URL at the edge unless explicitly required.",
                        evidence=Evidence(
                            method="GET", url=url,
                            request_headers={header: value},
                            status=r.status_code,
                            response_headers=dict(r.headers),
                            response_body=body[:600],
                        ),
                        tags=["cache-poisoning", "path-override", header.lower()],
                    ))
                    break
        return findings
