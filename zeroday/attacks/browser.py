"""Client-side attack modules, driven by the headless browser.

DOM XSS (execution-proven when a browser is available), client-side storage
secrets, and JS-triggered open redirects. When no browser is available the
DOM module falls back to static sink/source analysis of the JavaScript the
target itself serves — reported as *suspected* (a lead), never confirmed:
co-occurrence of a source and a sink in a bundle is not execution proof.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from ..attack import AttackContext, AttackModule, register
from ..findings import Evidence, Finding

# DOM XSS sinks: assignments/calls that parse a string as HTML, plus the
# framework escape hatches that explicitly bypass sanitization.
_JS_SINKS = re.compile(
    r"innerHTML|outerHTML|insertAdjacentHTML|document\.write(?:ln)?|"
    r"bypassSecurityTrustHtml|dangerouslySetInnerHTML|v-html|"
    r"\[innerHTML\]|\.html\s*\(", re.I)
# Attacker-controlled sources a DOM sink can be fed from.
_JS_SOURCES = re.compile(
    r"location\.(?:hash|search|href)|URLSearchParams|queryParams|"
    r"document\.(?:URL|referrer|cookie)|window\.name|postMessage|"
    r"route\.snapshot|activatedRoute", re.I)
_SCRIPT_SRC = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)


_BUNDLE_CACHE: dict[str, list[tuple[str, str]]] = {}


def fetch_js_bundles(client, base: str, max_files: int = 6) -> list[tuple[str, str]]:
    """Same-origin JS the target serves from its index page (bounded, cached
    per target so DOM/header/reflected modules share one download)."""
    base = base.rstrip("/")
    if base in _BUNDLE_CACHE:
        return _BUNDLE_CACHE[base]
    index = client.get(base + "/")
    if index is None:
        return []
    bundles: list[tuple[str, str]] = []
    origin = urlsplit(base).netloc
    for src in _SCRIPT_SRC.findall(index.text or ""):
        url = urljoin(base + "/", src)
        if urlsplit(url).netloc != origin or not urlsplit(url).path.endswith(".js"):
            continue
        if any(url == u for u, _ in bundles):
            continue
        resp = client.get(url)
        if resp is not None and resp.status_code == 200 and resp.text:
            bundles.append((url, resp.text[:2_000_000]))
        if len(bundles) >= max_files:
            break
    # Inline scripts count too.
    inline = re.findall(r"<script(?![^>]+src)[^>]*>(.*?)</script>",
                        index.text or "", re.I | re.S)
    for i, code in enumerate(inline):
        if code.strip():
            bundles.append((f"{base}/#inline-{i}", code[:200_000]))
    _BUNDLE_CACHE[base] = bundles
    return bundles


def js_sink_evidence(bundles: list[tuple[str, str]],
                     field: str | None = None,
                     window: int = 2000) -> dict | None:
    """Find a sink fed by a source (or rendering `field`) in served JS.

    With ``field``: the field name must appear within ``window`` chars of a
    sink — that is the field-to-sink taint link for stored/header XSS.
    Without: a source and a sink must co-occur within ``window`` chars.
    Returns {url, sink, source/field} or None."""
    for url, code in bundles:
        sinks = [(m.start(), m.group(0)) for m in _JS_SINKS.finditer(code)]
        if not sinks:
            continue
        if field:
            for m in re.finditer(re.escape(field), code):
                for pos, sink in sinks:
                    if abs(pos - m.start()) <= window:
                        return {"url": url, "sink": sink, "field": field}
            continue
        sources = [(m.start(), m.group(0)) for m in _JS_SOURCES.finditer(code)]
        for spos, source in sources:
            for pos, sink in sinks:
                if abs(pos - spos) <= window:
                    return {"url": url, "sink": sink, "source": source}
    return None


def csp_allows_inline(csp: str) -> bool:
    """True when a CSP (if any) permits inline script execution."""
    if not csp:
        return True
    directives = {}
    for part in csp.split(";"):
        bits = part.strip().split()
        if bits:
            directives[bits[0].lower()] = bits[1:]
    script = directives.get("script-src", directives.get("default-src"))
    if script is None:
        return True
    return "'unsafe-inline'" in script or "*" in script


@register
class DomXSS(AttackModule):
    name = "dom_xss"
    description = ("DOM XSS: browser-execution proof when a browser is "
                   "available; otherwise static source→sink analysis of "
                   "served JS as a suspected lead.")
    category = "injection"
    owasp = ["A03"]
    default_severity = "critical"

    def run(self, ctx: AttackContext) -> list[Finding]:
        base = ctx.client.base_url.rstrip("/")
        if ctx.browser is not None:
            findings = ctx.browser.detect_dom_xss(ctx.surface)
            if findings:
                return findings
        # No browser (or browser found nothing): static analysis ceiling is
        # a lead. Execution was not observed, so never claim confirmed.
        bundles = fetch_js_bundles(ctx.client, base)
        ev = js_sink_evidence(bundles)
        if ev is None:
            return []
        return [Finding(confidence="suspected",
            title="DOM XSS — attacker source reaches HTML sink in served JS (suspected, execution unverified)",
            severity="medium", category="xss", endpoint=base + "/",
            description=(
                f"Served JavaScript ({ev['url']}) reads `{ev['source']}` and "
                f"writes through `{ev['sink']}` in the same code region — a "
                "classic DOM XSS shape. No browser was available to prove "
                "execution, so this is a lead for manual/browser verification."),
            remediation="Encode untrusted data before DOM insertion; avoid innerHTML/bypassSecurityTrustHtml with user input; add Trusted Types.",
            evidence=Evidence(method="GET", url=ev["url"], status=200,
                              response_body=(f"source={ev['source']} "
                                             f"sink={ev['sink']} bundle={ev['url']}")),
            tags=["xss", "dom-xss", "static-analysis"])]


@register
class ClientSecrets(AttackModule):
    name = "client_secrets"
    description = "Secrets leaked in localStorage/sessionStorage/cookies."
    category = "identification-and-authentication"
    owasp = ["A02"]
    default_severity = "high"

    def run(self, ctx: AttackContext) -> list[Finding]:
        if ctx.browser is None:
            return []
        pages = [ctx.client.base_url + "/"]
        # A login/register route often drops tokens into storage.
        for p in ("/login", "/register", "/account", "/profile"):
            pages.append(ctx.client.base_url + p)
        return ctx.browser.scan_client_secrets(pages)


@register
class ClientRedirect(AttackModule):
    name = "client_redirect"
    description = "Client-side open redirect via JS navigation."
    category = "broken-access-control"
    owasp = ["A01"]
    default_severity = "medium"

    def run(self, ctx: AttackContext) -> list[Finding]:
        if ctx.browser is None:
            return []
        return ctx.browser.detect_client_redirect(ctx.surface)
