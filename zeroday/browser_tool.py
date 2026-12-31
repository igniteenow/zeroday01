"""Scope-gated browser tool (Beat-ARTEX phase 8).

``zeroday browser <url>`` / chat ``browse <url>``: open one authorized page
in a real headless Chromium (Playwright), extract the DOM surface a pure
HTTP scanner cannot see — links, forms + inputs, script sources, and
JS-surface endpoints (``fetch``/XHR/axios targets and path-like strings in
inline scripts, plus every network request the page actually made) — feed
that surface into the dual graph / traffic store / hunt enumeration, and
save a screenshot artifact.

Rules, same as every phase:

* **Scope-gated on the wire.** The page URL must be in scope, and every
  subresource request the page tries to make is route-checked: out-of-scope
  requests are aborted and their hosts recorded as blocked. A page cannot
  widen scope by loading a tracker, a CDN, or a redirect. Non-loopback
  browsing requires approval (CLI prompt / ``--yes``; chat yes/no).
* **TLS verification on.** The browser context is created with
  ``ignore_https_errors=False`` — unlike a target's own self-signed lab
  cert being a *finding*, the agent's client never silently accepts a bad
  certificate here.
* **Authenticated sessions via identity env refs.** ``--identity userA``
  loads that identity's Cookie/Authorization from its ``ZERODAY_ID_*`` env
  vars (phase 3); values go to the browser context only, output carries
  the identity name + env-var names, never the secret.
* **Graceful degradation, honestly labeled.** Playwright/Chromium is an
  optional extra (``pip install 'zeroday[browser]'`` +
  ``playwright install chromium``). When it is missing — or the browser
  fails to launch — the tool falls back to a verified-TLS HTTP fetch and
  the same DOM extraction, labeled ``engine: http-fallback`` with
  ``js_executed: false`` and no screenshot. It never pretends JS ran.
  ``zeroday doctor`` reports exactly what is installed. Hunts continue
  either way; browser-only proof (DOM XSS execution) is reported UNKNOWN
  when no browser is available, never as safe.
* **DOM XSS probe integration** (``--dom-xss``): the existing execution-
  canary probe (:meth:`zeroday.browser.Browser.detect_dom_xss`) runs over
  the extracted surface with TLS verification on; confirmed means the
  payload actually executed.
"""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import time
from pathlib import Path
from urllib.parse import parse_qsl, urljoin, urlsplit

from .findings import redact_text, redact_url
from .scope import Scope
from .traffic import TrafficStore, feed_graph, is_loopback_url

_STATIC_EXT = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
               ".woff", ".woff2", ".ttf", ".eot", ".map", ".mp4", ".webp",
               ".avif", ".pdf", ".zip")
_JS_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|\$\.(?:ajax|get|post)|"""
    r"""XMLHttpRequest|\.open)\s*\(\s*['"`]([^'"`]+)['"`]""")
_JS_STRING_RE = re.compile(r"""['"`](/(?:api|v\d|rest|graphql|auth|admin|"""
                           r"""users?|account|search|login|upload|files?|"""
                           r"""orders?|data|internal|private|debug)[^'"`\s]*)['"`]""")
_JS_URL_RE = re.compile(r"""['"`](https?://[^'"`\s]+)['"`]""")


# --------------------------------------------------------------------------- #
# Availability — doctor-grade honesty, no browser download, no launch
# --------------------------------------------------------------------------- #

def _playwright_cache_dirs() -> list[Path]:
    dirs = []
    env = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    if env:
        dirs.append(Path(env).expanduser())
    dirs += [Path.home() / ".cache" / "ms-playwright",
             Path.home() / "Library" / "Caches" / "ms-playwright"]
    local = os.environ.get("LOCALAPPDATA")
    if local:
        dirs.append(Path(local) / "ms-playwright")
    return dirs


def _bundled_chromium() -> str:
    for base in _playwright_cache_dirs():
        if not base.is_dir():
            continue
        for pattern in ("chromium*/chrome-linux/chrome",
                        "chromium*/chrome-linux/headless_shell",
                        "chromium*/chrome-mac/Chromium.app/Contents/MacOS/Chromium",
                        "chromium*/chrome-win/chrome.exe",
                        "chromium_headless_shell*/chrome-linux/headless_shell",
                        "chromium_headless_shell*/chrome-win/headless_shell.exe"):
            for hit in sorted(base.glob(pattern)):
                if hit.is_file():
                    return str(hit)
    return ""


def browser_status() -> dict:
    """What browser capability exists on this machine, without launching
    or downloading anything."""
    playwright = importlib.util.find_spec("playwright") is not None
    bundled = _bundled_chromium()
    system = ""
    for name in ("chromium", "chromium-browser", "google-chrome",
                 "google-chrome-stable", "microsoft-edge", "msedge"):
        found = shutil.which(name)
        if found:
            system = found
            break
    available = bool(playwright and (bundled or system))
    if available:
        reason = "playwright + " + ("bundled chromium" if bundled
                                    else "system browser")
    elif not playwright:
        reason = ("playwright not installed — browser probes degrade to "
                  "HTTP extraction (JS surface UNKNOWN, never safe)")
    else:
        reason = ("playwright installed but no Chromium found — run "
                  "`playwright install chromium`")
    return {
        "playwright_installed": playwright,
        "bundled_chromium": bundled,
        "system_browser": system,
        "available": available,
        "reason": reason,
        "install_hint": ("pip install 'zeroday[browser]' && "
                         "playwright install chromium"),
    }


# --------------------------------------------------------------------------- #
# DOM / JS-surface extraction (pure — unit-testable without a browser)
# --------------------------------------------------------------------------- #

def _endpoint_row(method: str, url: str, params=None) -> dict:
    parts = urlsplit(url)
    names = [k for k, _v in parse_qsl(parts.query)]
    for p in params or []:
        if p and p not in names:
            names.append(p)
    return {"method": method.upper(), "path": parts.path or "/",
            "params": names, "url": redact_url(url),
            "host": (parts.hostname or "").lower()}


def extract_surface(html: str, base_url: str,
                    scope: Scope | None = None) -> dict:
    """Links/forms/scripts/JS endpoints from one page's HTML.

    Returns ``{title, links, forms, scripts, js_endpoints, surface,
    blocked_hosts}`` where ``surface`` is the deduped in-scope enumeration
    surface (``[{method, path, params, url, host}]``) and out-of-scope
    references are counted by host only — never followed, never widened.
    """
    scope = scope or Scope.from_target(base_url)
    links: list[str] = []
    forms: list[dict] = []
    scripts: list[str] = []
    js_endpoints: list[str] = []
    blocked_hosts: set[str] = set()
    surface: dict[tuple, dict] = {}

    def consider(method: str, raw_url: str, params=None,
                 surface_it: bool = True) -> str | None:
        if not raw_url or raw_url.startswith(
                ("javascript:", "mailto:", "tel:", "data:", "#")):
            return None
        url = urljoin(base_url, raw_url.strip())
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return None
        if not scope.allows(url):
            blocked_hosts.add(parts.hostname.lower())
            return None
        if surface_it and not parts.path.lower().endswith(_STATIC_EXT):
            row = _endpoint_row(method, url, params)
            key = (row["method"], row["host"], row["path"])
            existing = surface.get(key)
            if existing:
                for p in row["params"]:
                    if p not in existing["params"]:
                        existing["params"].append(p)
            else:
                surface[key] = row
        return url

    title = ""
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html or "", "html.parser")
    except Exception:
        soup = None
    if soup is not None:
        if soup.title and soup.title.string:
            title = soup.title.string.strip()[:200]
        for a in soup.find_all("a", href=True):
            url = consider("GET", a["href"])
            if url and url not in links:
                links.append(redact_url(url))
        for form in soup.find_all("form"):
            action = form.get("action") or base_url
            method = (form.get("method") or "GET").upper()
            inputs = []
            for field in form.find_all(("input", "select", "textarea")):
                name = field.get("name")
                if name:
                    inputs.append({"name": str(name),
                                   "type": str(field.get("type") or
                                               field.name)})
            url = consider(method, action,
                           params=[i["name"] for i in inputs])
            forms.append({"method": method,
                          "action": redact_url(urljoin(base_url, action)),
                          "inputs": inputs,
                          "in_scope": url is not None})
        for script in soup.find_all("script"):
            src = script.get("src")
            if src:
                url = consider("GET", src, surface_it=False)
                if url and url not in scripts:
                    scripts.append(redact_url(url))
            inline = script.string or ""
            if inline:
                for regex in (_JS_CALL_RE, _JS_STRING_RE, _JS_URL_RE):
                    for match in regex.finditer(inline):
                        raw = match.group(1)
                        if "${" in raw or "{{" in raw:
                            raw = re.split(r"\$\{|\{\{", raw)[0]
                        url = consider("GET", raw)
                        if url and url not in js_endpoints:
                            js_endpoints.append(redact_url(url))
        # Frames / formaction / data-* endpoint hints.
        for tag, attr in (("iframe", "src"), ("button", "formaction"),
                          ("input", "formaction")):
            for el in soup.find_all(tag):
                if el.get(attr):
                    consider("GET", el[attr])
    return {
        "title": redact_text(title),
        "links": links[:200],
        "forms": forms[:100],
        "scripts": scripts[:100],
        "js_endpoints": js_endpoints[:200],
        "surface": sorted(surface.values(),
                          key=lambda r: (r["host"], r["path"], r["method"])),
        "blocked_hosts": sorted(blocked_hosts),
    }


def cookies_from_identity(identity, host: str) -> tuple[list[dict], dict]:
    """Split an identity's headers into Playwright cookies + extra headers.
    Values stay in memory; callers must never serialize them."""
    cookies: list[dict] = []
    extra: dict[str, str] = {}
    for name, value in (getattr(identity, "headers", {}) or {}).items():
        if name.lower() == "cookie":
            for pair in str(value).split(";"):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    if k.strip():
                        cookies.append({"name": k.strip(),
                                        "value": v.strip(),
                                        "domain": host, "path": "/"})
        else:
            extra[name] = str(value)
    return cookies, extra


def default_screenshot_path(url: str) -> Path:
    host = (urlsplit(url).hostname or "page").lower()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return Path.home() / ".zeroday" / "browser" / f"{stamp}-{host}.png"


# --------------------------------------------------------------------------- #
# Browse
# --------------------------------------------------------------------------- #

def _result(**kw) -> dict:
    base = {"ok": False, "blocked": False, "error": "", "url": "",
            "final_url": "", "title": "", "status": None,
            "engine": "", "js_executed": False, "screenshot": "",
            "links": [], "forms": [], "scripts": [], "js_endpoints": [],
            "surface": [], "blocked_hosts": [], "network_urls": [],
            "identity": None, "findings": [], "exchange_id": "",
            "graph_fed": 0, "note": ""}
    base.update(kw)
    base["text"] = render_browse(base)
    return base


def render_browse(r: dict) -> str:
    if r.get("blocked") or (r.get("error") and not r.get("ok")):
        return f"⛔ browser: {r.get('error') or 'blocked'}"
    lines = [f"Browser {r.get('final_url') or r.get('url')} "
             f"-> {r.get('status')} [{r.get('engine')}"
             + (", JS executed" if r.get("js_executed")
                else ", JS NOT executed") + "]"]
    if r.get("title"):
        lines.append(f"  title: {r['title']}")
    if r.get("identity"):
        ident = r["identity"]
        lines.append(f"  identity: {ident.get('name')} "
                     f"[{ident.get('role')}] via "
                     f"{', '.join(ident.get('env_refs') or ['env'])} "
                     "(values never shown)")
    lines.append(f"  links {len(r.get('links') or [])} · forms "
                 f"{len(r.get('forms') or [])} · scripts "
                 f"{len(r.get('scripts') or [])} · JS endpoints "
                 f"{len(r.get('js_endpoints') or [])} · surface "
                 f"{len(r.get('surface') or [])} endpoint(s) fed to "
                 f"graph/traffic")
    for row in (r.get("surface") or [])[:20]:
        params = f" ?{','.join(row['params'])}" if row.get("params") else ""
        lines.append(f"    {row['method']} {row['path']}{params}")
    if r.get("blocked_hosts"):
        lines.append(f"  ⛔ out-of-scope hosts blocked (not loaded): "
                     f"{', '.join(r['blocked_hosts'][:10])}")
    if r.get("screenshot"):
        lines.append(f"  screenshot: {r['screenshot']}")
    for f in r.get("findings") or []:
        lines.append(f"  finding [{f.get('confidence')}] {f.get('title')}")
    if r.get("note"):
        lines.append(f"  note: {r['note']}")
    return "\n".join(lines)


def _http_fallback(url, scope, identity, timeout, upstream_ca, reason):
    """Verified-TLS fetch + same extraction. Redirects are followed only
    in-scope, hop by hop."""
    import requests
    headers = dict(getattr(identity, "headers", {}) or {})
    current, status, resp_headers, body = url, None, {}, ""
    blocked: set[str] = set()
    for _hop in range(6):
        resp = requests.get(current, headers=headers, timeout=timeout,
                            verify=upstream_ca or True,
                            allow_redirects=False)
        status, resp_headers = resp.status_code, dict(resp.headers)
        body = resp.text or ""
        location = resp.headers.get("Location")
        if status in (301, 302, 303, 307, 308) and location:
            nxt = urljoin(current, location)
            if scope.allows(nxt) and scope.egress_allowed(nxt):
                current = nxt
                continue
            host = (urlsplit(nxt).hostname or "").lower()
            if host:
                blocked.add(host)
            break
        break
    extracted = extract_surface(body, current, scope)
    extracted["blocked_hosts"] = sorted(
        set(extracted["blocked_hosts"]) | blocked)
    return {"final_url": redact_url(current), "status": status,
            "response_headers": resp_headers, "body": body,
            "extracted": extracted, "engine": "http-fallback",
            "js_executed": False, "screenshot": "", "network_urls": [],
            "note": reason}


def _playwright_browse(url, scope, identity, timeout_ms, screenshot_path,
                       settle_ms):
    from playwright.sync_api import sync_playwright
    host = (urlsplit(url).hostname or "").lower()
    cookies, extra_headers = cookies_from_identity(identity, host) \
        if identity else ([], {})
    blocked: set[str] = set()
    network: list[str] = []
    last_err: Exception | None = None
    with sync_playwright() as pw:
        browser = None
        for channel in (None, "msedge", "chrome"):
            try:
                kw = {"headless": True}
                if channel:
                    kw["channel"] = channel
                browser = pw.chromium.launch(**kw)
                break
            except Exception as e:  # bundled missing -> system channel
                last_err = e
                continue
        if browser is None:
            raise RuntimeError(
                f"chromium launch failed: {type(last_err).__name__}: "
                f"{redact_text(last_err)[:160]}")
        try:
            # TLS verification ON — the agent's client never silently
            # accepts a bad certificate.
            ctx = browser.new_context(
                ignore_https_errors=False,
                extra_http_headers=extra_headers or None)
            if cookies:
                ctx.add_cookies(cookies)
            page = ctx.new_page()
            page.set_default_timeout(timeout_ms)

            def _route(route):
                req_url = route.request.url
                if req_url.startswith(("about:", "data:", "blob:")) or \
                        (scope.allows(req_url)
                         and scope.egress_allowed(req_url)):
                    route.continue_()
                else:
                    blocked_host = (urlsplit(req_url).hostname or "").lower()
                    if blocked_host:
                        blocked.add(blocked_host)
                    route.abort()

            page.route("**/*", _route)
            page.on("request", lambda req: network.append(req.url)
                    if scope.allows(req.url) else None)
            response = page.goto(url, wait_until="domcontentloaded",
                                 timeout=timeout_ms)
            try:
                page.wait_for_timeout(settle_ms)
            except Exception:
                pass
            final_url = page.url
            html = page.content()
            title = page.title()
            status = response.status if response else None
            resp_headers = dict(response.headers) if response else {}
            screenshot = ""
            if screenshot_path:
                path = Path(screenshot_path).expanduser()
                path.parent.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(path))
                screenshot = str(path)
        finally:
            browser.close()
    extracted = extract_surface(html, final_url, scope)
    if title:
        extracted["title"] = redact_text(title)[:200]
    # Network-observed in-scope URLs are JS-surface evidence too.
    seen = {(r["method"], r["host"], r["path"])
            for r in extracted["surface"]}
    for net_url in network:
        if urlsplit(net_url).path.lower().endswith(_STATIC_EXT):
            continue
        row = _endpoint_row("GET", net_url)
        key = (row["method"], row["host"], row["path"])
        if key not in seen:
            extracted["surface"].append(row)
            seen.add(key)
        if redact_url(net_url) not in extracted["js_endpoints"]:
            extracted["js_endpoints"].append(redact_url(net_url))
    extracted["blocked_hosts"] = sorted(
        set(extracted["blocked_hosts"]) | blocked)
    return {"final_url": redact_url(final_url), "status": status,
            "response_headers": resp_headers, "body": html,
            "extracted": extracted, "engine": "playwright-chromium",
            "js_executed": True, "screenshot": screenshot,
            "network_urls": [redact_url(u) for u in network[:200]],
            "note": ""}


def browse_url(url: str, *, target: str | None = None, scope=None,
               allow_hosts: list[str] | None = None,
               identity=None, identity_name: str | None = None,
               approved: bool = False, screenshot: str | Path | None = None,
               no_screenshot: bool = False, dom_xss: bool = False,
               timeout: float = 20.0, settle_ms: int = 800,
               upstream_ca: str | None = None,
               store: TrafficStore | None = None, graph_db=None,
               record: bool = True, _engine=None) -> dict:
    """Browse one in-scope URL; extract + record + feed the graph.

    ``_engine`` is a test seam: a callable with ``_playwright_browse``'s
    signature (fake page) so scope/extraction logic is testable without a
    Chromium download."""
    raw = (url or "").strip()
    if "://" not in raw:
        raw = "http://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return _result(url=raw, blocked=True,
                       error=f"unparseable URL (fail-closed): {url!r}")
    # Session scope (exact-host) wins; never re-widen via from_target.
    scope = scope or Scope.from_target(target or raw, extra_allowed=allow_hosts)
    ok, reason = scope.check_url(raw)
    if not ok or not scope.egress_allowed(raw):
        return _result(url=redact_url(raw), blocked=True,
                       error=f"scope gate refused {raw}: {reason} "
                             "(scope never widens)")
    if not is_loopback_url(raw) and not approved:
        return _result(url=redact_url(raw), blocked=True,
                       error=f"approval required before browsing "
                             f"non-loopback {raw} (CLI: --yes; chat: "
                             "reply yes)")
    if identity is None and identity_name:
        from .identities import load_identities
        match = [i for i in load_identities()
                 if i.name.lower() == identity_name.lower()]
        if not match:
            return _result(url=redact_url(raw), blocked=True,
                           error=f"unknown identity {identity_name!r} — "
                                 "say **identities** to list them")
        identity = match[0]
        if identity.role != "anon" and not identity.configured:
            return _result(
                url=redact_url(raw), blocked=True,
                error=f"identity {identity.name} is not configured — set "
                      f"its ZERODAY_ID_* env vars (values never shown)")

    status = browser_status()
    shot_path = None if no_screenshot else (
        screenshot or default_screenshot_path(raw))
    outcome = None
    if _engine is not None:
        outcome = _engine(raw, scope, identity, int(timeout * 1000),
                          shot_path, settle_ms)
    elif status["available"]:
        try:
            outcome = _playwright_browse(raw, scope, identity,
                                         int(timeout * 1000), shot_path,
                                         settle_ms)
        except Exception as e:
            outcome = None
            status = {**status, "reason":
                      f"browser launch/navigation failed "
                      f"({type(e).__name__}: {redact_text(e)[:140]}); "
                      "fell back to HTTP extraction — JS surface UNKNOWN"}
    if outcome is None:
        try:
            outcome = _http_fallback(
                raw, scope, identity, timeout, upstream_ca,
                reason=(f"{status['reason']}. Install: "
                        f"{status['install_hint']}. No screenshot, JS "
                        "not executed — client-side surface is UNKNOWN, "
                        "never safe."))
        except Exception as e:
            return _result(url=redact_url(raw),
                           error=f"{type(e).__name__}: "
                                 f"{redact_text(e)[:200]}",
                           note=status["reason"])

    extracted = outcome["extracted"]
    findings: list[dict] = []
    note = outcome.get("note") or ""
    if dom_xss:
        if outcome["js_executed"]:
            from .browser import Browser
            origin = f"{parts.scheme}://{parts.netloc}"
            probe = Browser(origin, timeout_ms=int(timeout * 1000),
                            ignore_https_errors=False)
            try:
                found = probe.detect_dom_xss(extracted["surface"])
            finally:
                probe.close()
            findings = [{"title": f.title, "severity": f.severity,
                         "confidence": f.confidence,
                         "endpoint": redact_url(f.endpoint)}
                        for f in found]
        else:
            note = (note + " DOM XSS probe needs a real browser — "
                    "UNKNOWN, not safe.").strip()

    exchange_id, graph_fed = "", 0
    if record:
        own = store is None
        store = store or TrafficStore()
        try:
            ex = store.record(
                method="GET", url=outcome["final_url"] or raw,
                request_headers=dict(getattr(identity, "headers", {})
                                     or {}),
                status=outcome["status"],
                response_headers=outcome.get("response_headers") or {},
                response_body=outcome.get("body") or "",
                source="browser", scope=scope,
                note=f"browser {outcome['engine']}"
                     + (f" identity={identity.name}" if identity else ""))
            exchange_id = ex.exchange_id
            graph_fed = feed_graph([ex], target=target or raw,
                                   graph_db=graph_db)
            # JS-surface endpoints have no exchange of their own; feed
            # them as surface directly so enumeration sees them.
            if extracted["surface"]:
                try:
                    from .graph import DualGraph, graph_enabled
                    if graph_enabled():
                        graph = DualGraph(graph_db)
                        try:
                            graph.record_surface(
                                target or raw, surface=extracted["surface"])
                        finally:
                            graph.close()
                        graph_fed = max(graph_fed, len(extracted["surface"]))
                except Exception:
                    pass
        finally:
            if own:
                store.close()

    return _result(
        ok=True, url=redact_url(raw), final_url=outcome["final_url"],
        title=extracted.get("title", ""), status=outcome["status"],
        engine=outcome["engine"], js_executed=outcome["js_executed"],
        screenshot=outcome.get("screenshot") or "",
        links=extracted["links"], forms=extracted["forms"],
        scripts=extracted["scripts"], js_endpoints=extracted["js_endpoints"],
        surface=extracted["surface"],
        blocked_hosts=extracted["blocked_hosts"],
        network_urls=outcome.get("network_urls") or [],
        identity=identity.as_dict() if identity else None,
        findings=findings, exchange_id=exchange_id, graph_fed=graph_fed,
        note=note)
