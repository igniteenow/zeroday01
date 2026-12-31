"""Headless-browser capability layer (Playwright).

This is the layer that gives zeroday client-side coverage a pure-HTTP scanner
fundamentally cannot reach — and that ARTEX's own benchmark losses are made of:

* **DOM XSS with *execution proof*** — a payload that actually runs in the
  browser and fires a unique callback, not just a reflected string.
* **Reflected-into-sink detection** — a canary that reaches `innerHTML` /
  `document.write` / `insertAdjacentHTML` even when sanitization blocks
  execution (reported as *suspected*, never *confirmed*).
* **Client-side secret scan** — localStorage / sessionStorage / cookie secrets.
* **Client-side redirect** — open redirects that only a JS engine triggers.

Fail-closed by design: if Playwright or a usable browser is missing, every
method degrades to empty results instead of raising, and the rest of the
engagement keeps running. Prefers Playwright's **bundled Chromium** — the
agent's OWN browser, independent of whatever the host OS has installed —
falling back to system Edge/Chrome via ``channel=`` only when the bundled
build is absent.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlencode

from .findings import Evidence, Finding

# The instrumentation script injected before every page load. It:
#   (1) records every write to a DOM XSS sink (with the data), and
#   (2) provides a flag slot our execution-canary payloads set.
_INSTRUMENT = r"""
(() => {
  window.__ROBO_SINKS__ = [];
  window.__ROBO_XSS_HIT__ = null;
  const mark = (sink, data) => {
    try {
      const s = (typeof data === 'string') ? data : String(data);
      window.__ROBO_SINKS__.push({ sink: sink, data: s.slice(0, 300) });
    } catch (e) {}
  };
  try {
    const desc = (proto, prop) => {
      try { return Object.getOwnPropertyDescriptor(proto, prop); } catch (e) { return null; }
    };
    const ih = desc(Element.prototype, 'innerHTML');
    if (ih && ih.set) {
      Object.defineProperty(Element.prototype, 'innerHTML', {
        set(v) { mark('innerHTML', v); ih.set.call(this, v); },
        get() { return ih.get.call(this); },
        configurable: true
      });
    }
    const oh = desc(Element.prototype, 'outerHTML');
    if (oh && oh.set) {
      Object.defineProperty(Element.prototype, 'outerHTML', {
        set(v) { mark('outerHTML', v); oh.set.call(this, v); },
        get() { return oh.get.call(this); },
        configurable: true
      });
    }
  } catch (e) {}
  try {
    const ia = Element.prototype.insertAdjacentHTML;
    Element.prototype.insertAdjacentHTML = function (pos, html) {
      mark('insertAdjacentHTML', html);
      return ia.call(this, pos, html);
    };
  } catch (e) {}
  try {
    const dw = document.write;
    document.write = function () {
      for (const a of arguments) mark('document.write', a);
      return dw.apply(this, arguments);
    };
    const dl = document.writeln;
    document.writeln = function () {
      for (const a of arguments) mark('document.writeln', a);
      return dl.apply(this, arguments);
    };
  } catch (e) {}
})();
"""

# Execution canaries: each sets a unique console marker AND a global flag when
# actually executed by a browser. The console marker survives navigation, so a
# page that redirects after triggering XSS is still caught.
_CANARY_FMT = "window.__ROBO_XSS_HIT__='{tok}';console.log('__ROBO_XSS_CONFIRMED_{tok}__')"
_CANARY_PAYLOADS = [
    '<img src=x onerror="{c}">',
    '"><img src=x onerror="{c}">',
    "'><svg/onload={c}>",
    '"><svg/onload={c}>',
    '"><body onload="{c}">',
    "javascript:{c}",
    '<iframe src="javascript:{c}">',  # sanitizer-evasion class (iframe context)
]

# Secret patterns found in client-side storage.
_SECRET_PATTERNS = [
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "JWT token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
    (re.compile(r"\b(xox[baprs]-|gh[pousr]_)[A-Za-z0-9]{10,}\b"), "API token"),
    (re.compile(r"\bapi[_-]?key\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}"), "API key"),
    (re.compile(r"\b(secret|password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{4,}"), "credential"),
]


def _token() -> str:
    import secrets
    return secrets.token_hex(6)


# Client-side routes that commonly reflect a query parameter into a DOM sink.
# Hash-routed SPAs (Angular/React) reflect on routes like ``/#/search?q=`` that
# API-path enumeration never discovers, so these are probed explicitly.
COMMON_CLIENT_ROUTES = [
    "/", "/search", "/login", "/register", "/signup", "/signin",
    "/account", "/profile", "/admin", "/dashboard", "/home", "/settings",
    "/track-result", "/track", "/order", "/status", "/contact", "/about",
]
COMMON_XSS_PARAMS = ["q", "search", "query", "name", "id", "msg", "ref", "next", "redirect", "url"]


class Browser:
    """A lazily-launched, fail-closed headless browser."""

    def __init__(self, base_url: str, timeout_ms: int = 20000,
                 ignore_https_errors: bool = True):
        self.base_url = base_url.rstrip("/")
        self.timeout_ms = timeout_ms
        # Hunt probes default to tolerating a target's self-signed lab
        # cert (that cert is itself surface); the operator-facing browser
        # tool passes False so the agent's client verifies TLS.
        self.ignore_https_errors = ignore_https_errors
        self._pw = None
        self._browser = None
        self._page = None
        self._available: bool | None = None
        self._console: list[str] = []
        self._executor = None  # set when a running asyncio loop forces thread mode

    # ------------------------------------------------------- thread dispatch
    # Playwright's sync API refuses to run while an asyncio loop owns the
    # current thread (the engagement pipeline has one). When that happens we
    # park the whole browser session on a dedicated worker thread — every
    # public method dispatches there. Internal call sites use the *_sync
    # variants to avoid re-dispatch deadlocks.

    @staticmethod
    def _loop_running() -> bool:
        try:
            import asyncio
            asyncio.get_running_loop()
            return True
        except Exception:
            return False

    def _dispatch(self, fn, *args):
        # Always park on the dedicated thread: if the first call happens
        # on a plain thread and later calls arrive from an asyncio-loop
        # thread (parallel workers), Playwright sync objects created on
        # the first thread refuse to run under the loop.
        if self._executor is None:
            import concurrent.futures
            self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        return self._executor.submit(fn, *args).result()

    # ------------------------------------------------------------ lifecycle

    def _ensure(self) -> bool:
        return self._dispatch(self._ensure_sync)

    def _ensure_sync(self) -> bool:
        """Launch the browser once; return False (and stay quiet) if impossible."""
        if self._browser is not None:
            return True
        if self._available is False:
            return False
        try:
            from playwright.sync_api import sync_playwright  # noqa: PLC0415
        except Exception:
            self._available = False
            return False
        last_err: Exception | None = None
        # Start Playwright once: a second sync_playwright().start() in
        # the same thread after stop() dies with "Sync API inside the
        # asyncio loop". Launch fallbacks share the one driver.
        try:
            self._pw = sync_playwright().start()
        except Exception as e:
            last_err = e
            self._pw = None
        if self._pw is not None:
            # Own browser first: bundled headless shell, then the full
            # bundled Chromium binary (headless-shell download is a
            # separate artifact that may be missing), then system
            # channels.
            attempts: list[dict] = [{"headless": True}]
            try:
                exe = self._pw.chromium.executable_path
                if exe:
                    attempts.append({"headless": True,
                                     "executable_path": exe})
            except Exception:
                pass
            attempts += [{"headless": True, "channel": c}
                         for c in ("chrome", "msedge")]
            for kw in attempts:
                try:
                    self._browser = self._pw.chromium.launch(**kw)
                    break
                except Exception as e:
                    last_err = e
                    continue
            if self._browser is None:
                try:
                    self._pw.stop()
                except Exception:
                    pass
                self._pw = None
        if self._browser is None:
            print(f"    [browser] unavailable — {type(last_err).__name__ if last_err else 'unknown'}: "
                  f"{str(last_err)[:120] if last_err else ''}")
            self._available = False
            return False
        try:
            ctx = self._browser.new_context(
                ignore_https_errors=self.ignore_https_errors)
            self._page = ctx.new_page()
            self._page.set_default_timeout(self.timeout_ms)
            self._page.on("console", self._on_console)
            self._available = True
            return True
        except Exception:
            self._available = False
            return False

    def _on_console(self, msg) -> None:
        try:
            self._console.append(msg.text)
        except Exception:
            pass

    @property
    def available(self) -> bool:
        return self._ensure()

    # ------------------------------------------------------------ primitives

    # Default execution-canary poll: either flag slot our payloads set.
    # Sink writes alone are NOT an early-exit signal — frameworks write
    # innerHTML during bootstrap, before the payload sink renders, so
    # exiting on sinks would trade detection for speed.
    _CANARY_POLL_JS = ("() => !!(window.__zd_xss_hit || "
                       "window.__ROBO_XSS_HIT__)")

    def _goto(self, url: str, settle_ms: int = 2000, fresh: bool = False,
              poll_js: str | None = None) -> bool:
        return self._dispatch(self._goto_sync, url, settle_ms, fresh,
                              poll_js)

    def _goto_sync(self, url: str, settle_ms: int = 2000, fresh: bool = False,
                   poll_js: str | None = None) -> bool:
        # Launch on first use: modules that visit pages directly (profile
        # CSP/imaging) may run before any detect_* call ensured the
        # browser, and navigating a never-launched page silently no-ops
        # while returning True — execution/fetch proof then never happens.
        if not self._ensure_sync():
            return False
        # Register the instrument ONCE: add_init_script accumulates, so
        # re-adding per navigation made every later page run N copies.
        if not getattr(self, "_instrumented", False):
            try:
                self._page.add_init_script(_INSTRUMENT)
                self._instrumented = True
            except Exception:
                pass
        # Reset canary state before navigating: a same-document (hash)
        # navigation does not rerun the init script, so a previous probe's
        # flag/sinks would leak into this one and fake an early exit (and,
        # for sink reads, a false reflection). Best-effort — about:blank
        # and cross-origin pages reject evaluate.
        try:
            self._page.evaluate(
                "() => { window.__zd_xss_hit = 0;"
                " window.__ROBO_XSS_HIT__ = null;"
                " window.__ROBO_SINKS__ = []; }")
        except Exception:
            pass
        console_at = len(self._console)
        if fresh:
            # Force a full unload first: an SPA treats a change of only the URL
            # hash as a same-document navigation, so `window` state (our canary
            # flag) would otherwise leak across probes.
            try:
                self._page.goto("about:blank", wait_until="domcontentloaded", timeout=10000)
            except Exception:
                pass
        try:
            self._page.goto(url, wait_until="domcontentloaded", timeout=self.timeout_ms)
        except Exception:
            # Navigation may have partially succeeded (e.g. networkidle timeout);
            # still worth reading whatever rendered.
            pass
        # Client-side JS (Angular/React) hydrates after domcontentloaded.
        # Poll for the execution canary (or a caller-supplied instrument
        # hit, e.g. a taint marker reaching a sink) and return as soon as
        # it fires instead of always burning the full settle; only a
        # negative visit pays the whole bounded wait. Live Juice Shop:
        # search payload flag lands ~0.4s after domcontentloaded, so a
        # positive visit returns in well under half the old fixed 2s.
        poll = poll_js or self._CANARY_POLL_JS
        waited = 0
        while waited < settle_ms:
            try:
                if self._page.evaluate(poll):
                    return True
            except Exception:
                pass
            if any("__ROBO_XSS_CONFIRMED_" in m
                   for m in self._console[console_at:]):
                return True
            step = min(50, settle_ms - waited)
            try:
                self._page.wait_for_timeout(step)
            except Exception:
                break
            waited += step
        return True

    def evaluate(self, js: str):
        return self._dispatch(self._evaluate_sync, js)

    def _evaluate_sync(self, js: str):
        try:
            return self._page.evaluate(js)
        except Exception:
            return None

    def _storage(self) -> dict:
        try:
            return self._page.evaluate(
                "() => ({"
                "  localStorage: Object.fromEntries(Object.entries(localStorage)),"
                "  sessionStorage: Object.fromEntries(Object.entries(sessionStorage)),"
                "  cookie: document.cookie"
                "})"
            ) or {}
        except Exception:
            return {}

    def close(self) -> None:
        if self._executor is not None:
            self._executor.submit(self._close_sync).result()
            self._executor.shutdown(wait=False)
            self._executor = None
            return
        self._close_sync()

    def _close_sync(self) -> None:
        try:
            if self._browser is not None:
                self._browser.close()
        except Exception:
            pass
        finally:
            self._browser = None
            self._page = None

    # ------------------------------------------------------------ detection

    def detect_dom_xss(self, surface: list[dict]) -> list[Finding]:
        return self._dispatch(self._detect_dom_xss_sync, surface)

    def _detect_dom_xss_sync(self, surface: list[dict]) -> list[Finding]:
        """Return DOM XSS findings with execution proof where possible.

        Two-phase and navigation-efficient:
        1. **Taint** — one navigation per route, every param carrying a *distinct*
           marker, so a single sink read attributes which params reach a sink.
        2. **Execution** — for each reflecting (route, param), replay with an
           execution canary and look for the fired callback.
        """
        if not self._ensure_sync():
            return []
        findings: list[Finding] = []

        # Candidate (route, param-list) pairs: discovered surface + common routes.
        routes: dict[str, list[str]] = {}
        for r in COMMON_CLIENT_ROUTES:
            routes[r] = list(COMMON_XSS_PARAMS)
        for s in surface:
            path = s.get("path", "")
            # API/file surface cannot reflect into a DOM sink in the
            # browser — visiting /api/... and /rest/... routes was pure
            # navigation cost. Only page-shaped paths get taint visits.
            if not path or path.startswith(
                    ("/api/", "/rest/", "/ftp/", "/assets/",
                     "/infrastructure/")) \
                    or "{" in path \
                    or re.search(r"\.(?:json|js|css|png|jpe?g|svg|ico|"
                                 r"xml|txt|md|pdf|map|woff2?)$", path, re.I):
                continue
            params = s.get("params") or list(COMMON_XSS_PARAMS[:4])
            routes.setdefault(path, [])
            for p in params:
                if p not in routes[path]:
                    routes[path].append(p)

        # Phase 1: taint. One navigation per route with distinct markers.
        # Hash-routed SPAs reflect at `#/route`, path-routed at `/route`; try
        # hash first (SPAs dominate) and fall back to path only when nothing
        # reflected. Unique markers make per-probe document resets unnecessary.
        reflecting: list[tuple[str, str]] = []
        for path, params in list(routes.items())[:24]:
            markers = {p: f"__ROBO_MARK_{_token()}__" for p in params[:8]}
            qs = urlencode(markers)
            route = path.lstrip("/")
            # Early-exit as soon as any marker reaches a sink; a negative
            # route pays only the reduced 650ms settle (was a fixed 2s;
            # live Juice sink writes land ~0.4s after domcontentloaded).
            marker_poll = (
                "() => { const d = (window.__ROBO_SINKS__ || [])"
                ".map(x => x.data || '').join(''); return "
                + " || ".join(f"d.includes({m!r})"
                              for m in markers.values()) + "; }"
                if markers else None)
            for form in (f"/#/{route}", f"/{route}"):
                self._console.clear()
                self._goto_sync(f"{self.base_url}{form}?{qs}",
                                settle_ms=650, poll_js=marker_poll)
                sinks = self._evaluate_sync("window.__ROBO_SINKS__") or []
                data = "".join((x.get("data") or "") for x in sinks if isinstance(x, dict))
                hits = [p for p, m in markers.items()
                        if m in data
                        and (path, p) not in [(a, b) for a, b, _ in reflecting]]
                # Remember WHICH routing form reflected (hash vs path):
                # phase 2 then visits only that form instead of both.
                reflecting.extend(
                    (path, p, "/#" if form.startswith("/#/") else "")
                    for p in hits)
                if hits:
                    break  # this routing form reflected; don't retry the other

        # Phase 2: execution canary on each reflecting sink (hash-first).
        # Grouped by sink-param: an SPA wildcard route often maps many routes to
        # one reflecting component, so the same param is ONE vuln reachable on
        # many paths — collapse to a single finding, not one per route alias.
        confirmed_by_param: dict[str, tuple[str, list[str], str, str]] = {}
        suspected_by_param: dict[str, tuple[str, list[str]]] = {}
        # Visit once per param, not once per route alias: try the first
        # reflecting path; only if every payload fails there do we spend
        # visits on the next alias. One param = one vuln either way.
        by_param: dict[str, list[tuple[str, str]]] = {}
        for path, param, prefix in reflecting:
            by_param.setdefault(param, []).append((path, prefix))
        for param, aliases in by_param.items():
            tok = _token()
            executed = False
            hit_path, hit_tmpl = aliases[0][0], ""
            for path, prefix in aliases:
                route = path.lstrip("/")
                for tmpl in _CANARY_PAYLOADS:
                    payload = tmpl.format(c=_CANARY_FMT.format(tok=tok))
                    qs = urlencode({param: payload})
                    self._console.clear()
                    # Canary-flag poll returns on execution; negatives
                    # pay 600ms, not the old fixed 2s.
                    self._goto_sync(
                        f"{self.base_url}{prefix}/{route}?{qs}",
                        settle_ms=600)
                    fired = f"__ROBO_XSS_CONFIRMED_{tok}__" in \
                        "\n".join(self._console)
                    flag = self._evaluate_sync("window.__ROBO_XSS_HIT__")
                    if fired or flag == tok:
                        executed = True
                        hit_path, hit_tmpl = path, tmpl
                        break
                if executed:
                    break
            all_paths = [p for p, _ in aliases]
            if executed:
                confirmed_by_param[param] = (hit_path, all_paths, tok,
                                             hit_tmpl)
            else:
                suspected_by_param[param] = (aliases[0][0], all_paths)

        for param, (path, paths, tok, tmpl) in confirmed_by_param.items():
            routes_note = f" (reachable via {len(paths)} routes: {', '.join(sorted(paths)[:6])})" if len(paths) > 1 else ""
            findings.append(Finding(confidence="confirmed", 
                title="DOM/reflected XSS — payload executed (confirmed)",
                severity="critical",
                category="injection",
                endpoint=f"{self.base_url}{path}?{param}=<payload>",
                description=(
                    f"Payload in parameter `{param}` executed in the browser "
                    f"(callback fired){routes_note}. This is proof of cross-site scripting, not reflection. "
                    f"Firing payload: {tmpl}"
                ),
                remediation="Encode/sanitize untrusted input on the client AND server; apply a strict CSP.",
                evidence=Evidence(method="GET", url=f"{self.base_url}{path}?{param}=<payload>",
                                  status=None, response_headers={},
                                  response_body=f"callback fired: {tok}"),
                tags=["xss", "dom-xss", "executed"],
            ))
        for param, (path, paths) in suspected_by_param.items():
            routes_note = f" (reachable via {len(paths)} routes)" if len(paths) > 1 else ""
            findings.append(Finding(
                title="Reflected into DOM sink (potential DOM XSS)",
                severity="high",
                category="injection",
                endpoint=f"{self.base_url}{path}?{param}=<marker>",
                description=(
                    f"Parameter `{param}` on `{path}` reached a DOM sink (innerHTML/"
                    f"document.write){routes_note}. Execution may be blocked by sanitization "
                    "or sink context; reported as suspected."
                ),
                remediation="HTML-encode dynamic content bound to innerHTML / document.write; prefer textContent and framework-safe bindings.",
                evidence=Evidence(method="GET", url=f"{self.base_url}{path}?{param}=<marker>",
                                  status=None, response_headers={},
                                  response_body="marker reached DOM sink"),
                confidence="suspected",
                tags=["xss", "dom-xss", "sink"],
            ))
        return findings

    def scan_client_secrets(self, pages: list[str]) -> list[Finding]:
        return self._dispatch(self._scan_client_secrets_sync, pages)

    def _scan_client_secrets_sync(self, pages: list[str]) -> list[Finding]:
        """Scan client-side storage on visited pages for embedded secrets."""
        if not self._ensure_sync():
            return []
        findings: list[Finding] = []
        targets = pages or [self.base_url + "/"]
        # Storage is origin-scoped: duplicate URLs re-read the same
        # store. Dedupe, and 450ms is ample for bootstrap writes.
        for url in list(dict.fromkeys(targets))[:10]:
            self._goto_sync(url, settle_ms=450)
            store = self._storage()
            blobs: list[tuple[str, str]] = []
            for scope, obj in (("localStorage", store.get("localStorage", {})),
                               ("sessionStorage", store.get("sessionStorage", {}))):
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        blobs.append((f"{scope}:{k}", str(v)))
            if store.get("cookie"):
                blobs.append(("cookie", str(store["cookie"])))
            for where, val in blobs:
                for pat, label in _SECRET_PATTERNS:
                    m = pat.search(val)
                    if m:
                        findings.append(Finding(confidence="suspected", 
                            title=f"Sensitive data in client storage ({label})",
                            severity="high",
                            category="identification-and-authentication",
                            endpoint=url,
                            description=(
                                f"A value matching `{label}` was found in {where}. "
                                "Secrets in client-side storage are readable by any XSS or by anyone with device access."
                            ),
                            remediation="Move secrets server-side; store only short-lived, scoped tokens in memory, never in localStorage.",
                            evidence=Evidence(method="GET", url=url, status=None,
                                              response_headers={}, response_body=val[:200]),
                            tags=["client-storage", "secret"],
                        ))
                        break
        return findings

    def detect_client_redirect(self, surface: list[dict]) -> list[Finding]:
        return self._dispatch(self._detect_client_redirect_sync, surface)

    def _detect_client_redirect_sync(self, surface: list[dict]) -> list[Finding]:
        """Detect open redirects that only a JS engine triggers."""
        if not self._ensure_sync():
            return []
        findings: list[Finding] = []
        evil = "https://evil.example.com/"
        redir_params = {"url", "uri", "next", "redirect", "return", "returnurl",
                        "returnto", "r", "goto", "callback", "dest", "target", "continue"}
        seen: set[tuple[str, str]] = set()
        for s in surface:
            path = s.get("path", "")
            for p in s.get("params", []):
                if p.lower() not in redir_params:
                    continue
                key = (path, p)
                if key in seen:
                    continue
                seen.add(key)
                url = f"{self.base_url}{path}?{urlencode({p: evil})}"
                self._goto_sync(url, settle_ms=550)
                try:
                    final = self._page.url
                except Exception:
                    continue
                if final.startswith(evil) or ("evil.example.com" in final):
                    findings.append(Finding(confidence="confirmed", 
                        title="Client-side open redirect (confirmed)",
                        severity="medium",
                        category="broken-access-control",
                        endpoint=url,
                        description=(
                            f"Parameter `{p}` caused the client to navigate to `{final}` "
                            "— an open redirect that only a JS engine triggers."
                        ),
                        remediation="Validate/allow-list redirect targets server-side; never navigate to untrusted input client-side.",
                        evidence=Evidence(method="GET", url=url, status=None,
                                          response_headers={}, response_body=f"final: {final}"),
                        tags=["open-redirect", "client-side"],
                    ))
        return findings
