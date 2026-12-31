"""Endpoint enumeration: common paths, sensitive files, and link crawling."""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from .findings import Evidence, Finding
from .http_client import HttpClient

# Common/interesting paths to probe. Small but high-signal.
COMMON_PATHS = [
    "admin", "admin/", "administrator", "login", "api", "api/", "api/v1",
    "robots.txt", "sitemap.xml", ".well-known/security.txt", "users", "user",
    "config", "config.php", "config.json", "config.yaml", ".git/config",
    ".git/HEAD", ".env", ".env.example", ".env.bak", "backup", "backup.zip",
    "backup.sql", "db.sql", "dump.sql", "phpinfo.php", "info.php", "test.php",
    "console", "debug", "actuator", "actuator/health", "metrics", "status",
    "server-status", "swagger", "swagger.json", "swagger-ui.html", "docs",
    "graphql", "graphiql", "wp-login.php", "wp-admin", "wp-json/",
    "xmlrpc.php", "readme.html", "web.config", ".htaccess", ".DS_Store",
    # Generic modern REST/API surface (SPAs put the attack surface here).
    "rest", "rest/", "api/v2", "api/users", "api/login", "api/health",
    "api/config", "openapi.json", "api/docs", "v1/", "v2/", "uploads/",
    "upload", "file-upload", "ftp/", "support/logs", "support/logs/access.log",
]

SENSITIVE_PATHS = {
    ".git/config": "Exposed Git repository",
    ".git/HEAD": "Exposed Git repository",
    ".env": "Exposed environment file",
    ".env.bak": "Exposed environment file",
    "config.php": "Exposed configuration file",
    "config.json": "Exposed configuration file",
    "backup.zip": "Exposed backup archive",
    "backup.sql": "Exposed database backup",
    "db.sql": "Exposed database backup",
    "dump.sql": "Exposed database backup",
    "phpinfo.php": "PHP info disclosure",
    "info.php": "PHP info disclosure",
    "server-status": "Apache server-status",
    "metrics": "Exposed metrics endpoint",
    "support/logs": "Exposed server access logs",
    "support/logs/access.log": "Exposed server access logs",
}

SENSITIVE_BODY_MARKERS = {
    "[branch": "Git repository contents exposed",
    "ref: refs/heads": "Git repository contents exposed",
    "DB_PASSWORD": "Environment file with credentials exposed",
    "SECRET_KEY": "Environment file with secrets exposed",
    "DATABASE_URL": "Environment file with credentials exposed",
    "PASSWORD": "Credentials exposed in response",
}


def extract_links(body: str, base_url: str) -> list[str]:
    """Extract same-origin href/src links from HTML."""
    soup = BeautifulSoup(body, "html.parser")
    base_netloc = urlsplit(base_url).netloc
    links: set[str] = set()
    for tag in soup.find_all(["a", "link", "script", "img", "form", "iframe"]):
        for attr in ("href", "src", "action"):
            val = tag.get(attr)
            if not val:
                continue
            url = urljoin(base_url, val)
            split = urlsplit(url)
            if split.scheme not in ("http", "https"):
                continue
            if split.netloc != base_netloc:
                continue
            links.add(urlsplit(url)._replace(query="", fragment="").geturl())
    return list(links)


def extract_input_surface(body: str, base_url: str) -> list[dict]:
    """Find (method, path, param_names) sinks from forms and query strings.

    Returns a list of dicts: {'method': 'GET'|'POST', 'path': '/x', 'params': ['q', ...]}.
    """
    soup = BeautifulSoup(body, "html.parser")
    base_netloc = urlsplit(base_url).netloc
    surface: list[dict] = []

    def _ok(url: str) -> bool:
        s = urlsplit(url)
        return s.scheme in ("http", "https") and s.netloc == base_netloc

    for form in soup.find_all("form"):
        action = form.get("action") or ""
        url = urljoin(base_url, action)
        if not _ok(url):
            continue
        method = (form.get("method") or "get").upper()
        params: list[str] = []
        for inp in form.find_all(["input", "select", "textarea"]):
            name = inp.get("name")
            if name:
                params.append(name)
        surface.append({"method": method, "path": urlsplit(url).path or "/", "params": params})

    for a in soup.find_all("a"):
        href = a.get("href") or ""
        url = urljoin(base_url, href)
        if not _ok(url):
            continue
        q = urlsplit(url).query
        if q:
            params = [kv.split("=", 1)[0] for kv in q.split("&") if "=" in kv]
            surface.append({"method": "GET", "path": urlsplit(url).path or "/", "params": params})

    return surface


def directory_listing(body: str) -> bool:
    return bool(re.search(r"<title>Index of /|Parent Directory", body, re.I))


# ---------------------------------------------------------------------------
# SPA / JSON-API endpoint discovery (bundle extraction)
# ---------------------------------------------------------------------------

# Quoted-string API path prefixes found in JS bundles. Covers Angular/React/
# Vue single-page apps whose attack surface is a JSON REST/GraphQL API that
# HTML forms never expose. Matches paths as substrings (`` `/rest/user/login` ``
# backticks, `` `${host}/rest/...` `` templates, and plain quoted strings alike).
API_PATH_RE = re.compile(
    r"/(?:rest|api|b2b|graphql|graphiql|ftp|file-upload|upload|admin|encryptionkeys|snippets)(?:/[A-Za-z0-9_\-]+)*"
)
API_PATH_RE_V = re.compile(r"/v[0-9]+/(?:[A-Za-z0-9_\-]+/)*[A-Za-z0-9_\-]+")

# Heuristic param guess for extracted API paths, so existing injection modules
# know which query/body fields to target.
API_PARAM_GUESS = [
    (re.compile(r"login|signin|auth|token", re.I), "POST", ["email", "password", "username"]),
    (re.compile(r"search|query", re.I), "GET", ["q", "query"]),
    (re.compile(r"upload", re.I), "POST", ["file"]),
    (re.compile(r"users?|accounts?|profiles?|me", re.I), "GET", ["id"]),
    (re.compile(r"orders?|products?|items?|baskets?", re.I), "GET", ["id"]),
]


def extract_api_paths(body: str) -> set[str]:
    """Pull API path string literals out of a JS bundle's source text."""
    paths: set[str] = set()
    for m in API_PATH_RE.finditer(body):
        p = m.group(0)
        # Strip trailing punctuation/brace leakage from the surrounding code.
        p = p.rstrip(".,;:)}]'\"").rstrip("/")
        if p.startswith("/") and len(p) > 2:
            paths.add(p)
    for m in API_PATH_RE_V.finditer(body):
        p = m.group(0).rstrip(".,;:)}]'\"").rstrip("/")
        if p.startswith("/v"):
            paths.add(p)
    return paths


def guess_api_surface(paths: set[str]) -> list[dict]:
    """Turn extracted API paths into (method, path, params) surface sinks."""
    surface: list[dict] = []
    for path in sorted(paths):
        method, params = "GET", ["q", "id"]
        for rx, m, ps in API_PARAM_GUESS:
            if rx.search(path):
                method, params = m, list(ps)
                break
        surface.append({"method": method, "path": path, "params": params})
    return surface


def _same_origin_scripts(html_body: str, base_url: str) -> list[str]:
    """Same-origin <script src> URLs from a page (bundle + sourcemap inputs)."""
    base_netloc = urlsplit(base_url).netloc
    soup = BeautifulSoup(html_body, "html.parser")
    scripts: list[str] = []
    for tag in soup.find_all("script"):
        src = tag.get("src")
        if src:
            u = urljoin(base_url, src)
            if urlsplit(u).netloc == base_netloc:
                scripts.append(u)
    return scripts


def discover_api_surface(client: HttpClient, base_url: str, html_body: str, max_bundles: int = 12) -> list[dict]:
    """Fetch same-origin JS bundles and recover the app's REST/API endpoints.

    Returns a surface list (method/path/params) ready to feed the attack
    battery. Never leaves the target origin. Capped to bound cost.
    """
    scripts = _same_origin_scripts(html_body, base_url)
    paths: set[str] = set()
    fetched = 0
    for su in scripts:
        if fetched >= max_bundles:
            break
        r = client.get(su)
        if r is None:
            continue
        fetched += 1
        # Only JS-like content. Scan the whole bundle: minified Angular/React
        # bundles are multi-MB and the API paths live near the end, so a small
        # window here would silently drop most of the attack surface.
        ctype = r.headers.get("Content-Type", "")
        if "javascript" in ctype or "text/plain" in ctype or su.endswith(".js") or su.endswith(".mjs"):
            paths |= extract_api_paths(r.text)
    return guess_api_surface(paths)


# ---------------------------------------------------------------------------
# OpenAPI / Swagger / API-documentation discovery
# ---------------------------------------------------------------------------

# Locations where an OpenAPI 2/3 spec (or Swagger UI) is commonly served. We
# probe them all and parse whatever JSON/YAML spec is returned — this is how a
# scanner finds *backend-only* routes that no JS bundle or HTML link references
# (e.g. a deprecated-but-live B2B API).
OPENAPI_PATHS = [
    "/openapi.json", "/openapi.yaml", "/openapi.yml",
    "/swagger.json", "/swagger.yaml", "/swagger.yml",
    "/api-docs", "/api-docs/", "/api-docs/swagger.json", "/api-docs/openapi.json",
    "/v2/api-docs", "/v3/api-docs", "/v1/api-docs", "/api/swagger.json",
    "/swagger-ui.html", "/swagger/index.html", "/docs/openapi.json",
    "/api/openapi.json", "/api.json", "/spec.json", "/swagger-ui/openapi.json",
    "/api-docs/swagger-ui-init.js", "/api-docs/swagger-ui-bundle.js",
]

# How an OpenAPI spec advertises auth on a path/operation: these keys signal a
# bearer/JWT requirement that the authenticated-session manager should satisfy.
_AUTH_HINTS = re.compile(r"bearer|jwt|token|authorization|security", re.I)


def _extract_embedded_json(text: str, key: str = "swaggerDoc") -> str | None:
    """Extract a JSON object embedded in JS as `key: { ... }` (swagger-ui-init)."""
    idx = text.find(key)
    if idx < 0:
        return None
    brace = text.find("{", idx)
    if brace < 0:
        return None
    depth = 0
    in_str = False
    esc = False
    for i in range(brace, len(text)):
        c = text[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[brace:i + 1]
    return None


def _parse_openapi(text: str) -> dict | None:
    """Parse an OpenAPI/Swagger spec from JSON, YAML, or embedded swagger-ui JS."""
    t = text.lstrip("\ufeff").strip()
    if not t:
        return None
    if t[0] in "{[":
        try:
            import json as _json
            return _json.loads(t)
        except Exception:
            return None
    # swagger-ui-express embeds the spec in swagger-ui-init.js as `swaggerDoc`.
    embedded = _extract_embedded_json(t)
    if embedded:
        try:
            import json as _json
            doc = _json.loads(embedded)
            if "paths" in doc:
                return doc
        except Exception:
            pass
    try:
        import yaml as _yaml
        return _yaml.safe_load(t)
    except Exception:
        return None


def _collect_servers(spec: dict, base_url: str) -> list[str]:
    """Resolve the spec's server base paths against the target origin.

    OpenAPI `servers[].url` is often relative (`/b2b/v2`), so paths in the spec
    resolve against it — this is exactly how `/b2b/v2/orders` is assembled.
    """
    servers: list[str] = []
    for s in spec.get("servers", []) or []:
        u = s.get("url") if isinstance(s, dict) else s
        if not u:
            continue
        if u.startswith(("http://", "https://")):
            servers.append(u.rstrip("/"))
        else:
            servers.append(urljoin(base_url + "/", u.lstrip("/")).rstrip("/"))
    # Swagger 2.0 uses basePath + host/schemes.
    if not servers:
        base = spec.get("basePath", "")
        host = spec.get("host", "")
        if host and host.startswith(("http://", "https://")):
            servers.append((host.rstrip("/") + base).rstrip("/"))
        elif base:
            servers.append(urljoin(base_url + "/", base.lstrip("/")).rstrip("/"))
    if not servers:
        servers.append(base_url.rstrip("/"))
    return servers


def _resolve_ref(spec: dict, ref: str) -> dict | None:
    """Resolve a `#/components/schemas/X` (or `#/definitions/X`) reference."""
    if not ref or not ref.startswith("#/"):
        return None
    parts = ref.lstrip("#/").split("/")
    node = spec
    for p in parts:
        p = p.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or p not in node:
            return None
        node = node[p]
    return node if isinstance(node, dict) else None


def _surface_from_openapi(spec: dict, base_url: str) -> list[dict]:
    """Extract (method, path, params, needs_auth) sinks from an OpenAPI spec.

    Params include *body/request-body field names* (e.g. ``orderLinesData``), so
    downstream modules can target the exact field instead of guessing.
    """
    servers = _collect_servers(spec, base_url)
    surface: list[dict] = []
    security_global = bool(spec.get("security"))
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
                continue
            if not isinstance(op, dict):
                continue
            params: list[str] = []
            for p in op.get("parameters") or []:
                name = p.get("name") if isinstance(p, dict) else None
                if name:
                    params.append(name)
            # Body field names from the requestBody schema (JSON bodies),
            # resolving `$ref` into components/schemas when the schema is
            # referenced rather than inlined.
            rb = op.get("requestBody") or {}
            if isinstance(rb, dict):
                content = rb.get("content") or {}
                for ctype, media in content.items():
                    if not isinstance(media, dict) or "json" not in ctype:
                        continue
                    schema = media.get("schema") or {}
                    if "$ref" in schema:
                        schema = _resolve_ref(spec, schema.get("$ref")) or schema
                    props = schema.get("properties") or {}
                    if isinstance(props, dict):
                        params.extend(k for k in props.keys())
                    break
            needs_auth = security_global or bool(op.get("security"))
            for server in servers:
                full = server.rstrip("/") + "/" + path.lstrip("/")
                surface.append({
                    "method": method.upper(),
                    "path": urlsplit(full).path or "/",
                    "params": params,
                    "needs_auth": needs_auth,
                })
    return surface


def discover_openapi_surface(client: HttpClient, base_url: str) -> tuple[list[Finding], list[dict]]:
    """Probe common OpenAPI/Swagger locations and recover documented endpoints.

    Returns (findings, surface). An exposed spec is itself a low-severity info
    disclosure; its documented endpoints become attack surface with exact
    parameter names and auth requirements.
    """
    findings: list[Finding] = []
    surface: list[dict] = []
    for p in OPENAPI_PATHS:
        url = urljoin(base_url + "/", p.lstrip("/"))
        r = client.get(url)
        if r is None or r.status_code != 200:
            continue
        spec = _parse_openapi(r.text)
        if not spec or "paths" not in spec:
            continue
        findings.append(Finding(confidence="suspected", 
            title="OpenAPI/Swagger specification exposed",
            severity="low",
            category="information-disclosure",
            endpoint=url,
            description=(
                f"`{p}` serves a parseable OpenAPI/Swagger spec — documented "
                "endpoints, parameters, and auth schemes are disclosed to attackers."
            ),
            remediation="Restrict API documentation to authenticated/authorized users; disable in production.",
            evidence=Evidence(method="GET", url=url, status=200,
                              response_headers=dict(r.headers),
                              response_body=r.text[:400]),
            tags=["openapi", "swagger", "api-docs", "disclosure"],
        ))
        surface.extend(_surface_from_openapi(spec, base_url))
        break  # one spec is enough; parse the first valid one
    return findings, surface





def _spa_fallback(body: str, root_body: str) -> bool:
    """True when `body` is the SPA index fallback (same shell as the root page).

    Single-page apps serve their index shell for every unknown route, so a 200
    on `/.git/config` or `/admin` means nothing unless the body differs from `/`.
    Shells regenerate per-request nonces/attributes, so exact equality misses
    them — compare the <title> and near-identical structure instead.
    """
    if not root_body:
        return False
    if body.strip() == root_body.strip():
        return True
    bt = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    rt = re.search(r"<title[^>]*>(.*?)</title>", root_body, re.I | re.S)
    if bt and rt and bt.group(1).strip() == rt.group(1).strip():
        import difflib
        ratio = difflib.SequenceMatcher(
            None, body[:4000], root_body[:4000]).ratio()
        return ratio > 0.90
    return False


def enumerate_endpoints(
    client: HttpClient, max_depth: int = 1, max_links: int = 60
) -> tuple[list[Finding], list[str], list[dict]]:
    findings: list[Finding] = []
    endpoints: set[str] = set()
    surface: list[dict] = []

    # Root body, captured once, is the SPA-fallback baseline.
    root_resp = client.get(client.base_url + "/")
    root_body = root_resp.text if root_resp is not None else ""

    sensitive_redirects: list[tuple] = []
    # 1. Probe common paths.
    for path in COMMON_PATHS:
        url = urljoin(client.base_url + "/", path)
        resp = client.get(url)
        if resp is None:
            continue
        status = resp.status_code
        endpoints.add(path)
        if path in SENSITIVE_PATHS and status == 200:
            if _spa_fallback(resp.text, root_body):
                continue  # SPA index fallback, not an exposed file
            title = SENSITIVE_PATHS[path]
            # A bare 200 proves reachability, not disclosure: confirmed
            # only when the body carries sensitive-content markers and
            # differs from the root/SPA baseline; otherwise a lead.
            proven = any(m in resp.text for m in SENSITIVE_BODY_MARKERS) \
                or any(m in resp.text for m in
                       ("root:x:0:0:", "GET /", "POST /", "phpinfo()", "PHP Version"))
            findings.append(
                Finding(confidence="confirmed" if proven else "suspected",
                    title=title,
                    severity="high" if proven else "medium",
                    category="information-disclosure",
                    endpoint=url,
                    description=f"Sensitive path `/{path}` returned HTTP 200 with content.",
                    remediation=f"Remove or deny access to `/{path}` at the web server / deployment layer.",
                    evidence=Evidence(
                        method="GET", url=url, status=status,
                        response_headers=dict(resp.headers),
                        response_body=resp.text,
                    ),
                    tags=["sensitive-file"],
                )
            )
        elif path in SENSITIVE_PATHS and status in (301, 302, 307, 308):
            # Phase 4: a redirect is the app protecting the path, not
            # exposing it. Collect and emit ONE grouped hardening note
            # after the loop — never one finding per path (Ahmi's flood:
            # dozens of identical LEAD/HARDENING lines, 0 confirmed).
            sensitive_redirects.append((path, status, url, dict(resp.headers)))

    if sensitive_redirects:
        paths = ", ".join(f"/{p} ({st})" for p, st, _u, _h in sensitive_redirects)
        _p0, _st0, _u0, _h0 = sensitive_redirects[0]
        findings.append(Finding(
            confidence="hardening",
            title=(f"Redirect to sensitive path "
                   f"({len(sensitive_redirects)} grouped — none exposed)"),
            severity="info",
            category="information-disclosure",
            endpoint=_u0,
            description=(
                f"{len(sensitive_redirects)} sensitive path(s) redirect "
                f"instead of serving content: {paths}. A redirect is the "
                "app protecting the surface; nothing was exposed. "
                "Deprioritised — one grouped note, not one lead per path."),
            remediation="Confirm the redirect targets are not reachable unauthenticated.",
            evidence=Evidence(method="GET", url=_u0, status=_st0,
                              response_headers=_h0),
            tags=["sensitive-file", "sensitive-redirect-grouped"],
        ))

    # 2. Crawl links from the root, bounded by depth.
    seen: set[str] = set()
    queue: list[tuple[str, int]] = [(client.base_url + "/", 0)]
    while queue and len(seen) < max_links:
        url, depth = queue.pop(0)
        if url in seen or depth > max_depth:
            continue
        seen.add(url)
        resp = client.get(url)
        if resp is None or "text/html" not in resp.headers.get("Content-Type", ""):
            continue
        surface.extend(extract_input_surface(resp.text, url))
        if directory_listing(resp.text):
            findings.append(
                Finding(confidence="suspected", 
                    title="Directory listing enabled",
                    severity="low",
                    category="misconfiguration",
                    endpoint=url,
                    description="Directory listing is enabled; file names are enumerable.",
                    remediation="Disable directory indexes (e.g. `Options -Indexes` in Apache, `autoindex off` in nginx).",
                    evidence=Evidence(method="GET", url=url, status=resp.status_code,
                                      response_headers=dict(resp.headers),
                                      response_body=resp.text[:400]),
                    tags=["directory-listing"],
                )
            )
        for link in extract_links(resp.text, url):
            if link not in seen:
                endpoints.add(urlsplit(link).path)
                if depth < max_depth:
                    queue.append((link, depth + 1))

    # 3. SPA/API discovery: recover REST/GraphQL endpoints from JS bundles.
    if root_resp is not None and "text/html" in root_resp.headers.get("Content-Type", ""):
        for s in discover_api_surface(client, client.base_url, root_resp.text):
            endpoints.add(s["path"])
            surface.append(s)
        # 3b. Sourcemap mining: <bundle>.js.map ships the original unminified
        # sources — API route literals survive there when the minified bundle
        # strips them.
        from .param_mining import discover_sourcemap_paths
        scripts = _same_origin_scripts(root_resp.text, client.base_url)
        for p in discover_sourcemap_paths(client, client.base_url, scripts):
            if p not in endpoints:
                endpoints.add(p)
                surface.append({"method": "GET", "path": p, "params": ["q", "id"]})

    # 4. OpenAPI/Swagger discovery: documented endpoints (including backend-only
    #    routes the frontend never references) with exact body-field names.
    openapi_findings, openapi_surface = discover_openapi_surface(client, client.base_url)
    findings.extend(openapi_findings)
    for s in openapi_surface:
        endpoints.add(s["path"])
        surface.append(s)

    # 5. Hidden-parameter mining (arjun-style): endpoints with no known params
    #    are probed for unadvertised parameters via differential responses.
    from .param_mining import mine_params
    covered = {s["path"] for s in surface if s.get("params")}
    bare_paths = [p for p in sorted(endpoints)
                  if p not in covered and not p.startswith(".")][:10]
    bare_paths += [s["path"] for s in surface
                   if not s.get("params") and s["path"] not in bare_paths][:5]
    for path in bare_paths:
        url = urljoin(client.base_url + "/", path.lstrip("/"))
        mined = mine_params(client, url)
        if not mined:
            continue
        for s in surface:
            if s["path"] == path:
                for p in mined:
                    if p not in s["params"]:
                        s["params"].append(p)
                break
        else:
            surface.append({"method": "GET", "path": path, "params": mined})

    # De-dupe surface entries.
    uniq: dict[tuple[str, str], dict] = {}
    for s in surface:
        key = (s["method"], s["path"])
        if key not in uniq:
            uniq[key] = {"method": s["method"], "path": s["path"], "params": []}
        for p in s["params"]:
            if p not in uniq[key]["params"]:
                uniq[key]["params"].append(p)

    return findings, sorted(endpoints), list(uniq.values())
