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
        hidden: list[str] = []
        for inp in form.find_all(["input", "select", "textarea"]):
            name = inp.get("name") or inp.get("id")
            if name:
                params.append(name)
                if (inp.get("type") or "").lower() == "hidden":
                    hidden.append(name)
        row = {"method": method, "path": urlsplit(url).path or "/",
               "params": list(dict.fromkeys(params)), "source": "form"}
        if hidden:
            row["hidden_params"] = hidden
        if "json" in (form.get("enctype") or "").lower():
            row["body"] = "json"
        surface.append(row)

    # Standalone inputs outside any form (SPA search boxes etc.).
    form_inputs = {id(i) for f in soup.find_all("form")
                   for i in f.find_all(["input", "select", "textarea"])}
    loose = [i.get("name") or i.get("id")
             for i in soup.find_all(["input", "select", "textarea"])
             if id(i) not in form_inputs and (i.get("name") or i.get("id"))]
    if loose:
        surface.append({"method": "GET",
                        "path": urlsplit(base_url).path or "/",
                        "params": list(dict.fromkeys(loose)),
                        "source": "loose-input"})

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


# --------------------------------------------------------------------------- #
# JS bundle mining (phase 4): routes, API calls, params, secret shapes
# --------------------------------------------------------------------------- #
# Ahmi's hunt: 67 endpoints, 0 input surface, no auth session. The input
# surface of a modern app lives in its JS bundle — fetch/axios calls with
# methods and JSON body keys, template-literal path params, SPA routes —
# not in HTML forms. Mining only "/api/..." substrings and guessing
# params missed exactly that.

_STATIC_EXT = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|mp4|webp)$", re.I)
_PATH_OK = re.compile(r"^/[A-Za-z0-9_.\-~!$&'()*+,;=:@%/{}$:]*$")
_SECRET_ASSIGN = re.compile(
    r"(?i)\b(api[_-]?key|client[_-]?secret|access[_-]?token|"
    r"refresh[_-]?token|private[_-]?key|secret|password)\b\s*[:=]\s*"
    r"[\"'`]([^\"'`\s]{8,})[\"'`]")
_SECRET_SHAPES = [
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."
                       r"[A-Za-z0-9_-]{5,}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?"
                               r"PRIVATE KEY-----")),
    ("stripe-live-key", re.compile(r"\b[sp]k_live_[A-Za-z0-9]{16,}\b")),
]
_PLACEHOLDER = re.compile(
    r"(?i)example|placeholder|your[-_]|changeme|xxxx|test|dummy|sample|"
    r"redacted|\$\{|process\.env|import\.meta")


def _normalize_bundle_path(raw: str) -> tuple[str, list[str]] | None:
    """Bundle string -> (path, params) or None if not a route/API path.

    Template segments (``${id}``, ``:id``, ``{id}``) become ``{id}``
    path params; query strings contribute param names.
    """
    p = (raw or "").strip().strip("\"'`")
    if not p.startswith("/") or p.startswith("//") or len(p) < 2:
        return None
    if _STATIC_EXT.search(p.split("?")[0]):
        return None
    if any(c in p for c in " <>\\^|"):
        return None
    params: list[str] = []
    if "?" in p:
        p, query = p.split("?", 1)
        for kv in query.split("&"):
            name = kv.split("=", 1)[0].strip()
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                params.append(name)
    # ${expr} / ${user.id} -> {id}; :id and {id} stay named params.
    def _tmpl(m):
        expr = m.group(1)
        name = re.split(r"[.\[\]]", expr.strip())[-1] or "id"
        name = re.sub(r"[^A-Za-z0-9_]", "", name) or "id"
        params.append(name)
        return "{" + name + "}"
    p = re.sub(r"\$\{([^}]+)\}", _tmpl, p)
    p = re.sub(r"/:([A-Za-z_][A-Za-z0-9_]*)",
               lambda m: (params.append(m.group(1)),
                          "/{" + m.group(1) + "}")[1], p)
    for m in re.finditer(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", p):
        if m.group(1) not in params:
            params.append(m.group(1))
    p = p.rstrip("/.,;:)") or "/"
    if not _PATH_OK.match(p) or p in ("/", "/api", "/rest"):
        # Bare prefixes carry no input; keep only if params exist.
        if not params:
            return None
    if re.search(r"/(node_modules|webpack|__webpack|static/js|assets)/", p):
        return None
    return p, list(dict.fromkeys(params))


def _object_keys(snippet: str) -> list[str]:
    """Top-level-ish keys of a JS object literal snippet (body/params)."""
    keys = []
    for m in re.finditer(
            r"(?:^|(?<=[{,]))\s*[\"']?([A-Za-z_$][A-Za-z0-9_$]*)"
            r"[\"']?\s*(?=[:},])",
            snippet or ""):
        k = m.group(1)
        if k not in ("method", "headers", "params",
                     "Content-Type", "Authorization") and k not in keys:
            keys.append(k)
    return keys[:16]


def mine_js_bundle(text: str) -> dict:
    """Mine one JS bundle: API surface, SPA routes, secret shapes.

    Returns {"surface": [rows], "routes": [paths],
    "secrets": [{"kind", "redacted"}]}. Secret VALUES never leave this
    function — only kind + length, redacted.
    """
    body = text or ""
    rows: dict[tuple, dict] = {}

    def add(method: str, raw_path: str, params=(), source="bundle"):
        norm = _normalize_bundle_path(raw_path)
        if norm is None:
            return
        path, path_params = norm
        key = (method.upper(), path)
        row = rows.setdefault(key, {"method": method.upper(), "path": path,
                                    "params": [], "source": source})
        for p in list(path_params) + list(params):
            if p and p not in row["params"]:
                row["params"].append(p)

    # fetch(url, {method, body: JSON.stringify({keys})}) / fetch(url)
    for m in re.finditer(
            r"fetch\s*\(\s*[\"'`]([^\"'`]+)[\"'`]([^)]{0,400})\)", body):
        url, opts = m.group(1), m.group(2)
        method_m = re.search(r"method\s*:\s*[\"'`](\w+)[\"'`]", opts, re.I)
        method = method_m.group(1).upper() if method_m else "GET"
        params = []
        body_m = re.search(r"JSON\.stringify\s*\(\s*\{([^}]*)\}", opts)
        if body_m:
            params = _object_keys("{" + body_m.group(1) + "}")
        add(method, url, params, "bundle-fetch")
    # axios.get/post/put/patch/delete(url, {keys} | {params:{keys}})
    for m in re.finditer(
            r"axios\.(get|post|put|patch|delete)\s*\(\s*[\"'`]([^\"'`]+)"
            r"[\"'`]([^)]{0,400})\)", body, re.I):
        params = _object_keys(m.group(3))
        add(m.group(1), m.group(2), params, "bundle-axios")
    # $.ajax({url, method/type, data:{keys}}) and http.get/post (Angular)
    for m in re.finditer(
            r"(?:\$\.ajax|http\.(?:get|post|put|patch|delete))\s*\(\s*"
            r"(?:[\"'`]([^\"'`]+)[\"'`]([^)]{0,400})\)|\{([^}]{0,500})\})",
            body, re.I):
        if m.group(1):
            verb = re.search(r"http\.(\w+)", m.group(0), re.I)
            add(verb.group(1) if verb else "GET", m.group(1),
                _object_keys(m.group(2) or ""), "bundle-http")
        else:
            blob = m.group(3) or ""
            url_m = re.search(r"url\s*:\s*[\"'`]([^\"'`]+)[\"'`]", blob)
            meth_m = re.search(r"(?:method|type)\s*:\s*[\"'`](\w+)[\"'`]",
                               blob, re.I)
            if url_m:
                add(meth_m.group(1) if meth_m else "GET", url_m.group(1),
                    _object_keys(blob), "bundle-ajax")
    # Generic API path literals (existing extractor) with guessed params,
    # merged under the precise rows above.
    for path in extract_api_paths(body):
        for row in guess_api_surface({path}):
            add(row["method"], row["path"], row["params"], "bundle-path")
    # SPA routes: path: '/dashboard/:id', <Route path=...>, navigate('/x')
    routes: list[str] = []
    for pat in (r"path\s*:\s*[\"'`]([^\"'`]+)[\"'`]",
                r"<Route[^>]*\bpath\s*=\s*[\"'`]([^\"'`]+)[\"'`]",
                r"(?:navigate|push|replace)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]"):
        for m in re.finditer(pat, body):
            norm = _normalize_bundle_path(
                m.group(1) if m.group(1).startswith("/")
                else "/" + m.group(1))
            if norm and norm[0] not in routes:
                routes.append(norm[0])
                if norm[1]:  # route params are input surface too
                    add("GET", norm[0], norm[1], "spa-route")
    # Secret-shaped strings: kind + length only, value redacted here.
    secrets: list[dict] = []
    seen_kinds: set[str] = set()
    for m in _SECRET_ASSIGN.finditer(body):
        value = m.group(2)
        if _PLACEHOLDER.search(value):
            continue
        kind = m.group(1).lower().replace("-", "_")
        if kind not in seen_kinds:
            seen_kinds.add(kind)
            secrets.append({"kind": kind,
                            "redacted": f"[redacted len={len(value)}]"})
    for kind, rx in _SECRET_SHAPES:
        m = rx.search(body)
        if m and kind not in seen_kinds:
            seen_kinds.add(kind)
            secrets.append({"kind": kind,
                            "redacted": f"[redacted len={len(m.group(0))}]"})
    return {"surface": sorted(rows.values(),
                              key=lambda r: (r["path"], r["method"])),
            "routes": routes, "secrets": secrets}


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


def discover_bundle_surface(client: HttpClient, base_url: str,
                            html_body: str, max_bundles: int = 12):
    """Fetch same-origin JS bundles and mine the real input surface.

    Returns (findings, surface, info): surface rows carry method/path/
    params/source from fetch/axios calls, template path params, SPA
    routes and API literals; secret-shaped strings become ONE grouped
    lead with values redacted. Never leaves the target origin.
    """
    scripts = _same_origin_scripts(html_body, base_url)
    rows: dict[tuple, dict] = {}
    routes: list[str] = []
    secrets: list[dict] = []
    fetched = 0
    for su in scripts:
        if fetched >= max_bundles:
            break
        r = client.get(su)
        if r is None:
            continue
        fetched += 1
        ctype = r.headers.get("Content-Type", "")
        if not ("javascript" in ctype or "text/plain" in ctype
                or su.endswith((".js", ".mjs"))):
            continue
        mined = mine_js_bundle(r.text)
        for row in mined["surface"]:
            key = (row["method"], row["path"])
            existing = rows.setdefault(key, dict(row, params=[]))
            for param in row["params"]:
                if param not in existing["params"]:
                    existing["params"].append(param)
        for route in mined["routes"]:
            if route not in routes:
                routes.append(route)
        for secret in mined["secrets"]:
            if secret["kind"] not in {x["kind"] for x in secrets}:
                secrets.append(secret)
    findings: list[Finding] = []
    if secrets:
        kinds = ", ".join(f"{x['kind']} {x['redacted']}" for x in secrets)
        findings.append(Finding(
            confidence="suspected",
            title=(f"Secret-shaped value in JS bundle "
                   f"({len(secrets)} grouped, redacted)"),
            severity="medium", category="information-disclosure",
            endpoint=base_url,
            description=(f"Client bundle contains secret-shaped "
                         f"assignment(s): {kinds}. Values are redacted "
                         "in this report; verify whether they are live "
                         "credentials or public client identifiers."),
            remediation=("Move secrets server-side; rotate anything live "
                         "that shipped in a client bundle."),
            evidence=Evidence(method="GET", url=base_url, status=200,
                              response_headers={},
                              response_body=kinds),
            tags=["secret-shaped", "js-bundle", "client-side"]))
    info = {"bundles_fetched": fetched, "spa_routes": routes,
            "secret_kinds": [x["kind"] for x in secrets]}
    return findings, sorted(rows.values(),
                            key=lambda r: (r["path"], r["method"])), info


def discover_api_surface(client: HttpClient, base_url: str, html_body: str, max_bundles: int = 12) -> list[dict]:
    """Surface-only bundle discovery (compat wrapper)."""
    _findings, surface, _info = discover_bundle_surface(
        client, base_url, html_body, max_bundles=max_bundles)
    return surface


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


def _schema_params(spec: dict, schema, depth: int = 0) -> list[str]:
    """Field names from a JSON/form schema: properties, $ref, allOf/
    oneOf/anyOf composition, nested object properties (bounded)."""
    if not isinstance(schema, dict) or depth > 3:
        return []
    if "$ref" in schema:
        schema = _resolve_ref(spec, schema.get("$ref")) or {}
    params: list[str] = []
    props = schema.get("properties") or {}
    if isinstance(props, dict):
        for name, sub in props.items():
            params.append(str(name))
            params.extend(_schema_params(spec, sub, depth + 1))
    for combiner in ("allOf", "oneOf", "anyOf"):
        for sub in schema.get(combiner) or []:
            params.extend(_schema_params(spec, sub, depth + 1))
    items = schema.get("items")
    if isinstance(items, dict):
        params.extend(_schema_params(spec, items, depth + 1))
    return list(dict.fromkeys(params))


def _surface_from_openapi(spec: dict, base_url: str) -> list[dict]:
    """Extract (method, path, params, needs_auth) sinks from an OpenAPI spec.

    Params include path/query/header parameters (path-level and
    operation-level, ``$ref``-resolved) and *body field names* from
    JSON, form-urlencoded and multipart request bodies — exact fields
    for downstream modules instead of guesses.
    """
    servers = _collect_servers(spec, base_url)
    surface: list[dict] = []
    security_global = bool(spec.get("security"))

    def param_names(raw_params) -> list[str]:
        names = []
        for p in raw_params or []:
            if isinstance(p, dict) and "$ref" in p:
                p = _resolve_ref(spec, p.get("$ref")) or {}
            if isinstance(p, dict) and p.get("name"):
                names.append(str(p["name"]))
                # Swagger 2.0 body parameter carries a schema.
                names.extend(_schema_params(spec, p.get("schema") or {}))
        return names

    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        path_params = param_names(item.get("parameters"))
        # Template params in the path itself ({id}) are input surface.
        template_params = re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", path)
        for method, op in item.items():
            if method.upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
                continue
            if not isinstance(op, dict):
                continue
            params = list(dict.fromkeys(
                template_params + path_params +
                param_names(op.get("parameters"))))
            rb = op.get("requestBody") or {}
            if isinstance(rb, dict):
                if "$ref" in rb:
                    rb = _resolve_ref(spec, rb.get("$ref")) or {}
                for ctype, media in (rb.get("content") or {}).items():
                    if not isinstance(media, dict):
                        continue
                    if any(k in ctype for k in
                           ("json", "form-urlencoded", "multipart")):
                        params.extend(_schema_params(
                            spec, media.get("schema") or {}))
            params = list(dict.fromkeys(params))
            needs_auth = security_global or bool(op.get("security"))
            for server in servers:
                full = server.rstrip("/") + "/" + path.lstrip("/")
                surface.append({
                    "method": method.upper(),
                    "path": urlsplit(full).path or "/",
                    "params": params,
                    "needs_auth": needs_auth,
                    "source": "openapi",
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
        bundle_findings, bundle_surface, bundle_info = \
            discover_bundle_surface(client, client.base_url, root_resp.text)
        findings.extend(bundle_findings)
        for s in bundle_surface:
            endpoints.add(s["path"])
            surface.append(s)
        for route in bundle_info.get("spa_routes") or []:
            endpoints.add(route)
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
            for extra in ("source", "needs_auth", "hidden_params", "body"):
                if s.get(extra) is not None:
                    uniq[key][extra] = s[extra]
        for p in s["params"]:
            if p not in uniq[key]["params"]:
                uniq[key]["params"].append(p)

    return findings, sorted(endpoints), list(uniq.values())
