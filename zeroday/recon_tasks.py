"""Recon/enumeration as first-class tasks (human-pentester phase 2).

The engines already existed — ``recon_tools`` (crt.sh/wayback subdomains,
native+nmap ports, historical URLs), ``enumeration`` (JS/API surface),
``param_mining`` (hidden params), ``recon`` (fingerprint), ``dorking``,
``hands.fuzz_dirs`` — but chat could only reach a few of them, through
the hunt executor, with no scope labelling. This module wires them as
standalone, composable tasks with one scope rule:

* **Passive discovery may REPORT anything** it learns (crt.sh names,
  historical URLs, HAR hosts) — reporting sends no traffic to the host.
* **Active probing only touches in-scope hosts** (DNS brute is the one
  grey area: it queries the resolver, not the host; its hits are
  labelled passive until probed). Under exact-host scope a discovered
  subdomain is labelled ``passive-only`` and is never probed, port
  scanned, or fed to the hunt frontier as attackable surface.

Every task returns a dict with ``text`` (operator rendering), ``assets``
(hosts/endpoints/urls/params/ports for session+graph persistence) and
counts. Sources/resolvers/probers are injectable so tests run offline
against localhost fixtures and mocked passive sources.
"""

from __future__ import annotations

import concurrent.futures
import re
import socket
from urllib.parse import parse_qsl, urljoin, urlsplit

__all__ = [
    "SUBDOMAIN_WORDLIST", "scope_label", "in_scope", "dns_bruteforce",
    "resolve_host", "probe_live", "enumerate_subdomains", "live_hosts",
    "port_scan_task", "extract_js", "param_discovery", "fingerprint_tech",
    "collect_urls_task", "recon_sweep", "render_surface",
]

# Small high-yield wordlist for DNS brute (resolver queries only).
SUBDOMAIN_WORDLIST = [
    "www", "api", "app", "admin", "auth", "login", "dev", "staging",
    "stage", "test", "beta", "internal", "intranet", "vpn", "mail",
    "webmail", "portal", "dashboard", "docs", "blog", "shop", "store",
    "cdn", "static", "assets", "media", "files", "upload", "uploads",
    "backup", "db", "database", "mysql", "postgres", "redis", "mongo",
    "jenkins", "ci", "git", "gitlab", "jira", "confluence", "grafana",
    "kibana", "prometheus", "metrics", "status", "health", "monitor",
    "gateway", "proxy", "ws", "socket", "graphql", "rest", "v1", "v2",
    "oauth", "sso", "accounts", "account", "users", "user", "profile",
    "billing", "payments", "pay", "checkout", "orders", "support",
    "help", "forum", "community", "news", "search", "analytics",
    "tracking", "ads", "partners", "partner", "vendor", "client",
    "clients", "customer", "customers", "employee", "hr", "finance",
    "legacy", "old", "new", "demo", "sandbox", "qa", "uat", "preprod",
    "prod", "production", "origin", "edge", "lb", "cluster", "node",
    "server", "host", "remote", "ftp", "sftp", "ssh", "smtp", "pop",
    "imap", "mx", "ns1", "ns2", "dns", "whois", "registry", "repo",
    "packages", "download", "downloads", "update", "updates", "api-dev",
    "api-staging", "dev-api", "admin-api", "internal-api", "mobile",
    "m", "ios", "android", "web", "site", "home", "main", "secure",
    "private", "public", "open", "data", "lake", "warehouse", "etl",
    "ml", "ai", "model", "inference", "search-api", "auth-api",
]


def _host_of(url_or_host: str) -> str:
    raw = str(url_or_host or "").strip().lower()
    if "://" in raw:
        return (urlsplit(raw).hostname or "").lower()
    return raw.split("/")[0].split(":")[0].rstrip(".")


def in_scope(host: str, scope: dict | None, *,
             domain: str | None = None) -> bool:
    """Active-probing permission for ``host``.

    Pinned conversational scope decides exactly (exact-host excludes
    subdomains). With no pinned scope, the operator-named domain and
    its subdomains are the working scope (Scope.from_target default);
    anything else is passive-only.
    """
    host = _host_of(host)
    if not host:
        return False
    if scope and (scope.get("hosts") or scope.get("excluded")):
        from .hands import scope_allows
        return scope_allows(scope, host) is True
    if domain:
        domain = _host_of(domain)
        return host == domain or host.endswith("." + domain)
    return True


def scope_label(host: str, scope: dict | None, *,
                domain: str | None = None) -> str:
    if in_scope(host, scope, domain=domain):
        return "in-scope"
    if scope and scope.get("hosts") and not scope.get(
            "include_subdomains"):
        return "passive-only (outside exact-host scope — report only, " \
               "never probed)"
    return "passive-only (out of scope — report only, never probed)"


def _emit(on_event, name: str, state: str, result: str = "") -> None:
    if on_event is None:
        return
    try:
        on_event({"type": "step", "name": name, "state": state,
                  "result": str(result)[:160]})
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# Subdomains: passive (crt.sh/wayback/external) + DNS brute + live probe
# --------------------------------------------------------------------------- #

def resolve_host(host: str, resolver=None) -> list[str]:
    """Resolve to IPs; [] when it does not resolve. Injectable."""
    if resolver is not None:
        try:
            return list(resolver(host) or [])
        except Exception:
            return []
    try:
        infos = socket.getaddrinfo(host, None)
        return sorted({str(i[4][0]) for i in infos})
    except Exception:
        return []


def dns_bruteforce(domain: str, wordlist=None, resolver=None,
                   workers: int = 16) -> list[str]:
    """DNS-brute common labels. Queries the resolver only — the target
    host itself receives no traffic, so hits are passive discoveries
    until an in-scope live probe touches them."""
    domain = _host_of(domain)
    labels = list(wordlist or SUBDOMAIN_WORDLIST)

    def check(label: str) -> str | None:
        host = f"{label}.{domain}"
        return host if resolve_host(host, resolver) else None

    found: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, workers)) as ex:
        for host in ex.map(check, labels):
            if host:
                found.append(host)
    return sorted(found)


def probe_live(hosts, scope: dict | None = None, *, domain: str | None = None,
               prober=None, workers: int = 16) -> list[dict]:
    """Live-probe IN-SCOPE hosts only (http+https root). Out-of-scope
    hosts come back labelled passive-only with ``probed: False`` —
    they are reported, never touched."""
    rows: list[dict] = []

    def default_prober(host: str) -> dict:
        import requests
        for scheme in ("https", "http"):
            try:
                r = requests.get(f"{scheme}://{host}/", timeout=6,
                                 allow_redirects=False,
                                 headers={"User-Agent": "zeroday-recon"})
                return {"live": True, "scheme": scheme,
                        "status": r.status_code,
                        "server": r.headers.get("Server", "")}
            except Exception:
                continue
        return {"live": False}

    def one(host: str) -> dict:
        host = _host_of(host)
        label = scope_label(host, scope, domain=domain)
        if not in_scope(host, scope, domain=domain):
            return {"host": host, "label": label, "probed": False,
                    "live": None}
        result = (prober or default_prober)(host) or {}
        return {"host": host, "label": label, "probed": True,
                "live": bool(result.get("live")),
                "scheme": result.get("scheme"),
                "status": result.get("status"),
                "server": result.get("server", "")}

    hosts = sorted({_host_of(h) for h in hosts if _host_of(h)})
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, workers)) as ex:
        rows = list(ex.map(one, hosts))
    return rows


def enumerate_subdomains(domain: str, scope: dict | None = None, *,
                         passive_sources: dict | None = None,
                         brute: bool = True, probe: bool = True,
                         wordlist=None, resolver=None, prober=None,
                         on_event=None) -> dict:
    """Passive sources (crt.sh cert-transparency + wayback by default,
    reusing recon_tools) + DNS brute with the small wordlist, then
    resolve + live-probe in-scope hosts only."""
    domain = _host_of(domain)
    if not domain or "." not in domain:
        return {"error": f"subdomain enumeration needs a domain, got "
                         f"{domain!r} — say 'enumerate subdomains of "
                         f"example.com'", "blocked": True}
    _emit(on_event, f"subdomain enum {domain} (passive)", "running")
    if passive_sources is None:
        from .recon_tools import crt_sh_subdomains, wayback_subdomains
        passive_sources = {"crt.sh": crt_sh_subdomains,
                           "wayback": wayback_subdomains}
    sources: dict[str, list[str]] = {}
    found: set[str] = set()
    for name, fn in passive_sources.items():
        try:
            hosts = [h for h in (fn(domain) or [])
                     if _host_of(h) == domain
                     or _host_of(h).endswith("." + domain)]
        except Exception:
            hosts = []
        if hosts:
            sources[name] = sorted({_host_of(h) for h in hosts})
            found.update(sources[name])
        _emit(on_event, f"passive source {name}", "completed",
              f"{len(hosts)} host(s)")
    if brute:
        _emit(on_event, "DNS brute (small wordlist, resolver only)",
              "running")
        brute_hosts = dns_bruteforce(domain, wordlist=wordlist,
                                     resolver=resolver)
        if brute_hosts:
            sources["dns-brute"] = brute_hosts
            found.update(brute_hosts)
        _emit(on_event, "DNS brute", "completed",
              f"{len(brute_hosts)} resolving")
    found.discard(domain)
    subdomains = sorted(found)
    rows = probe_live([domain] + subdomains, scope, domain=domain,
                      prober=prober) if probe else [
        {"host": h, "label": scope_label(h, scope, domain=domain),
         "probed": False, "live": None} for h in [domain] + subdomains]
    live = [r for r in rows if r.get("live")]
    passive_only = [r for r in rows if not r["probed"]]
    lines = [f"Subdomains of **{domain}**: **{len(subdomains)}** found "
             f"(sources: {', '.join(f'{k}×{len(v)}' for k, v in sources.items()) or 'none answered — UNKNOWN, not empty'}); "
             f"**{len(live)} live** in-scope"
             + (f"; **{len(passive_only)} passive-only** (reported, "
                f"never probed)" if passive_only else "") + ":"]
    for r in rows[:60]:
        state = ("live " + str(r.get("status") or "")
                 if r.get("live") else
                 "not live" if r["probed"] else "passive-only")
        lines.append(f"- `{r['host']}` [{state}] {r['label']}"
                     + (f" server={r['server']}" if r.get("server")
                        else ""))
    if len(rows) > 60:
        lines.append(f"…and {len(rows) - 60} more (all in session surface).")
    if not subdomains:
        lines.append("- no subdomains from passive sources or DNS brute; "
                     "that is a negative result, not proof none exist "
                     "(UNKNOWN).")
    _emit(on_event, f"subdomain enum {domain}", "completed",
          f"{len(subdomains)} found, {len(live)} live")
    return {"ok": True, "domain": domain, "subdomains": subdomains,
            "count": len(subdomains), "sources": {k: len(v) for k, v
                                                  in sources.items()},
            "hosts": rows, "live_hosts": [r["host"] for r in live],
            "passive_only": [r["host"] for r in passive_only],
            "assets": {"hosts": rows,
                       "subdomains": subdomains,
                       "live_hosts": [r["host"] for r in live]},
            "text": "\n".join(lines)}


def live_hosts(hosts, scope: dict | None = None, *,
               domain: str | None = None, prober=None,
               on_event=None) -> dict:
    """Check which known hosts are live (in-scope probing only)."""
    hosts = sorted({_host_of(h) for h in hosts or [] if _host_of(h)})
    if not hosts:
        return {"error": "no hosts known yet — say 'enumerate subdomains "
                         "of <domain>' first, or 'check live hosts "
                         "<host> <host>'", "blocked": True}
    _emit(on_event, f"live-host check ({len(hosts)})", "running")
    rows = probe_live(hosts, scope, domain=domain, prober=prober)
    live = [r for r in rows if r.get("live")]
    lines = [f"Live hosts: **{len(live)}/{len(rows)}** live "
             f"(in-scope probed; passive-only hosts reported, not "
             f"touched):"]
    for r in rows[:60]:
        lines.append(f"- `{r['host']}` "
                     + (f"live {r.get('status') or ''} "
                        f"({r.get('scheme') or '?'})" if r.get("live")
                        else "not live" if r["probed"]
                        else "passive-only — not probed")
                     + f" [{r['label']}]")
    _emit(on_event, "live-host check", "completed", f"{len(live)} live")
    return {"ok": True, "hosts": rows,
            "live_hosts": [r["host"] for r in live],
            "assets": {"hosts": rows,
                       "live_hosts": [r["host"] for r in live]},
            "text": "\n".join(lines)}


# --------------------------------------------------------------------------- #
# Ports / fingerprint / JS / params / URLs
# --------------------------------------------------------------------------- #

def port_scan_task(host: str, scope: dict | None = None, *,
                   ports=None, domain: str | None = None,
                   scanner=None, on_event=None) -> dict:
    """Builtin socket connect scan (top ports) + nmap when present.
    Active probing: in-scope hosts only, refused otherwise."""
    host = _host_of(host)
    if not host:
        return {"error": "port scan needs a host — say 'port scan "
                         "127.0.0.1'", "blocked": True}
    if not in_scope(host, scope, domain=domain or host):
        return {"error": f"scope gate: {host} is {scope_label(host, scope, domain=domain)} "
                         f"— port scan refused (active probing is "
                         f"in-scope only; update the scope first)",
                "blocked": True}
    _emit(on_event, f"port scan {host}", "running")
    if scanner is not None:
        result = scanner(host, ports)
    else:
        from .recon_tools import native_port_scan, run_nmap, _which
        found = set(native_port_scan(host, ports))
        sources = {"native-connect": sorted(found)}
        if _which("nmap"):
            nmap_ports = run_nmap(host, ports=ports)
            if nmap_ports:
                sources["nmap"] = sorted(nmap_ports)
                found.update(nmap_ports)
        result = {"open_ports": sorted(found), "sources": sources}
    open_ports = sorted(result.get("open_ports") or [])
    services = {21: "ftp", 22: "ssh", 25: "smtp", 53: "dns", 80: "http",
                443: "https", 445: "smb", 3306: "mysql", 3389: "rdp",
                5432: "postgres", 6379: "redis", 8080: "http-alt",
                8443: "https-alt", 9200: "elasticsearch",
                11211: "memcached", 27017: "mongodb"}
    lines = [f"Port scan **{host}** (builtin connect scan"
             + (" + nmap" if "nmap" in (result.get("sources") or {})
                else "; nmap not installed — say **install nmap**")
             + f"): **{len(open_ports)} open**"]
    lines += [f"- `{host}:{p}` {services.get(p, '')}".rstrip()
              for p in open_ports[:60]]
    if not open_ports:
        lines.append("- no open ports in the scanned set — filtered/"
                     "unscanned ports remain UNKNOWN, never 'safe'.")
    _emit(on_event, f"port scan {host}", "completed",
          f"{len(open_ports)} open")
    return {"ok": True, "host": host, "open_ports": open_ports,
            "sources": result.get("sources") or {},
            "assets": {"ports": {host: open_ports},
                       "hosts": [{"host": host, "label": "in-scope",
                                  "probed": True, "live": bool(open_ports)}]},
            "text": "\n".join(lines)}


def _fetch_text(url: str, session=None, timeout: float = 12.0):
    """GET via injectable session; returns (status, headers, text)."""
    if session is None:
        import requests
        session = requests.Session()
    r = session.get(url, timeout=timeout, allow_redirects=True,
                    headers={"User-Agent": "zeroday-recon"})
    return r.status_code, dict(r.headers or {}), r.text or ""


def fingerprint_tech(url: str, scope: dict | None = None, *,
                     session=None, on_event=None) -> dict:
    """Tech fingerprint from headers/body/cookies (recon.py reuse)."""
    if not re.match(r"https?://", url or "", re.IGNORECASE):
        url = "http://" + str(url or "")
    host = _host_of(url)
    if not in_scope(host, scope, domain=host):
        return {"error": f"scope gate: {host} is "
                         f"{scope_label(host, scope)} — fingerprint "
                         f"refused", "blocked": True}
    _emit(on_event, f"fingerprint {url}", "running")
    try:
        status, headers, body = _fetch_text(url, session=session)
    except Exception as e:
        return {"error": f"fingerprint fetch failed: "
                         f"{type(e).__name__}: {e}"}
    from .recon import (fingerprint_body, fingerprint_cookies,
                        fingerprint_headers, os_hint)
    tech = list(dict.fromkeys(
        fingerprint_headers(headers) + fingerprint_body(body)))
    cookie_names = []
    set_cookie = headers.get("Set-Cookie") or headers.get("set-cookie") \
        or ""
    cookie_names += [p.split("=", 1)[0].strip()
                     for p in set_cookie.split(",") if "=" in p]
    tech = list(dict.fromkeys(tech + fingerprint_cookies(cookie_names)))
    security = [h for h in ("Content-Security-Policy",
                            "Strict-Transport-Security", "X-Frame-Options",
                            "X-Content-Type-Options")
                if h in headers or h.lower() in
                {k.lower() for k in headers}]
    os_name = os_hint(headers, tech)
    lines = [f"Fingerprint **{url}** (HTTP {status}): "
             f"**tech:** {', '.join(tech) or 'none identified (UNKNOWN — not proof of a clean stack)'}"
             + (f" · **OS hint:** {os_name}" if os_name else "")
             + f" · **server:** {headers.get('Server') or headers.get('server') or '—'}"
             + f" · security headers: {', '.join(security) or 'none of CSP/HSTS/XFO/XCTO'}"]
    _emit(on_event, f"fingerprint {url}", "completed",
          ", ".join(tech[:4]) or "no tech identified")
    return {"ok": True, "url": url, "status": status, "tech": tech,
            "os": os_name, "headers": {k: v for k, v in headers.items()
                                       if k.lower() not in
                                       ("set-cookie", "cookie",
                                        "authorization")},
            "cookie_names": cookie_names,
            "security_headers": security,
            "assets": {"tech": tech, "hosts": [
                {"host": host, "label": "in-scope", "probed": True,
                 "live": True, "status": status}]},
            "text": "\n".join(lines)}


def extract_js(base_url: str, scope: dict | None = None, *,
               session=None, max_bundles: int = 12,
               on_event=None) -> dict:
    """Find JS files on a page and extract endpoints from them
    (enumeration.extract_api_paths + hands JS summary reuse).
    Same-host/in-scope bundles only; other hosts reported passive."""
    if not re.match(r"https?://", base_url or "", re.IGNORECASE):
        base_url = "http://" + str(base_url or "")
    host = _host_of(base_url)
    if not in_scope(host, scope, domain=host):
        return {"error": f"scope gate: {host} is "
                         f"{scope_label(host, scope)} — JS extraction "
                         f"refused", "blocked": True}
    _emit(on_event, f"JS extraction {base_url}", "running")
    try:
        _status, _headers, body = _fetch_text(base_url, session=session)
    except Exception as e:
        return {"error": f"JS extraction fetch failed: "
                         f"{type(e).__name__}: {e}"}
    from .enumeration import _same_origin_scripts, extract_api_paths
    from .hands import summarize_download
    scripts = _same_origin_scripts(body, base_url)
    # Inline + referenced scripts on other hosts: report, never fetch
    # unless in scope.
    all_refs = sorted({urljoin(base_url, m) for m in re.findall(
        r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", body, re.I)})
    passive_refs = [u for u in all_refs if u not in scripts
                    and not in_scope(_host_of(u), scope, domain=host)]
    endpoints: set[str] = set(extract_api_paths(body))
    fetched: list[str] = []
    for script_url in scripts[:max_bundles]:
        _emit(on_event, f"fetch JS {urlsplit(script_url).path}",
              "running")
        try:
            _s, _h, js = _fetch_text(script_url, session=session)
        except Exception:
            continue
        fetched.append(script_url)
        endpoints |= extract_api_paths(js)
        summary = summarize_download(js.encode(), script_url,
                                     "application/javascript")
        endpoints |= set(summary.get("endpoints") or [])
    endpoint_list = sorted(endpoints)
    lines = [f"JS surface on **{base_url}**: **{len(scripts)} JS "
             f"file(s)** same-origin ({len(fetched)} fetched), "
             f"**{len(endpoint_list)} endpoint path(s)** extracted"
             + (f"; {len(passive_refs)} cross-host script(s) reported "
                f"passive-only (not fetched)" if passive_refs else "")
             + ":"]
    lines += [f"- js `{u}`" for u in scripts[:20]]
    lines += [f"- endpoint `{e}`" for e in endpoint_list[:40]]
    if not endpoint_list:
        lines.append("- no endpoint literals found — minified/obfuscated "
                     "bundles hide routes; surface is UNKNOWN, not empty.")
    _emit(on_event, "JS extraction", "completed",
          f"{len(endpoint_list)} endpoints")
    return {"ok": True, "url": base_url, "js_files": scripts,
            "fetched": fetched, "passive_js": passive_refs,
            "endpoints": endpoint_list,
            "assets": {"js_files": scripts,
                       "endpoints": endpoint_list,
                       "js_endpoints": endpoint_list},
            "text": "\n".join(lines)}


class _ParamClient:
    """HttpClient-shaped adapter for param_mining.mine_params."""

    def __init__(self, session=None, timeout: float = 10.0):
        if session is None:
            import requests
            session = requests.Session()
        self.session, self.timeout = session, timeout

    def get(self, url):
        try:
            return self.session.get(
                url, timeout=self.timeout, allow_redirects=False,
                headers={"User-Agent": "zeroday-recon"})
        except Exception:
            return None


def param_discovery(url: str, scope: dict | None = None, *,
                    known_urls=None, session=None, client=None,
                    wordlist=None, on_event=None) -> dict:
    """Hidden-parameter discovery (param_mining differential mining)
    plus passive params already observed in known URLs."""
    if not re.match(r"https?://", url or "", re.IGNORECASE):
        url = "http://" + str(url or "")
    host = _host_of(url)
    if not in_scope(host, scope, domain=host):
        return {"error": f"scope gate: {host} is "
                         f"{scope_label(host, scope)} — param discovery "
                         f"refused", "blocked": True}
    passive: set[str] = set()
    for known in [url] + list(known_urls or []):
        passive |= {k for k, _v in parse_qsl(urlsplit(str(known)).query)}
    _emit(on_event, f"param discovery {url}", "running")
    from .param_mining import mine_params
    found = mine_params(client or _ParamClient(session), url,
                        wordlist=wordlist)
    lines = [f"Parameters on **{url}**: **{len(found)} hidden** "
             f"discovered by differential mining, "
             f"{len(passive)} already observed passively:"]
    lines += [f"- hidden param `{p}`" for p in found[:40]]
    lines += [f"- observed param `{p}`" for p in sorted(passive)[:20]]
    if not found:
        lines.append("- no hidden params accepted differentially — "
                     "untested names/methods remain UNKNOWN.")
    _emit(on_event, "param discovery", "completed",
          f"{len(found)} hidden")
    path = urlsplit(url).path or "/"
    return {"ok": True, "url": url, "params": found,
            "passive_params": sorted(passive),
            "assets": {"params": {path: sorted(set(found) | passive)},
                       "endpoints": [path]},
            "text": "\n".join(lines)}


def collect_urls_task(domain: str, scope: dict | None = None, *,
                      sources: dict | None = None,
                      on_event=None) -> dict:
    """Historical URL collection (wayback/gau reuse). URLs are passive
    reports; only in-scope ones become hunt surface."""
    domain = _host_of(domain)
    if not domain:
        return {"error": "collect urls needs a domain", "blocked": True}
    _emit(on_event, f"collect urls {domain} (passive)", "running")
    if sources is None:
        from .recon_tools import collect_urls
        result = collect_urls(domain)
        urls, source_counts = result.get("urls") or [], \
            result.get("sources") or {}
    else:
        urls_set: set[str] = set()
        source_counts = {}
        for name, fn in sources.items():
            try:
                got = list(fn(domain) or [])
            except Exception:
                got = []
            source_counts[name] = len(got)
            urls_set.update(got)
        urls = sorted(urls_set)
    in_urls = [u for u in urls
               if in_scope(_host_of(u), scope, domain=domain)]
    passive_urls = [u for u in urls if u not in set(in_urls)]
    endpoints = sorted({urlsplit(u).path or "/" for u in in_urls})
    params: dict[str, list[str]] = {}
    for u in in_urls:
        names = [k for k, _v in parse_qsl(urlsplit(u).query)]
        if names:
            path = urlsplit(u).path or "/"
            params[path] = sorted(set(params.get(path, [])) | set(names))
    lines = [f"Historical URLs for **{domain}**: **{len(urls)}** "
             f"(sources: {', '.join(f'{k}×{v}' for k, v in source_counts.items()) or 'none answered — UNKNOWN'}); "
             f"**{len(in_urls)} in-scope** → {len(endpoints)} endpoint "
             f"path(s) for the hunt frontier"
             + (f"; {len(passive_urls)} passive-only (reported, never "
                f"probed)" if passive_urls else "") + ":"]
    lines += [f"- `{u}`" for u in in_urls[:30]]
    lines += [f"- passive-only `{u}`" for u in passive_urls[:10]]
    _emit(on_event, "collect urls", "completed", f"{len(urls)} urls")
    return {"ok": True, "domain": domain, "urls": urls,
            "in_scope_urls": in_urls, "passive_urls": passive_urls,
            "count": len(urls), "sources": source_counts,
            "assets": {"urls": in_urls, "passive_urls": passive_urls,
                       "endpoints": endpoints, "params": params},
            "text": "\n".join(lines)}


# --------------------------------------------------------------------------- #
# Composable sweep + surface rendering
# --------------------------------------------------------------------------- #

def recon_sweep(target: str, scope: dict | None = None, *,
                steps=None, passive_sources: dict | None = None,
                url_sources: dict | None = None, resolver=None,
                prober=None, session=None, scanner=None,
                on_event=None) -> dict:
    """'Start recon on X': fingerprint → subdomains → live hosts →
    ports (in-scope) → collect urls → JS endpoints → params.
    Each step is the standalone task above; failures degrade to a
    labelled UNKNOWN line, never a silent skip."""
    if not re.match(r"https?://", target or "", re.IGNORECASE):
        host = _host_of(target)
        scheme = "http" if host in ("localhost", "::1") or \
            host.startswith("127.") else "https"
        target = f"{scheme}://{target}"
    host = _host_of(target)
    is_domain = "." in host and not re.fullmatch(
        r"(?:\d{1,3}\.){3}\d{1,3}", host) and host != "localhost"
    wanted = list(steps or ["fingerprint", "subdomains", "live",
                            "ports", "urls", "js", "params"])
    results: dict[str, dict] = {}
    lines = [f"**Recon sweep on {target}** — plan: "
             + " → ".join(wanted)
             + f" (scope: {'exact-host ' + ', '.join(scope.get('hosts') or []) if scope and scope.get('hosts') and not scope.get('include_subdomains') else 'target + subdomains'})"]
    assets: dict = {"hosts": [], "endpoints": [], "urls": [],
                    "params": {}, "ports": {}, "tech": [],
                    "subdomains": [], "live_hosts": [], "js_files": []}

    def absorb(result: dict) -> None:
        for key, value in (result.get("assets") or {}).items():
            if isinstance(value, dict):
                for k, v in value.items():
                    if isinstance(v, list):
                        assets.setdefault(key, {})[k] = sorted(
                            set(assets.get(key, {}).get(k, [])) | set(v))
                    else:
                        assets.setdefault(key, {})[k] = v
            elif isinstance(value, list):
                existing = assets.setdefault(key, [])
                for item in value:
                    if item not in existing:
                        existing.append(item)

    def run_step(name: str, fn) -> None:
        _emit(on_event, f"recon step {name}", "running")
        try:
            result = fn()
        except Exception as e:
            result = {"error": f"{type(e).__name__}: {e}"}
        results[name] = result
        if result.get("error"):
            lines.append(f"⏭ {name}: {result['error']} (UNKNOWN, "
                         f"not skipped silently)")
            _emit(on_event, f"recon step {name}", "failed",
                  result["error"][:120])
        else:
            absorb(result)
            lines.append(result.get("text", ""))
            _emit(on_event, f"recon step {name}", "completed")

    if "fingerprint" in wanted:
        run_step("fingerprint", lambda: fingerprint_tech(
            target, scope, session=session, on_event=on_event))
    subs: list[str] = []
    if "subdomains" in wanted:
        if is_domain:
            run_step("subdomains", lambda: enumerate_subdomains(
                host, scope, passive_sources=passive_sources,
                probe="live" in wanted, resolver=resolver,
                prober=prober, on_event=on_event))
            subs = results.get("subdomains", {}).get("subdomains") or []
        else:
            lines.append("⏭ subdomains: target is an IP/localhost — "
                         "subdomain enumeration does not apply.")
            results["subdomains"] = {"skipped": True}
    if "live" in wanted and "subdomains" not in wanted:
        run_step("live", lambda: live_hosts(
            [host] + subs, scope, domain=host, prober=prober,
            on_event=on_event))
    if "ports" in wanted:
        run_step("ports", lambda: port_scan_task(
            host, scope, domain=host, scanner=scanner,
            on_event=on_event))
    if "urls" in wanted:
        if is_domain:
            run_step("urls", lambda: collect_urls_task(
                host, scope, sources=url_sources, on_event=on_event))
        else:
            lines.append("⏭ urls: historical-URL collection needs a "
                         "domain, not an IP/localhost.")
            results["urls"] = {"skipped": True}
    if "js" in wanted:
        run_step("js", lambda: extract_js(
            target, scope, session=session, on_event=on_event))
    if "params" in wanted:
        run_step("params", lambda: param_discovery(
            target, scope, known_urls=assets.get("urls"),
            session=session, on_event=on_event))
    assets["endpoints"] = sorted(set(assets.get("endpoints") or []))
    return {"ok": True, "target": target, "steps": results,
            "assets": assets, "text": "\n\n".join(lines)}


def render_surface(surface: dict, what: str = "all") -> str:
    """Follow-up rendering: 'look at subdomains/directories/live
    targets' from session results — no new traffic."""
    surface = surface or {}
    lines: list[str] = []

    def section(title: str, rows: list[str]) -> None:
        lines.append(f"**{title}** ({len(rows)}):")
        lines.extend([f"- {r}" for r in rows[:60]] or
                     ["- none recorded yet — run recon first "
                      "(UNKNOWN, not empty)"])
        if len(rows) > 60:
            lines.append(f"…and {len(rows) - 60} more.")

    if what in ("all", "subdomains", "hosts"):
        hosts = surface.get("hosts") or []
        rows = []
        for h in hosts:
            if isinstance(h, dict):
                state = ("live" if h.get("live") else
                         "not live" if h.get("probed")
                         else "passive-only")
                rows.append(f"`{h.get('host')}` [{state}] "
                            f"{h.get('label', '')}".rstrip())
            else:
                rows.append(f"`{h}`")
        for sub in surface.get("subdomains") or []:
            if not any(sub in r for r in rows):
                rows.append(f"`{sub}`")
        section("Hosts/subdomains", rows)
    if what in ("all", "live", "live_hosts", "targets"):
        section("Live targets",
                [f"`{h}`" for h in surface.get("live_hosts") or []])
    if what in ("all", "directories", "dirs"):
        section("Directories",
                [f"`{d.get('path')}` -> {d.get('status')}"
                 if isinstance(d, dict) else f"`{d}`"
                 for d in surface.get("directories") or []])
    if what in ("all", "endpoints"):
        section("Endpoints",
                [f"`{e}`" for e in surface.get("endpoints") or []])
    if what in ("all", "urls"):
        section("URLs", [f"`{u}`" for u in surface.get("urls") or []])
    if what in ("all", "ports"):
        rows = [f"`{h}:{p}`" for h, ports in
                (surface.get("ports") or {}).items() for p in ports]
        section("Open ports", rows)
    if what in ("all", "js"):
        section("JS files",
                [f"`{u}`" for u in surface.get("js_files") or []])
        section("JS endpoints",
                [f"`{e}`" for e in surface.get("js_endpoints") or []])
    if what in ("all", "params"):
        rows = [f"`{path}` ?{p}" for path, names in
                (surface.get("params") or {}).items() for p in names]
        section("Parameters", rows)
    if what in ("all", "tech"):
        section("Tech", [str(t) for t in surface.get("tech") or []])
    return "\n".join(lines) if lines else \
        "No recon surface recorded yet — say **start recon on <target>**."
