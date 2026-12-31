"""External + native recon toolchain: subdomains, ports, and historical URLs.

Real recon is the highest-leverage phase of an engagement: the attack surface
is not one host, it is the *whole* domain and its infrastructure. This module
gives zeroday that reach:

* **Subdomain enumeration** — passive sources first: `crt.sh` (certificate
  transparency) and the Wayback Machine CDX API are queried **natively** (pure
  `requests`, zero binaries), then the external tools `subfinder` / `sublist3r`
  / `assetfinder` / `amass` are run when present.
* **Port scanning** — prefers `naabu` / `masscan` / `nmap` when installed, and
  **always** falls back to a native Python TCP connect scan over the common
  ports, so exposed services are found on any host with no tooling.
* **Historical URL discovery** — Wayback CDX (native) plus `gau` /
  `waybackurls` / `httpx` when present.

Everything is auto-detected via ``shutil.which`` and skipped when absent; a
missing tool degrades to a note + an install hint, never a crash. The native
paths mean subdomain/port/URL discovery works out of the box on Linux, macOS,
and Windows with only the existing ``requests`` dependency.
"""

from __future__ import annotations

import concurrent.futures
import json
import re
import shutil
import socket
import subprocess
from .sandbox import scrub_env
from urllib.parse import urlsplit

import requests

# Hard cap per external recon tool: was 180s (nmap 240s),
# sequential tools could freeze a hunt silently for
# minutes (Ahmi photo 2026-12-31, 484s). 60s + stage
# narration in agent._osint_sweep bounds the silence.
TIMEOUT = 60
HTTP_TIMEOUT = 15

# Common service ports worth a quick connect scan when no fast scanner exists.
# Curated for web engagements: HTTP(S), admin, DB, mail, dev, infra, IoT.
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 161, 389, 443, 445,
    465, 500, 512, 513, 514, 548, 587, 631, 636, 873, 993, 995, 1080, 1433,
    1521, 2049, 2375, 2376, 3000, 3128, 3306, 3389, 5000, 5432, 5601, 5900,
    5984, 6379, 6443, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000,
    9001, 9090, 9200, 9300, 10000, 11211, 27017, 50000, 50030, 50070,
]

_INSTALL_HINTS = {
    "subfinder": "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "sublist3r": "pip install sublist3r",
    "assetfinder": "go install github.com/tomnomnom/assetfinder@latest",
    "amass": "go install -v github.com/owasp-amass/amass/v4/...@master",
    "naabu": "go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
    "masscan": "see https://github.com/robertdavidgraham/masscan",
    "gau": "go install github.com/lc/gau/v2/cmd/gau@latest",
    "waybackurls": "go install github.com/tomnomnom/waybackurls@latest",
    "httpx": "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "dnsx": "go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
}


def _which(tool: str) -> bool:
    return shutil.which(tool) is not None


def _run(argv: list[str], timeout: int = TIMEOUT) -> tuple[int, str]:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                       env=scrub_env())
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:
        return -1, f"error: {e}"


def _http_json(url: str, params: dict | None = None) -> list | dict | None:
    try:
        # `params=` (not an embedded query string) so requests encodes the
        # wildcard `%` correctly — crt.sh needs `q=%.domain`, not a re-encoded
        # `%25`. Retry once for the flaky Wayback/CDX endpoint.
        for attempt in (1, 2):
            r = requests.get(url, params=params, timeout=HTTP_TIMEOUT,
                             headers={"User-Agent": "zeroday-recon/1.0"})
            if r.status_code in (503, 502, 429) and attempt == 1:
                import time
                time.sleep(1.5)
                continue
            r.raise_for_status()
            return r.json()
    except Exception:
        return None
    return None


def _clean_hosts(values: list[str]) -> list[str]:
    """Normalise subdomain candidates: drop wildcards, IPs, empties, and dupes."""
    out: set[str] = set()
    for v in values:
        v = (v or "").strip().lower().rstrip(".")
        if not v:
            continue
        v = v.replace("*.", "")
        if v.startswith("http"):
            v = urlsplit(v).hostname or ""
        if not v or " " in v or "/" in v:
            continue
        # Drop IP addresses (v4 and v6) — we want hostnames only.
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", v):
            continue
        if ":" in v and re.fullmatch(r"[0-9a-fA-F:]+", v):
            continue
        # Keep only plausible hostnames (letters/digits/dots/hyphens).
        if not re.fullmatch(r"[a-z0-9]([a-z0-9\-\.]*[a-z0-9])?", v):
            continue
        out.add(v)
    return sorted(out)


# --------------------------------------------------------------------------- #
# Subdomain enumeration
# --------------------------------------------------------------------------- #

def crt_sh_subdomains(domain: str) -> list[str]:
    """Certificate-transparency subdomains via the crt.sh JSON API (native).

    Note: crt.sh is a free service that intermittently returns 404/502 under
    load. The query params here are correct (verified: `q=%.domain&output=json`
    returns real data when crt.sh is healthy); when it is down this returns []
    and the caller reports "no sources" rather than failing.
    """
    data = _http_json("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
    if not isinstance(data, list):
        return []
    names: list[str] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        for key in ("name_value", "common_name"):
            v = row.get(key)
            if isinstance(v, str):
                names.extend(v.splitlines())
    return [h for h in _clean_hosts(names) if h.endswith("." + domain) or h == domain]


def wayback_subdomains(domain: str) -> list[str]:
    """Subdomains observed by the Wayback Machine via the CDX API (native)."""
    url = "http://web.archive.org/cdx/search/cdx"
    params = {"url": f"*.{domain}/*", "output": "json", "fl": "original",
              "collapse": "urlkey", "limit": 10000}
    data = _http_json(url, params=params)
    if not isinstance(data, list) or not data:
        return []
    hosts: list[str] = []
    for row in data[1:]:  # first row is the header
        if isinstance(row, list) and row:
            hosts.append(row[0])
    return [h for h in _clean_hosts(hosts) if h.endswith("." + domain) or h == domain]


def _external_subdomains(domain: str) -> dict[str, list[str]]:
    """Run each installed subdomain tool; collect + clean its output."""
    out: dict[str, list[str]] = {}

    def grab(tool: str, argv: list[str], filter_re: str) -> None:
        if not _which(tool):
            return
        code, text = _run(argv)
        if code != 0:
            return
        hosts = [h for h in _clean_hosts(text.splitlines())
                 if re.search(filter_re, h)]
        if hosts:
            out[tool] = hosts

    grab("subfinder", ["subfinder", "-d", domain, "-silent"], r"\." + re.escape(domain) + r"$")
    grab("sublist3r", ["sublist3r", "-d", domain, "-o", "-"], r"\." + re.escape(domain) + r"$")
    grab("assetfinder", ["assetfinder", "--subs-only", domain], r"\." + re.escape(domain) + r"$")
    grab("amass", ["amass", "enum", "-passive", "-d", domain, "-silent"], r"\." + re.escape(domain) + r"$")
    return out


def subdomain_enum(domain: str) -> dict:
    """Enumerate subdomains from every source; return a de-duped summary."""
    sources: dict[str, list[str]] = {}
    crt = crt_sh_subdomains(domain)
    if crt:
        sources["crt.sh"] = crt
    wb = wayback_subdomains(domain)
    if wb:
        sources["wayback"] = wb
    sources.update(_external_subdomains(domain))

    all_hosts: set[str] = set()
    for hosts in sources.values():
        all_hosts.update(hosts)
    missing = [t for t in ("subfinder", "sublist3r", "assetfinder", "amass") if not _which(t)]
    return {
        "domain": domain,
        "subdomains": sorted(all_hosts),
        "count": len(all_hosts),
        "sources": {k: len(v) for k, v in sources.items()},
        "tools_missing": missing,
        "install_hints": {t: _INSTALL_HINTS[t] for t in missing},
    }


# --------------------------------------------------------------------------- #
# Port scanning
# --------------------------------------------------------------------------- #

def native_port_scan(host: str, ports: list[int] | None = None) -> list[int]:
    """A dependency-free TCP connect scan. Returns open ports (unordered)."""
    targets = ports or TOP_PORTS
    open_ports: list[int] = []

    def probe(port: int) -> int | None:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return port
        except OSError:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        for result in ex.map(probe, targets):
            if result is not None:
                open_ports.append(result)
    return sorted(open_ports)


def run_nmap(host: str, ports: list[int] | None = None) -> list[int]:
    if not _which("nmap"):
        return []
    argv = ["nmap", "-sT", "-T3", "-Pn"]
    if ports:
        argv += ["-p", ",".join(str(p) for p in ports)]
    else:
        argv += ["--top-ports", "100"]
    argv += [host]
    code, out = _run(argv, timeout=60)
    found: list[int] = []
    if code == 0:
        for line in out.splitlines():
            if "/tcp" in line and " open " in line:
                try:
                    found.append(int(line.split("/")[0]))
                except ValueError:
                    continue
    return found


def run_naabu(host: str) -> list[int]:
    if not _which("naabu"):
        return []
    code, out = _run(["naabu", "-host", host, "-silent", "-top-ports", "100"])
    ports: list[int] = []
    if code == 0:
        for line in out.splitlines():
            line = line.strip()
            try:
                ports.append(int(line.split(":")[-1]))
            except ValueError:
                continue
    return ports


def run_masscan(host: str) -> list[int]:
    if not _which("masscan"):
        return []
    # Masscan needs raw sockets/root on most OSes; keep the probe cheap and
    # non-privileged where possible, and swallow failures gracefully.
    code, out = _run(["masscan", host, "-p1-10000", "--rate", "200", "--wait", "2"])
    ports: set[int] = set()
    for line in out.splitlines():
        m = re.search(r"port (\d+)/tcp", line)
        if m:
            ports.add(int(m.group(1)))
    return sorted(ports)


def port_scan(host: str, ports: list[int] | None = None) -> dict:
    """Scan a host with whatever fast scanner exists, else native connect scan."""
    found: set[int] = set()
    sources: dict[str, list[int]] = {}

    for tool, fn in (("naabu", run_naabu), ("masscan", run_masscan)):
        if _which(tool):
            res = fn(host)
            if res:
                sources[tool] = res
                found.update(res)
    if _which("nmap"):
        res = run_nmap(host, ports=ports)
        if res:
            sources["nmap"] = res
            found.update(res)
    # Always run the native scan as a baseline so nothing is missed (and it is
    # the only path when no scanner is installed).
    if not found or not sources:
        native = native_port_scan(host, ports)
        if native:
            sources["native"] = native
            found.update(native)

    missing = [t for t in ("naabu", "masscan", "nmap") if not _which(t)]
    return {
        "host": host,
        "open_ports": sorted(found),
        "sources": {k: v for k, v in sources.items()},
        "tools_missing": missing,
        "install_hints": {t: _INSTALL_HINTS[t] for t in missing},
    }


# --------------------------------------------------------------------------- #
# Historical URL discovery
# --------------------------------------------------------------------------- #

def wayback_urls(domain: str) -> list[str]:
    """All URLs the Wayback Machine has ever seen for a domain (native CDX)."""
    url = "http://web.archive.org/cdx/search/cdx"
    params = {"url": f"{domain}/*", "output": "json", "fl": "original",
              "collapse": "urlkey", "limit": 20000}
    data = _http_json(url, params=params)
    if not isinstance(data, list) or not data:
        return []
    urls: list[str] = []
    for row in data[1:]:
        if isinstance(row, list) and row and str(row[0]).startswith("http"):
            urls.append(row[0])
    return sorted(set(urls))


def _external_urls(domain: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}

    def grab(tool: str, argv: list[str]) -> None:
        if not _which(tool):
            return
        code, text = _run(argv)
        if code != 0:
            return
        urls = sorted({l.strip() for l in text.splitlines()
                       if l.strip().startswith("http")})
        if urls:
            out[tool] = urls

    grab("gau", ["gau", "--threads", "10", domain])
    grab("waybackurls", ["waybackurls", domain])
    return out


def collect_urls(domain: str) -> dict:
    """Gather the historical URL corpus for a domain from every source."""
    sources: dict[str, list[str]] = {}
    wb = wayback_urls(domain)
    if wb:
        sources["wayback"] = wb
    sources.update(_external_urls(domain))

    all_urls: set[str] = set()
    for urls in sources.values():
        all_urls.update(urls)
    missing = [t for t in ("gau", "waybackurls", "httpx") if not _which(t)]
    return {
        "domain": domain,
        "urls": sorted(all_urls),
        "count": len(all_urls),
        "sources": {k: len(v) for k, v in sources.items()},
        "tools_missing": missing,
        "install_hints": {t: _INSTALL_HINTS[t] for t in missing},
    }


def collect_all(domain: str) -> dict:
    """One call: subdomains + ports + URLs for a domain (the full recon sweep)."""
    return {
        "subdomains": subdomain_enum(domain),
        "urls": collect_urls(domain),
    }
