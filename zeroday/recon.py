"""Passive recon: fingerprinting, TLS cert, and public files."""

from __future__ import annotations

import re
import socket
import ssl
from urllib.parse import urlsplit

from .findings import Evidence, Finding
from .http_client import HttpClient

# Technology fingerprints: header name -> (matched pattern, tech label).
HEADER_TECH = {
    "Server": None,
    "X-Powered-By": None,
    "X-AspNet-Version": ("", "ASP.NET"),
    "X-Runtime": ("", "Ruby on Rails"),
    "X-Drupal-Cache": ("", "Drupal"),
    "X-Generator": None,
    "X-WordPress": ("", "WordPress"),
    "X-Joomla": ("", "Joomla"),
    "X-Drupal": ("", "Drupal"),
}

# HTML meta generator -> framework.
GENERATOR_TECH = {
    "wordpress": "WordPress",
    "joomla": "Joomla",
    "drupal": "Drupal",
    "django": "Django",
    "laravel": "Laravel",
    "next.js": "Next.js",
}

# Body markers -> tech (case-insensitive substring).
BODY_TECH = {
    "wp-content": "WordPress",
    "wp-includes": "WordPress",
    "Powered by Drupal": "Drupal",
    "csrfmiddlewaretoken": "Django",
    "laravel_session": "Laravel",
    "__next_f": "Next.js",
    "X-Powered-By": None,
}

INTERESTING_HEADERS = [
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Runtime",
    "X-Generator",
    "X-Drupal-Cache",
    "X-Backend-Server",
    "X-Served-By",
    "Via",
    "X-Varnish",
    "X-Amz-Cf-Id",
    "X-Amz-Request-Id",
    "X-Cache",
    "CF-Ray",
    "CF-Cache-Status",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
]


def fingerprint_headers(headers: dict[str, str]) -> list[str]:
    tech: list[str] = []
    for name, value in headers.items():
        if name in HEADER_TECH:
            label = HEADER_TECH[name]
            if label is None:
                if value:
                    tech.append(f"{name}: {value}")
            else:
                tech.append(label)
    return tech


def fingerprint_body(body: str) -> list[str]:
    tech: list[str] = []
    lowered = body.lower()
    for marker, label in BODY_TECH.items():
        if marker and marker.lower() in lowered:
            tech.append(label)
    # meta generator="..."
    for m in re.finditer(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I):
        gen = m.group(1).lower()
        for key, label in GENERATOR_TECH.items():
            if key in gen:
                tech.append(label)
    return tech


# Session-cookie naming conventions betray the runtime — the fastest passive
# stack fingerprint there is (a human pentester reads these before anything).
COOKIE_TECH = {
    "jsessionid": "Java (Servlet/Tomcat/Jetty)",
    "phpsessid": "PHP",
    "asp.net_sessionid": "ASP.NET (IIS/Windows)",
    "aspsessionid": "Classic ASP (IIS/Windows)",
    "connect.sid": "Node.js (Express)",
    "laravel_session": "Laravel (PHP)",
    "_rails_session": "Ruby on Rails",
    "ci_session": "CodeIgniter (PHP)",
    "sessionid": "Django/Flask-style session",
    "wp-settings": "WordPress (PHP)",
    "laravel_token": "Laravel (PHP)",
}


def fingerprint_cookies(cookie_names: list[str]) -> list[str]:
    """Map session-cookie names to the runtime that issued them."""
    tech: list[str] = []
    for name in cookie_names:
        nl = name.lower()
        for convention, label in COOKIE_TECH.items():
            if nl == convention or nl.startswith(convention):
                tech.append(label)
    return list(dict.fromkeys(tech))


def os_hint(headers: dict[str, str], tech: list[str]) -> str | None:
    """Best-effort server-OS call from Server/X-Powered-By headers and the
    runtime fingerprint. Returns e.g. 'Windows' / 'Linux (Ubuntu)' or None."""
    server = " ".join(str(headers.get(k, "")) for k in
                      ("Server", "server", "X-Powered-By", "x-powered-by"))
    low = server.lower()
    if re.search(r"microsoft-iis|win32|win64|windows", low):
        return "Windows"
    if "asp.net" in low or any("ASP.NET" in t or "Classic ASP" in t for t in tech):
        return "Windows"  # IIS implies Windows
    m = re.search(r"\((ubuntu|debian|centos|red hat|redhat|fedora|freebsd|unix)\)", low)
    if m:
        distro = m.group(1)
        return "FreeBSD" if distro == "freebsd" else (
            "Unix" if distro == "unix" else f"Linux ({distro.title()})")
    if re.search(r"ubuntu|debian|centos|red hat|fedora", low):
        return "Linux"
    return None


def get_tls_cert(host: str, port: int = 443, timeout: float = 5.0) -> dict | None:
    """Return cert subject/issuer/SANs via a raw TLS handshake (no HTTP)."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
    except Exception:
        return None
    try:
        cert = ssl._ssl._test_decode_cert(der)  # type: ignore[attr-defined]
    except Exception:
        # Malformed / undecodable cert bytes must not kill the recon phase.
        return None
    san = cert.get("subjectAltName", ())
    return {
        "subject": cert.get("subject"),
        "issuer": cert.get("issuer"),
        "notAfter": cert.get("notAfter"),
        "sans": [entry[1] for entry in san],
    }


def recon(client: HttpClient) -> tuple[list[Finding], dict]:
    """Run passive recon against the root and public files; return findings + info."""
    findings: list[Finding] = []
    info: dict = {"tech": [], "headers": {}, "tls": None, "waf": []}

    resp = client.follow_same_origin(client.base_url)
    if resp is None:
        return findings, info

    info["headers"] = dict(resp.headers)
    info["tech"] = fingerprint_headers(dict(resp.headers))
    info["tech"] += fingerprint_body(resp.text)
    # Cookie-convention stack fingerprint + OS call (Windows vs Linux & co.).
    cookie_names = [c.name for c in getattr(resp, "cookies", []) or []]
    set_cookie = resp.headers.get("Set-Cookie") or resp.headers.get("set-cookie") or ""
    cookie_names += [p.split("=", 1)[0].strip() for p in set_cookie.split(",") if "=" in p]
    info["tech"] += fingerprint_cookies(cookie_names)
    info["tech"] = list(dict.fromkeys(info["tech"]))
    info["os"] = os_hint(info["headers"], info["tech"])

    # TLS cert fingerprinting.
    split = urlsplit(client.base_url)
    if split.scheme == "https":
        port = split.port or 443
        info["tls"] = get_tls_cert(split.hostname or "", port)

    # Public files.
    for path in ("robots.txt", "sitemap.xml", ".well-known/security.txt"):
        r = client.get(path)
        if r is not None and r.status_code == 200 and len(r.text) > 10:
            info.setdefault("public_files", []).append(path)

    # Interesting headers -> info finding (single, consolidated).
    interesting = {
        k: v for k, v in resp.headers.items() if k in INTERESTING_HEADERS
    }
    if interesting:
        findings.append(
            Finding(confidence="suspected", 
                title="Fingerprint via response headers",
                severity="info",
                category="recon",
                endpoint=client.base_url + "/",
                description="Interesting headers observed on the root response.",
                remediation="Suppress version-disclosing headers (Server, X-Powered-By, X-AspNet-Version, Via) at the server/proxy layer.",
                evidence=Evidence(
                    method="GET",
                    url=client.base_url + "/",
                    status=resp.status_code,
                    response_headers=interesting,
                    response_body="",
                ),
                tags=["recon", "fingerprint"],
            )
        )

    return findings, info
