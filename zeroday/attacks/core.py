"""Core attack modules — adopt the existing evidence-driven probes into the
attack-engine registry with their OWASP Top 10 (2021) mapping.

These wrappers deliberately re-use ``probes`` and ``security_headers`` (which
are already tested) so the new engine surface is additive, not a rewrite.
"""

from __future__ import annotations

from ..attack import AttackContext, AttackModule, register
from ..findings import Evidence, Finding
import re as _re
from .. import probes
from ..security_headers import probe_security_headers


@register
class ReflectedXSS(AttackModule):
    name = "reflected_xss"
    description = "Reflected cross-site scripting via reflected canary in query params."
    category = "injection"
    owasp = ["A03"]
    default_severity = "high"

    def run(self, ctx: AttackContext) -> list[Finding]:
        return probes.probe_reflected_xss(ctx.client, ctx.surface)


@register
class OpenRedirect(AttackModule):
    name = "open_redirect"
    description = "Open redirect via user-controlled redirect parameters."
    category = "broken-access-control"
    owasp = ["A01"]
    default_severity = "medium"

    def run(self, ctx: AttackContext) -> list[Finding]:
        return probes.probe_open_redirect(ctx.client, ctx.surface)


@register
class SQLInjection(AttackModule):
    name = "sqli"
    description = "Error-based SQL injection detection."
    category = "injection"
    owasp = ["A03"]
    default_severity = "critical"

    def run(self, ctx: AttackContext) -> list[Finding]:
        return probes.probe_sqli(ctx.client, ctx.surface)


@register
class SSRF(AttackModule):
    name = "ssrf"
    description = "Server-side request forgery surface (URL-accepting parameters)."
    category = "ssrf"
    owasp = ["A10"]
    default_severity = "medium"

    def run(self, ctx: AttackContext) -> list[Finding]:
        return probes.probe_ssrf_surface(ctx.client, ctx.surface,
                                         oast=getattr(ctx, 'oast', None))


@register
class PathTraversal(AttackModule):
    name = "path_traversal"
    description = "Path traversal / local file inclusion via traversal payloads."
    category = "broken-access-control"
    owasp = ["A01"]
    default_severity = "critical"

    def run(self, ctx: AttackContext) -> list[Finding]:
        return probes.probe_path_traversal(ctx.client, ctx.surface)


@register
class IDOR(AttackModule):
    name = "idor"
    description = "Insecure direct object reference (adjacent object-id enumeration)."
    category = "broken-access-control"
    owasp = ["A01"]
    default_severity = "high"

    def run(self, ctx: AttackContext) -> list[Finding]:
        return probes.probe_idor(ctx.client, ctx.endpoints)


# Privileged-content markers: an unauthenticated 200 is only *confirmed*
# when the body itself carries admin data/functions — a bare 200 (SPA shell,
# login page, marketing page) stays a lead via the classic probe.
_ADMIN_CONTENT = _re.compile(
    r"admin(?:istration)? (?:panel|dashboard|console|section)|"
    r"customer records|all (?:customer|user) (?:records|data)|"
    r"user management|manage users|system settings|"
    r"top secret|internal (?:dashboard|panel)", _re.I)
_ADMIN_PATHS = ("/admin", "/administration", "/admin/dashboard", "/dashboard",
                "/manage", "/management", "/control-panel", "/cpanel")


@register
class AdminAccess(AttackModule):
    name = "admin_access"
    description = "Administrative interface reachable without authentication."
    category = "broken-access-control"
    owasp = ["A01"]
    default_severity = "high"

    def run(self, ctx: AttackContext) -> list[Finding]:
        base = ctx.client.base_url.rstrip("/")
        root = ctx.client.get(base + "/")
        root_body = (root.text or "").strip() if root is not None else ""
        # SPA/soft-404 control: a nonsense path's body is the shell template.
        control = ctx.client.get(base + "/zd-nonexistent-control-404")
        control_body = (control.text or "").strip() if control is not None else ""

        candidates: list[str] = []
        for ep in list(ctx.endpoints or []) + [s.get("path", "") for s in ctx.surface]:
            path = "/" + str(ep).strip("/").split("?")[0]
            if _re.search(r"admin|dashboard|manage|control-panel", path, _re.I) \
                    and path not in candidates:
                candidates.append(path)
        for path in _ADMIN_PATHS:
            if path not in candidates:
                candidates.append(path)

        for path in candidates[:10]:
            url = base + path
            r = ctx.client.get(url)  # deliberately unauthenticated
            if r is None or r.status_code != 200:
                continue
            body = r.text or ""
            if body.strip() in (root_body, control_body) and root_body:
                continue  # SPA shell / soft-404, not an admin panel
            if _re.search(r'type=["\']password|login form|sign in to continue',
                          body, _re.I):
                continue  # gated by a login form
            m = _ADMIN_CONTENT.search(body)
            if m:
                return [Finding(confidence="confirmed",
                    title="Unauthenticated admin panel exposes privileged data (confirmed)",
                    severity="medium", category="broken-access-control",
                    endpoint=url,
                    description=(
                        f"`{path}` returned privileged admin content "
                        f"({m.group(0)!r}) to an unauthenticated request, "
                        "distinct from the app shell and from a soft-404 "
                        "control response."),
                    remediation="Require authentication and an admin role check on every administrative route.",
                    evidence=Evidence(method="GET", url=url, status=200,
                                      response_headers=dict(r.headers),
                                      response_body=body[:600]),
                    tags=["admin", "broken-access-control", "unauthenticated"])]
        return probes.probe_admin_access(ctx.client, ctx.endpoints)


@register
class CookieFlags(AttackModule):
    name = "cookie_flags"
    description = "Session cookie missing Secure / HttpOnly / SameSite."
    category = "misconfiguration"
    owasp = ["A05"]
    default_severity = "medium"

    def run(self, ctx: AttackContext) -> list[Finding]:
        return probes.probe_cookie_flags(ctx.client)


@register
class HTTPMethods(AttackModule):
    name = "http_methods"
    description = "Unsafe HTTP methods (PUT/DELETE/TRACE) enabled."
    category = "misconfiguration"
    owasp = ["A05"]
    default_severity = "low"

    def run(self, ctx: AttackContext) -> list[Finding]:
        return probes.probe_http_methods(ctx.client)


@register
class VerboseErrors(AttackModule):
    name = "verbose_errors"
    description = "Verbose error / stack-trace disclosure."
    category = "information-disclosure"
    owasp = ["A05"]
    default_severity = "medium"

    def run(self, ctx: AttackContext) -> list[Finding]:
        return probes.probe_verbose_errors(ctx.client, ctx.surface)


@register
class SecurityHeaders(AttackModule):
    name = "security_headers"
    description = "Missing security response headers (CSP, HSTS, XFO, etc.)."
    category = "misconfiguration"
    owasp = ["A05"]
    default_severity = "medium"

    def run(self, ctx: AttackContext) -> list[Finding]:
        return probe_security_headers(ctx.client)
