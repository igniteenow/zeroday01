"""Core attack modules — adopt the existing evidence-driven probes into the
attack-engine registry with their OWASP Top 10 (2021) mapping.

These wrappers deliberately re-use ``probes`` and ``security_headers`` (which
are already tested) so the new engine surface is additive, not a rewrite.
"""

from __future__ import annotations

from ..attack import AttackContext, AttackModule, register
from ..findings import Finding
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


@register
class AdminAccess(AttackModule):
    name = "admin_access"
    description = "Administrative interface reachable without authentication."
    category = "broken-access-control"
    owasp = ["A01"]
    default_severity = "high"

    def run(self, ctx: AttackContext) -> list[Finding]:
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
