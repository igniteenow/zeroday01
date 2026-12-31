"""Chain composition — the tiny bug, chained into the biggest one.

Real breaches are rarely one bug. A senior hacker collects *seemingly minor*
findings — a username oracle here, a permissive CORS there, a redirect nobody
cares about — and composes them into the path that actually matters. This
module does that composition mechanically and honestly:

- **Composition rules** name the links they need (e.g. user-enumeration +
  weak-password-policy → credential-stuffing account takeover). Each link is
  matched against the engagement's real findings by tags and title/category
  patterns — the modules' own classifications, not string guesses.
- **Strict confidence gate** — a composed chain is ``confirmed`` only when
  EVERY link is itself confirmed. One suspected link makes the whole chain
  suspected. This is the no-false-positive guarantee for chained impact:
  zeroday never inflates a maybe into a breach.
- **Evidence by provenance** — composed findings carry no new requests; their
  evidence is the list of parent findings (``chain:<id>`` tags). The parents
  already carry reproducible PoCs; the chain explains why together they are
  worse than apart.

Bounded and safe: composition is pure reasoning over proven findings. Nothing
new is sent to the target.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .findings import Evidence, Finding


@dataclass
class LinkNeed:
    """One required link in a composition: matched against findings."""
    name: str                    # human label, e.g. "user enumeration oracle"
    tags: set[str] = field(default_factory=set)   # any-of tag match
    pattern: re.Pattern | None = None             # title/category regex

    def matches(self, f: Finding) -> bool:
        if self.tags and self.tags & set(f.tags or []):
            return True
        if self.pattern and self.pattern.search(f"{f.title} {f.category}"):
            return True
        return False


@dataclass
class CompositionRule:
    """A named multi-bug chain: the links it needs and the impact it proves."""
    name: str
    needs: list[LinkNeed]
    severity: str                # severity of the COMPOSED chain
    impact: str                  # why the composition is bigger than its parts
    remediation: str


def _need(name: str, tags: set[str] | None = None, pattern: str | None = None) -> LinkNeed:
    return LinkNeed(name=name, tags=tags or set(),
                    pattern=re.compile(pattern, re.I) if pattern else None)


RULES: list[CompositionRule] = [
    CompositionRule(
        name="credential-stuffing-ato",
        needs=[
            _need("user enumeration oracle", {"user-enumeration", "enumeration"},
                  r"user.?name? enumeration|account enumeration|enumeration oracle"),
            _need("weak password policy", {"weak-password", "broken-authentication"},
                  r"weak password|password policy|trivial password"),
        ],
        severity="critical",
        impact=("A username oracle plus a policy that allows trivial passwords is a "
                "credential-stuffing machine: enumerate valid accounts, then stuff the "
                "top-100 passwords. Expected account-takeover yield is material."),
        remediation=("Return identical authentication failure responses; enforce a real "
                     "password policy and rate-limit/CAPTCHA authentication attempts."),
    ),
    CompositionRule(
        name="cross-origin-session-theft",
        needs=[
            _need("permissive CORS", {"cors"}, r"cors.*(arbitrary|any|reflect)|origin.*reflect"),
            _need("session cookie readable/sent cross-site", {"cookie-flags", "cookie"},
                  r"cookie.*(httponly|samesite|secure)"),
        ],
        severity="high",
        impact=("Arbitrary-origin CORS plus a session cookie missing SameSite/HttpOnly "
                "lets any malicious origin ride the victim's session: read authenticated "
                "responses cross-origin and act as the user."),
        remediation=("Restrict Access-Control-Allow-Origin to an allowlist; set "
                     "SameSite=Lax/Strict, HttpOnly, and Secure on session cookies."),
    ),
    CompositionRule(
        name="oauth-redirect-token-theft",
        needs=[
            _need("open redirect", {"open-redirect", "redirect"}, r"open redirect"),
            _need("login/auth surface", {"auth", "default-credentials"},
                  r"login|oauth|sso|authentication"),
        ],
        severity="high",
        impact=("An open redirect on an authenticated origin turns phishing and OAuth "
                "callback handling into token/credential theft: victims trust the real "
                "domain, then get bounced to the attacker with tokens in tow."),
        remediation=("Allowlist redirect destinations; never forward tokens or auth "
                     "codes through user-controlled URLs."),
    ),
    CompositionRule(
        name="forged-identity-full-read",
        needs=[
            _need("JWT forgery", {"jwt"}, r"jwt.*(none|weak|confusion|forg)"),
            _need("IDOR / broken object authorization", {"idor"},
                  r"idor|insecure direct object|broken object level"),
        ],
        severity="critical",
        impact=("Forgeable JWTs plus per-object authorization failures compose into "
                "full data compromise: mint any identity, then walk every object's id. "
                "No user data is out of reach."),
        remediation=("Enforce a pinned JWT algorithm with strong keys/rotation; check "
                     "object-level authorization server-side on every access."),
    ),
    CompositionRule(
        name="xss-session-hijack",
        needs=[
            _need("cross-site scripting", {"xss", "reflected-xss", "stored-xss", "dom-xss"},
                  r"cross-site scripting|\bxss\b"),
            _need("session cookie without HttpOnly", {"cookie-flags", "cookie"},
                  r"cookie.*httponly|httponly.*cookie"),
        ],
        severity="high",
        impact=("Script injection plus a session cookie readable from JavaScript is "
                "one-step account takeover: the payload exfiltrates the live session "
                "token, no password or MFA prompt involved."),
        remediation=("CSP + output encoding against XSS; HttpOnly on all session cookies."),
    ),
    CompositionRule(
        name="ssrf-internal-pivot",
        needs=[
            _need("server-side request forgery", {"ssrf"}, r"ssrf|server-side request forgery"),
            _need("internal surface reachable", {"impact-proof", "open-ports"},
                  r"metadata|internal|localhost|169\.254\.169\.254|ami-id"),
        ],
        severity="critical",
        impact=("SSRF with reachable internal/metadata services is a network pivot: "
                "cloud credentials, internal admin panels, and unauthenticated internal "
                "APIs become externally reachable through the target."),
        remediation=("Egress allowlists on server-side fetchers; block link-local and "
                     "RFC1918 destinations; require metadata service v2 (IMDSv2)."),
    ),
    CompositionRule(
        name="account-recovery-takeover",
        needs=[
            _need("email/PII disclosure", {"pii", "sensitive-data"},
                  r"email|pii|personal data|user list"),
            _need("security question exposure", {"security-question"},
                  r"security question"),
        ],
        severity="critical",
        impact=("Leaked user emails plus unauthenticated security-question disclosure "
                "is targeted account recovery takeover: pick a victim from the leak, "
                "read their question, answer from OSINT, reset their password."),
        remediation=("Never expose security questions unauthenticated; rate-limit and "
                     "monitor recovery flows; minimize PII in API responses."),
    ),
    CompositionRule(
        name="default-creds-admin-compromise",
        needs=[
            _need("default/weak credentials accepted", {"default-credentials", "default-creds"},
                  r"default credentials|weak credentials"),
            _need("administrative surface", {"admin", "admin-access"},
                  r"admin|dashboard|management"),
        ],
        severity="critical",
        impact=("Working default credentials against an administrative surface is "
                "immediate full compromise of the application's control plane."),
        remediation=("Force credential rotation on first boot; restrict admin surfaces "
                     "by network and MFA."),
    ),
]


def _best_link(need: LinkNeed, findings: list[Finding], used: set[int]) -> Finding | None:
    """Pick the strongest unused finding satisfying a link need."""
    matches = [f for f in findings if f.id not in used and need.matches(f)]
    if not matches:
        return None
    # Confirmed links beat suspected ones — build chains on the firmest ground.
    matches.sort(key=lambda f: 0 if f.confidence == "confirmed" else 1)
    return matches[0]


def compose_chains(findings: list[Finding]) -> list[Finding]:
    """Compose multi-bug chains from the engagement's findings.

    Returns new ``chain-composition`` findings. Composition is reasoning
    over proven links, NOT an executed end-to-end chain, so a composed
    chain is always ``suspected`` (a lead) however strong its links are —
    confirmed is reserved for demonstrated impact (Juice audit 2026-12-31:
    composed chains, incl. a speculative OAuth-redirect chain, were
    inflating the confirmed count).
    Rules fire at most once per engagement (first satisfied composition).
    """
    out: list[Finding] = []
    for rule in RULES:
        used: set[int] = set()
        links: list[Finding] = []
        for need in rule.needs:
            f = _best_link(need, findings, used)
            if f is None:
                links = []
                break
            used.add(f.id)
            links.append(f)
        if not links:
            continue
        confirmed = all(f.confidence == "confirmed" for f in links)
        lines = "\n".join(
            f"  {i}. [{f.confidence}] {f.title} — `{f.endpoint}`"
            for i, f in enumerate(links, 1))
        description = (
            f"CHAIN ({len(links)} links) — composed from individually proven findings "
            f"(not executed end-to-end; verify before treating as impact):\n"
            f"{lines}\n\n{rule.impact}"
        )
        out.append(Finding(
            title=f"CHAIN: {rule.name.replace('-', ' ')} — {rule.impact.split(':')[0].split('.')[0]}",
            severity=rule.severity,
            category="chain-composition",
            endpoint=links[0].endpoint,
            description=description,
            remediation=rule.remediation,
            evidence=Evidence(
                method="INTERNAL",
                url=links[0].endpoint,
                response_body="Composed from findings: "
                              + ", ".join(f"#{f.id}" for f in links),
            ),
            confidence="suspected",  # composed, not executed: lead
            tags=["chain-composition", rule.name]
                 + [f"chain:{f.id}" for f in links],
        ))
    return out
