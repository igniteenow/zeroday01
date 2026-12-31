"""Deterministic CWE + CVSS 3.1 scoring for findings (Phase 11).

Client reports need a CWE and a CVSS vector per finding, but an LLM (or a
module author) inventing scores per finding is exactly the kind of
unverifiable claim this tool refuses elsewhere. So scoring here is a
*documented, deterministic mapping*:

1. An ordered rule table matches the finding's title + tags (specific
   impact classes first: "SQL injection" beats the generic "injection"
   category), then falls back to the finding's category, then to a
   severity-shaped generic vector. Same finding in => same score out,
   on every run, in every report format.
2. **Proof adjusts the vector, conservatively** (this is the
   category+proof part):
   * ``confirmed`` (demonstrated impact) — the mapped vector as-is.
   * ``lead`` (unverified) — Attack Complexity is raised to High and the
     score is labelled *provisional*: exploitability was not
     demonstrated, so the report must not price it as if it were.
   * ``hardening`` (not a vulnerability) — impact metrics are capped at
     Low; a hardening observation can never score like a vulnerability.
3. The base score is computed with the official CVSS 3.1 formula
   (FIRST specification, including the round-up rule) — never looked up
   from a hand-typed table that could drift from the vector.

These are *estimates for triage*, stated as such in every report: the
vector encodes the typical demonstrated impact of the class, not a
bespoke assessment of the client's deployment (no environmental metrics
are guessed). Operators who disagree with a vector can see exactly
which rule produced it (``rule`` in the score dict) and re-score.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

# --------------------------------------------------------------------------- #
# CVSS 3.1 base-score calculator (FIRST CVSS v3.1 specification, §7.1)
# --------------------------------------------------------------------------- #

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}   # Scope Unchanged
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}    # Scope Changed
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}

_METRIC_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def parse_vector(vector: str) -> dict[str, str]:
    """'CVSS:3.1/AV:N/AC:L/...' -> {'AV': 'N', ...}. Raises ValueError."""
    parts = (vector or "").strip().split("/")
    if parts and parts[0].upper().startswith("CVSS:"):
        parts = parts[1:]
    metrics: dict[str, str] = {}
    for part in parts:
        if ":" not in part:
            raise ValueError(f"bad CVSS vector component {part!r}")
        key, value = part.split(":", 1)
        metrics[key.strip().upper()] = value.strip().upper()
    missing = [m for m in _METRIC_ORDER if m not in metrics]
    if missing:
        raise ValueError(f"CVSS vector missing {missing}: {vector!r}")
    return metrics


def format_vector(metrics: dict[str, str]) -> str:
    return "CVSS:3.1/" + "/".join(f"{m}:{metrics[m]}" for m in _METRIC_ORDER)


def _round_up(value: float) -> float:
    """CVSS 3.1 round-up: smallest 1-decimal number >= value, with the
    spec's 5-decimal-precision guard against float noise."""
    int_input = int(round(value * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def cvss_base_score(vector: str | dict[str, str]) -> float:
    """Official CVSS 3.1 base score for a vector string or metric dict."""
    m = parse_vector(vector) if isinstance(vector, str) else dict(vector)
    scope_changed = m["S"] == "C"
    pr = (_PR_C if scope_changed else _PR_U)[m["PR"]]
    exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    isc_base = 1 - ((1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]])
                    * (1 - _CIA[m["A"]]))
    if scope_changed:
        # FIRST §7.1, Scope Changed impact sub-score.
        impact = 7.52 * (isc_base - 0.029) - 3.25 * ((isc_base - 0.02) ** 15)
        if impact <= 0:
            return 0.0
        return _round_up(min(1.08 * (impact + exploitability), 10.0))
    impact = 6.42 * isc_base
    if impact <= 0:
        return 0.0
    return _round_up(min(impact + exploitability, 10.0))


def cvss_severity(score: float) -> str:
    """CVSS 3.1 qualitative rating scale."""
    if score <= 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


# --------------------------------------------------------------------------- #
# Rule table: (regex over title+tags, CWE, CWE name, vector, remediation)
# Ordered specific -> generic; first match wins. Vectors encode the typical
# *demonstrated* impact of the class over the network.
# --------------------------------------------------------------------------- #

def _v(av="N", ac="L", pr="N", ui="N", s="U", c="N", i="N", a="N") -> str:
    return format_vector({"AV": av, "AC": ac, "PR": pr, "UI": ui,
                          "S": s, "C": c, "I": i, "A": a})


@dataclass(frozen=True)
class _Rule:
    pattern: str
    cwe: str
    cwe_name: str
    vector: str
    remediation: str
    key: str


_RULES: list[_Rule] = [
    _Rule(r"request smuggling|cache poisoning|http desync", "CWE-444",
          "Inconsistent Interpretation of HTTP Requests",
          _v(s="C", c="H", i="H"),
          "Normalize request parsing at the edge (reject ambiguous "
          "Content-Length/Transfer-Encoding, disable reuse of backend "
          "connections across clients or use HTTP/2 end-to-end), and keep "
          "front-end and back-end parsers in lock-step.",
          "smuggling"),
    _Rule(r"command injection|os command|remote code|\brce\b|code execution|"
          r"webshell|shell upload|arbitrary file write|zip slip|"
          r"archive traversal", "CWE-78",
          "Improper Neutralization of Special Elements used in an OS Command",
          _v(c="H", i="H", a="H"),
          "Never build shell commands from user input: use exec-style APIs "
          "with argument arrays and an allowlist of permitted values; run "
          "the service with least privilege and no shell in the image.",
          "rce"),
    _Rule(r"template injection|\bssti\b", "CWE-1336",
          "Improper Neutralization of Special Elements Used in a Template Engine",
          _v(c="H", i="H", a="H"),
          "Never render user input as a template. Pass it as data to a "
          "fixed template, sandbox the engine, and disable dangerous "
          "filters/objects in the template context.",
          "ssti"),
    _Rule(r"deserialization|unpickl|pickle|yaml\.load|object injection",
          "CWE-502", "Deserialization of Untrusted Data",
          _v(c="H", i="H", a="H"),
          "Do not deserialize untrusted data with native/object formats. "
          "Use data-only formats (JSON with a schema) and, where signed "
          "blobs are unavoidable, verify an HMAC before parsing.",
          "deserialization"),
    _Rule(r"sql injection|\bsqli\b|union.*select|auth(?:entication)? bypass.*sql|"
          r"login .* via sqli", "CWE-89",
          "Improper Neutralization of Special Elements used in an SQL Command",
          _v(c="H", i="H"),
          "Use parameterized queries / prepared statements everywhere; "
          "never concatenate input into SQL. Apply least-privilege DB "
          "accounts so a single injection cannot read or write everything.",
          "sqli"),
    _Rule(r"nosql", "CWE-943",
          "Improper Neutralization of Special Elements in Data Query Logic",
          _v(c="H", i="H"),
          "Validate types strictly before query construction (reject "
          "objects/operators where scalars are expected) and use the "
          "driver's parameterized query APIs.",
          "nosql"),
    _Rule(r"ldap injection", "CWE-90",
          "Improper Neutralization of Special Elements used in an LDAP Query",
          _v(c="H", i="L"),
          "Escape LDAP filter metacharacters with the directory library's "
          "encoder and bind with a least-privilege service account.",
          "ldap"),
    _Rule(r"xpath injection", "CWE-643",
          "Improper Neutralization of Data within XPath Expressions",
          _v(c="H"),
          "Use parameterized XPath variables instead of string-built "
          "expressions; validate input against an allowlist.",
          "xpath"),
    _Rule(r"\bxxe\b|xml external entity|xml parser|entity expansion|"
          r"billion laughs|yaml bomb", "CWE-611",
          "Improper Restriction of XML External Entity Reference",
          _v(c="H", a="L"),
          "Disable DTDs/external entities in every XML parser "
          "(disallow-doctype-decl or equivalent), prefer data-only "
          "formats, and cap entity expansion.",
          "xxe"),
    _Rule(r"\bssrf\b|server-side request forgery|outbound fetch|"
          r"metadata endpoint|cloud metadata", "CWE-918",
          "Server-Side Request Forgery",
          _v(c="H", i="L"),
          "Allowlist outbound destinations (scheme + host), resolve and "
          "pin IPs to defeat DNS rebinding, block link-local/metadata "
          "ranges, and require IMDSv2-style token access for cloud metadata.",
          "ssrf"),
    _Rule(r"stored xss|persisted xss|second-order.*xss|api-only.*xss|"
          r"video xss|svg injection|cross-site imaging", "CWE-79",
          "Improper Neutralization of Input During Web Page Generation (XSS)",
          _v(pr="L", ui="R", s="C", c="L", i="L"),
          "Contextually output-encode all user content (HTML/attribute/JS/"
          "URL contexts differ), sanitize rich text with an allowlist "
          "sanitizer, and deploy a strict Content-Security-Policy as "
          "defense in depth.",
          "stored-xss"),
    _Rule(r"\bxss\b|cross-site scripting|script canary|unescaped.*reflect|"
          r"dom xss|csp bypass", "CWE-79",
          "Improper Neutralization of Input During Web Page Generation (XSS)",
          _v(ui="R", s="C", c="L", i="L"),
          "Contextually output-encode reflected input, avoid unsafe DOM "
          "sinks (innerHTML/document.write with user data), and deploy a "
          "strict Content-Security-Policy as defense in depth.",
          "xss"),
    _Rule(r"jwt|alg=none|algorithm confusion|token forgery|forged.*token",
          "CWE-347", "Improper Verification of Cryptographic Signature",
          _v(c="H", i="H"),
          "Pin the expected algorithm server-side, verify signatures with "
          "a strong secret/key from a secrets manager, reject alg=none "
          "and embedded-key (jwk/kid) tricks, and keep token lifetimes short.",
          "jwt"),
    _Rule(r"default.*credential|weak credential|credential.*accepted|"
          r"circulated credential|hardcoded|hard-coded|leaked api key|"
          r"access keys leaked|exposed credential", "CWE-798",
          "Use of Hard-coded Credentials",
          _v(c="H", i="H"),
          "Remove default/hard-coded credentials, rotate anything that was "
          "exposed (treat it as compromised), force unique per-install "
          "secrets, and store secrets in a manager — never in code or "
          "client-side bundles.",
          "default-creds"),
    _Rule(r"mass assignment|privilege escalation.*role|role.*admin.*regist|"
          r"admin registration", "CWE-915",
          "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
          _v(pr="L", c="H", i="H"),
          "Bind only an explicit allowlist of fields per endpoint/role; "
          "never mass-assign request bodies onto privileged models, and "
          "authorize role changes server-side.",
          "mass-assignment"),
    _Rule(r"\bidor\b|\bbola\b|insecure direct object|basket|"
          r"another user|foreign (?:user|account|object)|horizontal.*access|"
          r"object-level", "CWE-639",
          "Authorization Bypass Through User-Controlled Key",
          _v(pr="L", c="H", i="L"),
          "Authorize every object access server-side against the "
          "authenticated identity (ownership/role check per record, not "
          "just per route); use unguessable IDs only as defense in depth.",
          "idor"),
    _Rule(r"admin(?:istration)? (?:panel|section|interface|access)|"
          r"unauthenticated.*admin|broken access|missing authorization|"
          r"anonymous .* allowed|excessive agency", "CWE-862",
          "Missing Authorization",
          _v(c="H", i="H"),
          "Require authentication and an explicit authorization check on "
          "every privileged route/function server-side; deny by default "
          "and test the matrix (anon/user/admin) in CI.",
          "missing-authz"),
    _Rule(r"password reset|security-question|account recovery|"
          r"reset.*any answer|common security answer|2fa|totp|"
          r"password change accepted without", "CWE-640",
          "Weak Password Recovery Mechanism for Forgotten Password",
          _v(c="H", i="H"),
          "Use single-use, expiring, high-entropy reset tokens delivered "
          "out-of-band; drop security questions; require the current "
          "password (and step-up auth) for credential changes; never "
          "expose TOTP secrets after enrollment.",
          "account-recovery"),
    _Rule(r"auth(?:entication)? bypass|login .* bypass|ghost login|"
          r"oauth-derived|session fixation|session.*not invalidat",
          "CWE-287", "Improper Authentication",
          _v(c="H", i="H"),
          "Fix the authentication check at its root (verify credentials/"
          "tokens server-side on every request), regenerate session IDs "
          "on login, and invalidate sessions on logout/password change.",
          "auth-bypass"),
    _Rule(r"weak password|password policy|password strength|"
          r"empty (?:user )?registration|empty credential|"
          r"password repeat|duplicate.*(?:email|account)|"
          r"repetitive registration", "CWE-521", "Weak Password Requirements",
          _v(pr="L", c="L", i="L"),
          "Enforce a modern password policy server-side (length-first, "
          "breached-password screening), validate registration input "
          "completely, and reject duplicate/empty identities.",
          "weak-password"),
    _Rule(r"user-enumeration|enumeration oracle|account enumeration",
          "CWE-204", "Observable Response Discrepancy",
          _v(c="L"),
          "Return identical responses (body, status, timing) for existing "
          "and non-existing accounts on login/reset/registration, and "
          "rate-limit those endpoints.",
          "user-enum"),
    _Rule(r"path traversal|local file|file disclosure|directory traversal|"
          r"null byte|forbidden file|backup file|forgotten.*backup|"
          r"confidential document|directory listing", "CWE-22",
          "Improper Limitation of a Pathname to a Restricted Directory",
          _v(c="H"),
          "Resolve user-supplied paths against a fixed base directory and "
          "reject anything escaping it; serve files by ID from an "
          "allowlist, and remove backups/source artifacts from the web root.",
          "path-traversal"),
    _Rule(r"file upload|upload (?:type|size) bypass|unrestricted upload",
          "CWE-434", "Unrestricted Upload of File with Dangerous Type",
          _v(pr="L", c="H", i="H", a="H"),
          "Allowlist file types by content inspection (not extension), "
          "store uploads outside the web root with generated names, serve "
          "them with a safe Content-Type/Content-Disposition, and cap size.",
          "file-upload"),
    _Rule(r"open redirect|allowlist bypass.*redirect|unvalidated redirect",
          "CWE-601", "URL Redirection to Untrusted Site",
          _v(ui="R", s="C", i="L"),
          "Redirect only to relative paths or an explicit host allowlist; "
          "never reflect a user-supplied absolute URL into Location.",
          "open-redirect"),
    _Rule(r"\bcors\b|cross-origin", "CWE-942",
          "Permissive Cross-domain Policy with Untrusted Domains",
          _v(ui="R", c="H"),
          "Reflect only allowlisted origins in Access-Control-Allow-Origin, "
          "never combine wildcard/reflection with credentials, and vary "
          "on Origin.",
          "cors"),
    _Rule(r"\bcsrf\b|cross-site request forgery", "CWE-352",
          "Cross-Site Request Forgery",
          _v(ui="R", i="L"),
          "Require an unpredictable anti-CSRF token (or strict SameSite "
          "cookies plus origin checks) on every state-changing request.",
          "csrf"),
    _Rule(r"clickjacking|x-frame|frame-ancestors", "CWE-1021",
          "Improper Restriction of Rendered UI Layers or Frames",
          _v(ui="R", i="L"),
          "Send Content-Security-Policy frame-ancestors 'none' (or "
          "X-Frame-Options: DENY/SAMEORIGIN) on authenticated pages.",
          "clickjacking"),
    _Rule(r"missing.*(?:header|csp|content-security)|security header|"
          r"content-security-policy|hsts|strict-transport|x-content-type|"
          r"referrer-policy|permissions-policy", "CWE-693",
          "Protection Mechanism Failure",
          _v(ui="R", i="L"),
          "Add the missing hardening headers (CSP, HSTS, "
          "X-Content-Type-Options, Referrer-Policy, frame-ancestors) at "
          "the edge for every response, including errors.",
          "security-headers"),
    _Rule(r"plaintext http|no transport encryption|self-signed|"
          r"tls certificate|ssl|weak tls|downgrade", "CWE-319",
          "Cleartext Transmission of Sensitive Information",
          _v(ac="H", c="L", i="L"),
          "Serve everything over HTTPS with a valid certificate, redirect "
          "HTTP to HTTPS, enable HSTS, and disable obsolete TLS versions/"
          "ciphers.",
          "transport"),
    _Rule(r"weak crypto|md5|sha1|padding oracle|insecure random|"
          r"predictable.*token|weak.*hash", "CWE-327",
          "Use of a Broken or Risky Cryptographic Algorithm",
          _v(ac="H", c="H", i="L"),
          "Replace broken primitives with modern ones (SHA-256+/Argon2id "
          "for passwords, AEAD encryption, CSPRNG tokens) and use "
          "authenticated encryption so oracles have nothing to measure.",
          "weak-crypto"),
    _Rule(r"verbose error|stack trace|traceback|error handling|"
          r"debug endpoint|phpinfo|server-status|exposed metrics|"
          r"access log|version disclosure|banner", "CWE-209",
          "Generation of Error Message Containing Sensitive Information",
          _v(c="L"),
          "Return generic error pages in production, log details "
          "server-side only, and remove/gate debug, metrics, and log "
          "endpoints behind authentication and network policy.",
          "info-disclosure"),
    _Rule(r"sensitive data|data exposure|email leak|email.*disclos|"
          r"pii|personal data|data-export|gdpr", "CWE-359",
          "Exposure of Personal Information to an Unauthorized Actor",
          _v(c="H"),
          "Minimize returned fields per role, authorize record-level "
          "access, and audit exports; treat bulk personal-data endpoints "
          "as privileged.",
          "sensitive-data"),
    _Rule(r"price|quantity tampering|negative quantity|coupon|"
          r"business logic|workflow step|logic flaw|zero-star|"
          r"five-star|forged (?:review|feedback)|deluxe|payback|"
          r"multiple likes|race condition|\btoctou\b", "CWE-840",
          "Business Logic Errors",
          _v(pr="L", i="H"),
          "Recompute prices/totals/entitlements server-side from trusted "
          "data, validate quantities and state transitions, make "
          "one-time actions atomic (unique constraints/transactions), "
          "and enforce rating/review rules server-side.",
          "business-logic"),
    _Rule(r"prompt injection|system prompt|jailbreak|llm|ai agent",
          "CWE-1427",
          "Improper Neutralization of Input Used for LLM Prompting",
          _v(pr="L", c="H", i="L"),
          "Treat model output as untrusted: separate system/user/tool "
          "channels, allowlist tool calls with server-side authorization, "
          "and never let prompt content grant access the caller lacks.",
          "prompt-injection"),
    _Rule(r"prototype pollution", "CWE-1321",
          "Improperly Controlled Modification of Object Prototype Attributes",
          _v(pr="L", i="H", a="L"),
          "Reject __proto__/constructor/prototype keys during merges, use "
          "null-prototype objects or Maps, and schema-validate JSON input.",
          "prototype-pollution"),
    _Rule(r"graphql", "CWE-200", "Exposure of Sensitive Information",
          _v(pr="L", c="H"),
          "Disable introspection in production, enforce per-field "
          "authorization, depth/complexity limits, and persisted queries "
          "where feasible.",
          "graphql"),
    _Rule(r"vulnerable component|outdated|known-vulnerable|typosquatt|"
          r"dependency|component fingerprint|cve-", "CWE-1104",
          "Use of Unmaintained Third Party Components",
          _v(ac="H", c="L", i="L"),
          "Upgrade or replace the affected component, pin dependencies "
          "with lockfiles, verify package provenance, and add SCA "
          "scanning to CI so regressions are caught.",
          "components"),
    _Rule(r"rate limit|brute force|captcha|anti-automation|"
          r"credential stuffing", "CWE-307",
          "Improper Restriction of Excessive Authentication Attempts",
          _v(c="L", i="L"),
          "Rate-limit and progressively delay authentication attempts per "
          "account and IP, add breached-password screening, and alert on "
          "stuffing patterns.",
          "rate-limit"),
    _Rule(r"websocket", "CWE-1385",
          "Missing Origin Validation in WebSockets",
          _v(ui="R", c="L", i="L"),
          "Validate Origin and authentication on the WebSocket handshake "
          "and authorize every message server-side.",
          "websocket"),
    _Rule(r"host header|header injection|crlf|cache.*header",
          "CWE-644", "Improper Neutralization of HTTP Headers for Scripting Syntax",
          _v(ui="R", s="C", c="L", i="L"),
          "Validate Host against an allowlist, never reflect headers into "
          "responses/links unescaped, and strip CR/LF from header values.",
          "header-injection"),
    _Rule(r"http method|trace method|verb tampering|method override",
          "CWE-749", "Exposed Dangerous Method or Function",
          _v(i="L", a="L"),
          "Disable unused HTTP methods (TRACE/PUT/DELETE) at the server/"
          "edge and authorize each method on each route explicitly.",
          "http-methods"),
    _Rule(r"cookie.*(?:httponly|secure|samesite|flag)|insecure cookie|"
          r"session cookie", "CWE-614",
          "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
          _v(ac="H", c="L", i="L"),
          "Set Secure, HttpOnly, and SameSite on session cookies, scope "
          "Path/Domain tightly, and rotate session IDs on privilege change.",
          "cookies"),
]

# Category fallback when no title/tag rule matches. Keys are the category
# strings modules actually emit (see zeroday/attacks/*).
_CATEGORY_RULES: dict[str, _Rule] = {}


def _cat(categories: str, cwe: str, name: str, vector: str,
         remediation: str, key: str) -> None:
    rule = _Rule("", cwe, name, vector, remediation, key)
    for cat in categories.split():
        _CATEGORY_RULES[cat] = rule


_cat("injection sql-injection", "CWE-74",
     "Improper Neutralization of Special Elements in Output Used by a Downstream Component",
     _v(c="H", i="H"),
     "Use parameterized APIs for every downstream interpreter (SQL, "
     "shell, LDAP, templates); never concatenate untrusted input into "
     "commands or queries.", "cat-injection")
_cat("xss client-side", "CWE-79",
     "Improper Neutralization of Input During Web Page Generation (XSS)",
     _v(ui="R", s="C", c="L", i="L"),
     "Contextually output-encode user content and deploy a strict "
     "Content-Security-Policy.", "cat-xss")
_cat("ssrf", "CWE-918", "Server-Side Request Forgery", _v(c="H", i="L"),
     "Allowlist outbound destinations and block metadata/link-local "
     "ranges.", "cat-ssrf")
_cat("broken-access-control access-control broken_access_control",
     "CWE-862", "Missing Authorization", _v(pr="L", c="H", i="L"),
     "Authorize every function and object access server-side against "
     "the authenticated identity; deny by default.", "cat-access")
_cat("auth broken-authentication identification-and-authentication",
     "CWE-287", "Improper Authentication", _v(c="H", i="H"),
     "Verify identity server-side on every request, use strong session "
     "management, and rate-limit authentication endpoints.", "cat-auth")
_cat("security-misconfiguration misconfiguration infrastructure",
     "CWE-16", "Configuration", _v(c="L", i="L"),
     "Harden the configuration to the vendor/CIS baseline, remove "
     "default content and debug surfaces, and verify with a scan in CI.",
     "cat-misconfig")
_cat("sensitive-data sensitive-information-disclosure "
     "information-disclosure", "CWE-200",
     "Exposure of Sensitive Information to an Unauthorized Actor",
     _v(c="H"),
     "Minimize and authorize sensitive-data exposure; remove secrets "
     "and personal data from responses that do not need them.",
     "cat-sensitive")
_cat("crypto cryptographic-failures", "CWE-327",
     "Use of a Broken or Risky Cryptographic Algorithm",
     _v(ac="H", c="H", i="L"),
     "Use modern, authenticated cryptography and CSPRNG-generated "
     "secrets; retire MD5/SHA1/ECB and home-grown schemes.", "cat-crypto")
_cat("file-access path-traversal", "CWE-22",
     "Improper Limitation of a Pathname to a Restricted Directory",
     _v(c="H"),
     "Resolve paths against a fixed base and reject escapes; serve "
     "files by allowlisted ID.", "cat-file")
_cat("business-logic insecure-design", "CWE-840", "Business Logic Errors",
     _v(pr="L", i="H"),
     "Enforce pricing, workflow, and entitlement rules server-side from "
     "trusted data; make one-time actions atomic.", "cat-logic")
_cat("deserialization software-and-data-integrity", "CWE-502",
     "Deserialization of Untrusted Data", _v(c="H", i="H", a="H"),
     "Never deserialize untrusted data with object formats; verify "
     "signatures before parsing signed blobs.", "cat-deser")
_cat("csrf", "CWE-352", "Cross-Site Request Forgery", _v(ui="R", i="L"),
     "Require anti-CSRF tokens / strict SameSite on state-changing "
     "requests.", "cat-csrf")
_cat("open-redirect", "CWE-601", "URL Redirection to Untrusted Site",
     _v(ui="R", s="C", i="L"),
     "Redirect only to relative paths or allowlisted hosts.",
     "cat-redirect")
_cat("prompt-injection excessive-agency", "CWE-1427",
     "Improper Neutralization of Input Used for LLM Prompting",
     _v(pr="L", c="H", i="L"),
     "Treat model output as untrusted and authorize tool calls "
     "server-side.", "cat-llm")
_cat("cache-poisoning", "CWE-444",
     "Inconsistent Interpretation of HTTP Requests",
     _v(s="C", c="H", i="H"),
     "Normalize parsing at the edge and key caches on all inputs that "
     "affect the response.", "cat-cache")
_cat("vulnerable-components components", "CWE-1104",
     "Use of Unmaintained Third Party Components",
     _v(ac="H", c="L", i="L"),
     "Upgrade affected components and add SCA scanning to CI.",
     "cat-components")
_cat("websocket", "CWE-1385", "Missing Origin Validation in WebSockets",
     _v(ui="R", c="L", i="L"),
     "Validate Origin/auth on handshake; authorize every message.",
     "cat-websocket")
_cat("improper-input-validation", "CWE-20", "Improper Input Validation",
     _v(c="L", i="L"),
     "Validate input against a strict schema/allowlist server-side "
     "before use.", "cat-input")
_cat("chain-composition", "CWE-913",
     "Improper Control of Dynamically-Managed Code Resources",
     _v(c="H", i="H"),
     "Break the chain at its weakest link: fix each constituent "
     "finding, starting with the one that grants the initial access.",
     "cat-chain")
_cat("recon scanner-nuclei scanner-nmap", "CWE-200",
     "Exposure of Sensitive Information to an Unauthorized Actor",
     _v(c="L"),
     "Confirm the exposure manually, then remove or gate the surface; "
     "scanner output alone is a lead, not a vulnerability.",
     "cat-scanner")

# Last resort, shaped by the finding's own severity so the score never
# contradicts the headline without a rule saying why.
_SEVERITY_FALLBACK = {
    "critical": _v(c="H", i="H", a="H"),
    "high": _v(c="H", i="L"),
    "medium": _v(pr="L", c="L", i="L"),
    "low": _v(c="L"),
    "info": _v(),
}


@dataclass(frozen=True)
class Score:
    cwe: str
    cwe_name: str
    vector: str
    score: float
    severity: str          # CVSS qualitative band
    provisional: bool      # True for leads (proof not demonstrated)
    rule: str              # which mapping rule fired (auditability)
    remediation: str       # category guidance (finding text wins in UI)

    def as_dict(self) -> dict:
        return {
            "cwe": self.cwe,
            "cwe_name": self.cwe_name,
            "cvss_vector": self.vector,
            "cvss_score": self.score,
            "cvss_severity": self.severity,
            "cvss_provisional": self.provisional,
            "scoring_rule": self.rule,
            "category_remediation": self.remediation,
        }


def _proof_adjust(vector: str, classification: str) -> tuple[str, bool]:
    """Category+proof: leads get AC:H + provisional; hardening impacts
    are capped at Low. Confirmed findings keep the mapped vector."""
    metrics = parse_vector(vector)
    provisional = False
    if classification == "lead":
        metrics["AC"] = "H"
        provisional = True
    elif classification == "hardening":
        for key in ("C", "I", "A"):
            if metrics[key] == "H":
                metrics[key] = "L"
    return format_vector(metrics), provisional


def score_finding(finding) -> Score:
    """Deterministic CWE/CVSS for a Finding (or finding-shaped dict).

    The finding is calibrated first if it carries no classification, so
    the proof adjustment always reflects the validation gate's verdict,
    never a module's raw claim."""
    if isinstance(finding, dict):
        title = str(finding.get("title") or "")
        category = str(finding.get("category") or "")
        severity = str(finding.get("severity") or "info").lower()
        tags = finding.get("tags") or []
        classification = str(finding.get("classification") or "")
        if classification not in ("confirmed", "lead", "hardening"):
            from .findings import Finding
            classification = _classify_dict(finding, Finding)
    else:
        if not getattr(finding, "classification", ""):
            from .validation import calibrate
            calibrate(finding)
        title = getattr(finding, "title", "") or ""
        category = getattr(finding, "category", "") or ""
        severity = (getattr(finding, "severity", "info") or "info").lower()
        tags = getattr(finding, "tags", None) or []
        classification = finding.classification

    haystack = f"{title} {' '.join(str(t) for t in tags)}".lower()
    rule = None
    for candidate in _RULES:
        if re.search(candidate.pattern, haystack):
            rule = candidate
            break
    if rule is None:
        rule = _CATEGORY_RULES.get(category.strip().lower())
    if rule is None:
        vector = _SEVERITY_FALLBACK.get(severity, _SEVERITY_FALLBACK["info"])
        rule = _Rule("", "CWE-20", "Improper Input Validation", vector,
                     "Validate input against a strict schema/allowlist "
                     "server-side and re-test; assign a precise CWE once "
                     "the root cause is confirmed by hand.",
                     "severity-fallback")
    vector, provisional = _proof_adjust(rule.vector, classification)
    score = cvss_base_score(vector)
    return Score(cwe=rule.cwe, cwe_name=rule.cwe_name, vector=vector,
                 score=score, severity=cvss_severity(score),
                 provisional=provisional, rule=rule.key,
                 remediation=rule.remediation)


def _classify_dict(data: dict, finding_cls) -> str:
    try:
        finding = finding_cls.from_dict(data)
    except Exception:
        return "lead"
    from .validation import calibrate
    calibrate(finding)
    return finding.classification


def mapping_table() -> list[dict]:
    """The full documented mapping, for reports/docs: every rule with its
    CWE, base vector (pre proof-adjustment), and computed score."""
    rows = []
    for rule in _RULES:
        rows.append({"rule": rule.key, "match": rule.pattern,
                     "cwe": rule.cwe, "cwe_name": rule.cwe_name,
                     "vector": rule.vector,
                     "score": cvss_base_score(rule.vector)})
    seen = set()
    for category, rule in sorted(_CATEGORY_RULES.items()):
        if rule.key in seen:
            continue
        seen.add(rule.key)
        rows.append({"rule": rule.key, "match": f"category:{category}",
                     "cwe": rule.cwe, "cwe_name": rule.cwe_name,
                     "vector": rule.vector,
                     "score": cvss_base_score(rule.vector)})
    return rows
