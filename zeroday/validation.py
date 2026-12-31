"""Central validation gate — precision before volume.

Every finding, whatever module produced it, passes through here before it is
shown in the live feed, counted in a tally, chained/exploited, or written to a
report. Three classes, and only the first is a vulnerability:

* ``confirmed``  — demonstrated impact with proof in the evidence (canary
  evaluated, file content returned, token issued for a targeted account,
  OOB callback, executed payload, ...). Shown as ``FOUND``.
* ``lead``       — a real signal that is NOT yet proof (surface, accepted
  upload, reflected-but-unexecuted input, 200 on a sensitive path with no
  sensitive content). Confidence ``suspected``, shown as
  ``LEAD (unverified)``, severity capped — never critical/high on a guess.
* ``hardening``  — configuration observations (missing security headers,
  fingerprint, redirect to a protected path, cookie flags, ...). Info/low,
  shown as ``HARDENING``, never counted as vulnerabilities.

Modules may *claim* confirmed; the gate decides. A claim whose title/tags
match a known weak-signal pattern is downgraded no matter what the module
said, and severity is calibrated centrally so a missing CSP header can never
again be reported as HIGH.
"""
from __future__ import annotations

import re

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# --- hardening: observations, not vulnerabilities ---------------------------
# (pattern over title+tags, max severity)
_HARDENING: list[tuple[str, str]] = [
    (r"security-headers|content-security-policy.*missing|strict-transport-security.*missing"
     r"|x-content-type-options missing|x-frame-options missing|referrer-policy missing"
     r"|permissions-policy missing|x-xss-protection missing|\(csp\) missing|\(hsts\) missing", "info"),
    (r"fingerprint via response headers|versioned component fingerprints", "info"),
    (r"redirect to sensitive path", "info"),
    (r"session cookie .* misconfigured|cookie-flags", "low"),
    (r"unsafe http methods allowed|hidden verbs advertised", "info"),
    (r"trace method enabled", "low"),
    (r"directory listing enabled", "low"),
    (r"openapi/swagger specification exposed|graphql introspection enabled", "low"),
    (r"no transport encryption|plaintext http", "low"),
    (r"self-signed tls certificate", "low"),
    (r"security policy published|csaf security advisory|language pack shipped"
     r"|hidden route visited|privacy-policy|token-sale promo|spa route discovered", "info"),
    (r"cross-site imaging", "low"),
    (r"active anti-bot challenge|unauthenticated websocket endpoint"
     r"|socket\.io endpoint reachable", "info"),
    (r"source sink:|source-hidden route", "info"),
]

# --- leads: weak signal, proof not demonstrated -----------------------------
# (pattern, max severity) — confidence forced to suspected.
_LEADS: list[tuple[str, str]] = [
    (r"ssrf surface", "info"),
    (r"upload type bypass|active content accepted", "medium"),
    (r"upload size limit bypass|oversized file accepted", "low"),
    (r"executable file extension accepted", "medium"),
    (r"insecure deserialization surface|serialized object in sess", "medium"),
    (r"administrative interface accessible", "medium"),
    (r"stored and served raw to rendering clients", "medium"),
    (r"reflected input \(xss|reflected into dom sink|prototype pollution", "medium"),
    (r"xml parser reachable|state-changing form without anti-csrf", "low"),
    (r"workflow step-skipping|hidden.*suspected", "medium"),
    (r"secret-shaped value in source", "medium"),
    (r"websocket endpoint accepts any origin", "medium"),
    (r"unkeyed header reflected|path override via", "medium"),
    (r"host-header injection", "low"),  # reflection alone != poisoning impact
    (r"repetitive registration|duplicate email accepted", "low"),
    (r"sensitive data in client storage", "medium"),

    (r"email address disclosed in error", "low"),
    (r"weak cryptography \(md5\)", "low"),
    (r"captcha is machine-solvable", "medium"),
    (r"typosquatted dependency", "medium"),
    (r"yaml bomb accepted", "medium"),
    (r"chatbot system prompt|disclosure filed via feedback", "low"),
]

# Sensitive-path titles are only confirmed when the evidence body actually
# contains sensitive content; a bare 200 (SPA shell, login page, generic
# page) is a lead. Markers mirror enumeration.SENSITIVE_BODY_MARKERS plus
# log/config shapes.
_SENSITIVE_TITLES = re.compile(
    r"exposed (git repository|environment file|configuration file|backup|"
    r"database backup|metrics endpoint|server access logs)|php info disclosure"
    r"|apache server-status|misplaced .* exposed|forbidden file retrieved"
    r"|encoded pointer in leaked file", re.I)
_SENSITIVE_MARKERS = (
    "[branch", "ref: refs/heads", "DB_PASSWORD", "SECRET_KEY", "DATABASE_URL",
    "root:x:0:0:", "slackwebhook", 'resource "', 'provider "', "FROM ",
    "services:", "stages:", "GET /", "POST /", "HTTP/1.1\" 200",
    "phpinfo()", "PHP Version", "Server uptime", "# HELP", "# TYPE",
    "aws_access_key_id", "BEGIN RSA PRIVATE KEY", "BEGIN PRIVATE KEY",
)

# Proof markers that can carry a critical/high claim. If a critical/high
# finding's evidence contains none of these AND its title does not name a
# demonstrated-impact class, it is capped at medium lead. This is a backstop,
# not the primary control — modules do negative controls at the source.
_PROOF_MARKERS = (
    "root:x:0:0:", "root:/root:", "; for 16-bit app support", "ami-id",
    "instance-id", "security-credentials", "callback hit", "eyJ",
    "823543", "pgtcmd17", "Traceback (most recent call last)",
)
_IMPACT_TITLE = re.compile(
    r"auth bypass|account takeover|privilege escalation|code execution|rce\b"
    r"|command injection|template injection|ssti|sql injection|sqli|nosql"
    r"|xxe|external entity|file disclosure|path traversal|local file"
    r"|stored xss|reflected xss|dom.*xss|header xss|executed|webshell"
    r"|zip slip|archive traversal|mass assignment|idor|credentials accepted"
    r"|credentials recovered|keys leaked|api key|secret.*leaked|jwt|2fa defeated"
    r"|password reset|security-question reset|login .* via|ghost login"
    r"|ephemeral accountant|data theft|foreign data|smuggling|race condition"
    r"|request forgery|ssrf —|ssrf -|open redirect|deserialization via"
    r"|padding oracle|session fixation|cookie tampering|waf bypass"
    r"|anonymous (delete|put|patch)|method-based access|method override honored"
    r"|coupon|tampering|forged|fraud|paywall bypassed|private key derived|cors misconfiguration|crlf|ldap injection|xpath injection|subdomain takeover|registration accepted|security question|enumeration oracle|weak password|javascript injection|xss protection bypass"
    r"|system prompt extracted|impact:|chain:|exploited|pwned|admin role granted"
    r"|feedback accepted under|review.*another user|basket|negative quantity"
    r"|zero-star|review liked|hidden seasonal|imaginary challenge|nft unlocked"
    r"|csp bypass|video xss|bonus payload|anonymous .* allowed", re.I)


def _cap(sev: str, cap: str) -> str:
    sev = (sev or "info").lower()
    if sev not in SEVERITY_ORDER:
        sev = "info"
    return cap if SEVERITY_ORDER[sev] < SEVERITY_ORDER[cap] else sev


def _strip_confirmed_claim(title: str) -> str:
    t = re.sub(r"\s*\((?:confirmed[^)]*)\)\s*$", "", title or "", flags=re.I)
    t = re.sub(r"\s*—\s*confirmed\s*$", "", t, flags=re.I)
    return t.strip()


def classify(f) -> str:
    """Return 'confirmed' | 'lead' | 'hardening' for a Finding (no mutation
    beyond what calibrate already applied)."""
    return getattr(f, "classification", "") or _classify(f)[0]


def _classify(f) -> tuple[str, str | None]:
    """(classification, severity cap or None)."""
    title = getattr(f, "title", "") or ""
    tags = " ".join(getattr(f, "tags", []) or [])
    hay = f"{title} {tags}".lower()
    # Evidence-bound gate: a verbatim quote that is not in the stored
    # response body cannot carry a confirmed finding, whatever claimed it.
    if "quote-mismatch" in (getattr(f, "tags", []) or []):
        return "lead", "medium"
    # Blind outbound-fetch classes (SSRF/XXE): confirmed ONLY on a
    # token-matched OAST canary callback or direct content proof
    # (metadata/file markers in the body). A differential, a 200, or a
    # module's say-so is a lead.
    _tags = set(getattr(f, "tags", []) or [])
    if "blind-differential" in _tags:
        return "lead", "medium"
    _cat = (getattr(f, "category", "") or "").lower()
    _conf = (getattr(f, "confidence", "") or "").lower()
    if _conf == "confirmed" and (_cat == "ssrf" or "blind" in _tags
                                 and _tags & {"ssrf", "xxe"}):
        _ev = getattr(f, "evidence", None)
        _body = (getattr(_ev, "response_body", "") or "") if _ev else ""
        _proof = bool(_tags & {"oast", "metadata"}) or \
            "canary callback" in _body or "callback hit" in _body or \
            any(m in _body for m in _PROOF_MARKERS)
        if not _proof:
            return "lead", "medium"
    # Cross-site imaging: stored external image URL alone is hardening,
    # but a token-matched OAST callback proves a fetch across the
    # boundary, and DOM image hrefs carrying a redirect-wrapped
    # cross-domain decal (with the redirect's Location in evidence)
    # prove the page renders it — both are confirmed (low) findings.
    if "cross-site imaging" in hay:
        _ev = getattr(f, "evidence", None)
        _body = (getattr(_ev, "response_body", "") or "") if _ev else ""
        _headers = (getattr(_ev, "response_headers", None) or {}) if _ev \
            else {}
        _decal_proof = ("decal" in _tags
                        and "dom image hrefs" in _body.lower()
                        and "redirect?to=http" in _body.lower()
                        and str(_headers.get("Location", ""))
                        .startswith("http"))
        if _conf == "confirmed" and ("oast" in _tags
                                     or "callback" in _body.lower()
                                     or _decal_proof):
            return "confirmed", "low"
        return "hardening", "low"
    for pat, cap in _HARDENING:
        if re.search(pat, hay):
            return "hardening", cap
    for pat, cap in _LEADS:
        if re.search(pat, hay):
            return "lead", cap
    if re.search(r"verbose error|stack trace disclosure|error page leaks internals", hay):
        body = ""
        ev = getattr(f, "evidence", None)
        if ev is not None:
            body = getattr(ev, "response_body", "") or ""
        if any(m.lower() in body.lower() for m in
               ("traceback (most recent call last)", "stack trace:", "java.lang.",
                "unhandled exception", "server error in '/' application")):
            return "confirmed", "low"
        return "lead", "low"
    # Confirmed-but-small: proof exists, impact is minor. Cap severity only.
    for pat, cap in ((r"empty user registration|empty-credential registration"
                      r"|password repeat mismatch|weak password policy", "low"),
                     (r"security question exposed|login user-enumeration oracle"
                      r"|ldap injection|xpath injection", "medium")):
        if re.search(pat, hay):
            conf0 = (getattr(f, "confidence", "") or "").lower()
            return ("confirmed", cap) if conf0 == "confirmed" else ("lead", cap)
    if _SENSITIVE_TITLES.search(title):
        body = ""
        ev = getattr(f, "evidence", None)
        if ev is not None:
            body = getattr(ev, "response_body", "") or ""
        if any(m in body for m in _SENSITIVE_MARKERS):
            return "confirmed", None
        return "lead", "medium"
    conf = (getattr(f, "confidence", "") or "").lower()
    if conf == "hardening":
        return "hardening", "low"
    if conf != "confirmed":
        return "lead", None
    # Backstop: critical/high claims need demonstrated impact — either the
    # title names an impact class the module proved with a canary/token/
    # execution, or the evidence body carries a proof marker.
    sev = (getattr(f, "severity", "") or "").lower()
    if sev in ("critical", "high") and not _IMPACT_TITLE.search(title):
        body = ""
        ev = getattr(f, "evidence", None)
        if ev is not None:
            body = getattr(ev, "response_body", "") or ""
        if not any(m in body for m in _PROOF_MARKERS):
            return "lead", "medium"
    return "confirmed", None


def calibrate(f):
    """Apply the gate to one finding in place; returns it.

    Idempotent. Downgraded findings lose any '(confirmed)' claim in the
    title and gain a 'gate:<class>' tag so the decision is auditable.
    """
    cls, cap = _classify(f)
    f.classification = cls
    if cap:
        f.severity = _cap(f.severity, cap)
    if cls == "confirmed":
        f.confidence = "confirmed"
    elif cls == "lead":
        if (getattr(f, "confidence", "") or "").lower() == "confirmed":
            f.title = _strip_confirmed_claim(f.title)
        f.confidence = "suspected"
        # A lead is never critical/high — that is the whole point.
        f.severity = _cap(f.severity, "medium")
    else:  # hardening
        if (getattr(f, "confidence", "") or "").lower() == "confirmed":
            f.title = _strip_confirmed_claim(f.title)
        f.confidence = "hardening"
        f.severity = _cap(f.severity, "low")
    tag = f"gate:{cls}"
    tags = getattr(f, "tags", None)
    if isinstance(tags, list) and tag not in tags:
        tags.append(tag)
    return f


def calibrate_all(findings):
    for f in findings or []:
        calibrate(f)
    return findings


def counts(findings) -> dict:
    """{'confirmed': n, 'leads': n, 'hardening': n} after calibration."""
    out = {"confirmed": 0, "leads": 0, "hardening": 0}
    for f in findings or []:
        calibrate(f)
        cls = f.classification
        out["leads" if cls == "lead" else cls] += 1
    return out


def tally(findings) -> str:
    """Headline tally: vulnerabilities are confirmed only."""
    c = counts(findings)
    parts = [f"{c['confirmed']} confirmed vuln(s)"]
    if c["leads"]:
        parts.append(f"{c['leads']} lead(s) unverified")
    if c["hardening"]:
        parts.append(f"{c['hardening']} hardening")
    return " · ".join(parts)
