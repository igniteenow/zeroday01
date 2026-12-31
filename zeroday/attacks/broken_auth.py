"""Broken-authentication module.

Bounded, non-destructive proofs only:

* **Weak password policy** — proven by registering a *throwaway* account with a
  weak password and logging in with it. Never guesses or resets a real user's
  password.
* **Security-question exposure** — the reset flow leaks a real question object
  for an account that is not ours, which is the precondition for answer-only
  password resets.
* **User-enumeration oracle** — confirmed only when existing vs non-existing
  accounts produce a materially different failed-login response. Identical
  generic responses produce no finding.
"""

from __future__ import annotations

import json
import random
import re
import string
from urllib.parse import urlencode, urljoin, urlsplit

from ..attack import AttackContext, AttackModule, register
from ..findings import Evidence, Finding
from ..http_client import HttpClient

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{0,}")
_REGISTER_RE = re.compile(r"register|signup|/api/users?$", re.I)
_LOGIN_RE = re.compile(r"login|signin|authenticate", re.I)
_SECURITY_Q_RE = re.compile(r"security[_-]?question", re.I)
_LOCAL_PARTS = ("admin", "administrator", "root", "support", "info")
_WEAK_PASSWORD = "123456"


def _rand_email(tag: str) -> str:
    suffix = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(10))
    return f"robo.{tag}.{suffix}@robo-test.local"


def weak_password_proven(register_status: int | None, login_body: str) -> bool:
    """True only when a weak-password self-registration can actually log in."""
    return bool(register_status is not None and register_status < 300 and _JWT_RE.search(login_body or ""))


def registration_succeeded(status: int | None, body: str) -> bool:
    """True only when a registration response shows success, not a generic 2xx."""
    if status is None or status >= 300:
        return False
    if _JWT_RE.search(body or ""):
        return True
    try:
        data = json.loads(body or "{}")
    except Exception:
        return False
    text = json.dumps(data).lower()
    return any(marker in text for marker in ('"id"', '"user"', '"email"', "authentication"))


def analyze_security_question(email: str, own_email: str | None, body: str) -> dict | None:
    """Return leak details when the response carries a real foreign question."""
    if own_email and email.lower() == own_email.lower():
        return None
    try:
        data = json.loads(body or "{}")
    except Exception:
        return None
    q = data.get("question") if isinstance(data, dict) else None
    if isinstance(q, dict):
        question = str(q.get("question") or "").strip()
    else:
        question = str(q or "").strip()
    if not question:
        return None
    return {"email": email, "question": question, "question_id": q.get("id") if isinstance(q, dict) else None}


def login_oracle_differs(status_a: int | None, body_a: str,
                         status_b: int | None, body_b: str) -> bool:
    """True only for a real failed-login oracle (not success, not identical generic)."""
    if status_a is None or status_b is None:
        return False
    if status_a < 300 or status_b < 300:
        return False  # a success is an auth bypass finding, not enumeration noise
    norm_a = re.sub(r"\s+", " ", (body_a or "").lower()).strip()
    norm_b = re.sub(r"\s+", " ", (body_b or "").lower()).strip()
    if norm_a == norm_b:
        return False
    return bool(norm_a and norm_b)


def _root_domain(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _is_ip(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host) or ":" in host)


def _candidate_emails(ctx: AttackContext, client) -> list[str]:
    """Harvest evidence-driven emails, plus conservative defaults for real domains."""
    emails: list[str] = []

    def add_many(text: str) -> None:
        for e in _EMAIL_RE.findall(text or ""):
            if e not in emails and not e.endswith("@robo-test.local"):
                emails.append(e)

    base = client.base_url.rstrip("/")
    root = client.get(base + "/")
    if root is not None:
        add_many(root.text)
    for ep in (ctx.endpoints or [])[:40]:
        if not re.search(r"\.js$", ep, re.I):
            continue
        r = client.get(urljoin(base + "/", ep.lstrip("/")))
        if r is not None and r.status_code == 200:
            add_many(r.text)

    host = urlsplit(base).hostname or ""
    if host and not _is_ip(host) and host not in ("localhost", "localhost.localdomain"):
        domain = _root_domain(host)
        for local in _LOCAL_PARTS:
            cand = f"{local}@{domain}"
            if cand not in emails:
                emails.append(cand)
    return emails


def _register_paths(ctx: AttackContext) -> list[str]:
    paths: list[str] = []
    for s in ctx.surface or []:
        if (s.get("method") or "GET").upper() == "POST" and _REGISTER_RE.search(s.get("path") or ""):
            paths.append("/" + (s.get("path") or "").strip("/"))
    for ep in ctx.endpoints or []:
        if _REGISTER_RE.search(ep):
            paths.append("/" + ep.strip("/"))
    if "/api/Users" not in paths:
        paths.append("/api/Users")
    return list(dict.fromkeys(paths))


def _login_paths(ctx: AttackContext) -> list[str]:
    paths: list[str] = []
    for s in ctx.surface or []:
        if (s.get("method") or "GET").upper() == "POST" and _LOGIN_RE.search(s.get("path") or ""):
            paths.append("/" + (s.get("path") or "").strip("/"))
    for ep in ctx.endpoints or []:
        if _LOGIN_RE.search(ep):
            paths.append("/" + ep.strip("/"))
    if "/rest/user/login" not in paths:
        paths.append("/rest/user/login")
    return list(dict.fromkeys(paths))


def _security_question_path(ctx: AttackContext) -> str:
    for ep in ctx.endpoints or []:
        if _SECURITY_Q_RE.search(ep):
            return "/" + ep.strip("/")
    return "/rest/user/security-question"


def _security_payload(ctx: AttackContext, client) -> dict:
    """Best-effort securityQuestion/securityAnswer payload for apps that require it."""
    for ep in ctx.endpoints or []:
        if re.search(r"security[_-]?questions?$", ep, re.I):
            r = client.get(urljoin(client.base_url + "/", ep.strip("/")))
            if r is None or r.status_code != 200:
                continue
            try:
                data = r.json()
                rows = data.get("data", data) if isinstance(data, dict) else data
                if isinstance(rows, list) and rows:
                    return {"securityQuestion": rows[0], "securityAnswer": "answer"}
            except Exception:
                continue
    return {}


@register
class BrokenAuthentication(AttackModule):
    name = "broken_authentication"
    description = ("Broken authentication: weak-password acceptance, security-question "
                   "reset exposure, and strict failed-login enumeration oracles.")
    category = "broken-authentication"
    owasp = ["A07"]
    default_severity = "high"

    def run(self, ctx: AttackContext) -> list[Finding]:
        findings: list[Finding] = []
        base = (ctx.target or ctx.client.base_url).rstrip("/")
        anon = HttpClient(base, rate_limit=ctx.client.rate_limit,
                          timeout=ctx.client.timeout,
                          verify_tls=ctx.client.verify_tls,
                          scope=getattr(ctx.client, "scope", None),
                          governor=getattr(ctx.client, "governor", None),
                          budget=getattr(ctx.client, "budget", None))
        try:
            # ------------------------------------------------ weak password policy
            register_paths = _register_paths(ctx)
            login_paths = _login_paths(ctx)
            weak_email = _rand_email("weak")
            proven_weak = False
            for reg_path in register_paths[:2]:
                reg_url = urljoin(base + "/", reg_path.strip("/"))
                bodies = [
                    {"email": weak_email, "password": _WEAK_PASSWORD,
                     "passwordRepeat": _WEAK_PASSWORD},
                    {"email": weak_email, "username": weak_email,
                     "password": _WEAK_PASSWORD, "passwordRepeat": _WEAK_PASSWORD},
                ]
                sec = _security_payload(ctx, anon)
                if sec:
                    bodies.append({"email": weak_email, "password": _WEAK_PASSWORD,
                                   "passwordRepeat": _WEAK_PASSWORD, **sec})
                reg_resp = None
                used_body: dict = {}
                for body in bodies:
                    reg_resp = anon.post(reg_url, json=body)
                    used_body = body
                    if reg_resp is not None and reg_resp.status_code < 300:
                        break
                if reg_resp is None or reg_resp.status_code >= 300:
                    continue
                for login_path in login_paths[:2]:
                    login_url = urljoin(base + "/", login_path.strip("/"))
                    login_body = {"email": weak_email, "password": _WEAK_PASSWORD}
                    login_resp = anon.post(login_url, json=login_body)
                    if login_resp is None:
                        continue
                    if weak_password_proven(reg_resp.status_code, login_resp.text):
                        findings.append(Finding(confidence="confirmed", 
                            title="Weak password policy accepted (confirmed)",
                            severity="high",
                            category="broken-authentication",
                            endpoint=login_url,
                            description=(
                                f"A throwaway account registered with the weak password "
                                f"`{_WEAK_PASSWORD}` and immediately logged in, receiving a JWT. "
                                "The application accepts trivial passwords, enabling credential "
                                "guessing and stuffing against real accounts."
                            ),
                            remediation=(
                                "Enforce server-side password strength and breached-password "
                                "checks at registration and password change; reject `123456` "
                                "and similar trivial passwords."
                            ),
                            evidence=Evidence(
                                method="POST", url=login_url,
                                request_body=json.dumps(login_body),
                                status=login_resp.status_code,
                                response_headers=dict(login_resp.headers),
                                response_body=login_resp.text[:500],
                            ),
                            tags=["broken-authentication", "weak-password", "password-strength"],
                        ))
                        proven_weak = True
                        break
                if proven_weak:
                    break

            # ----------------------------- improper input validation (bounded)
            # These create only throwaway data and confirm on a real success
            # marker (id/user/email/JWT), never on a bare 2xx or error page.
            if register_paths:
                reg_url = urljoin(base + "/", register_paths[0].strip("/"))
                probes = [
                    (
                        {"email": "", "password": "", "passwordRepeat": ""},
                        "Empty user registration accepted (confirmed)",
                        "The registration endpoint accepted an empty email and empty password.",
                        ["broken-authentication", "input-validation", "empty-registration", "single-use"],
                    ),
                    (
                        {"email": _rand_email("repeat"), "password": "R0boTest!23456",
                         "passwordRepeat": "not-the-same"},
                        "Password repeat mismatch accepted (Repetitive Registration)",
                        "The registration endpoint accepted mismatched password/passwordRepeat values.",
                        ["broken-authentication", "input-validation", "password-repeat", "single-use"],
                    ),
                ]
                for body, title, description, tags in probes:
                    r = anon.post(reg_url, json=body)
                    if r is None or not registration_succeeded(r.status_code, r.text):
                        continue
                    findings.append(Finding(confidence="confirmed", 
                        title=title,
                        severity="high",
                        category="improper-input-validation",
                        endpoint=reg_url,
                        description=description + " The proof uses a throwaway registration only.",
                        remediation="Validate email presence/format, password strength, and password confirmation server-side.",
                        evidence=Evidence(
                            method="POST", url=reg_url,
                            request_body=json.dumps(body),
                            status=r.status_code,
                            response_headers=dict(r.headers),
                            response_body=r.text[:500],
                        ),
                        tags=tags,
                    ))

            # -------------------------------------- security-question reset leak
            own_email = getattr(getattr(ctx, "session", None), "email", None)
            q_path = _security_question_path(ctx)
            leaks = 0
            for email in _candidate_emails(ctx, anon)[:25]:
                url = urljoin(base + "/", q_path.strip("/")) + "?" + urlencode({"email": email})
                r = anon.get(url)
                if r is None or r.status_code != 200:
                    continue
                hit = analyze_security_question(email, own_email, r.text)
                if not hit:
                    continue
                findings.append(Finding(confidence="confirmed", 
                    title=f"Security question exposed for account: {email}",
                    severity="high",
                    category="broken-authentication",
                    endpoint=url,
                    description=(
                        f"The unauthenticated security-question endpoint returned the "
                        f"reset question for {email} ({hit['question']!r}). An attacker can "
                        "harvest reset questions for arbitrary accounts and then attack the "
                        "answer-only password reset flow."
                    ),
                    remediation=(
                        "Do not expose security questions unauthenticated; require a verified "
                        "reset token, rate-limit and monitor reset attempts, and migrate away "
                        "from knowledge-based answers."
                    ),
                    evidence=Evidence(method="GET", url=url, status=r.status_code,
                                      response_headers=dict(r.headers),
                                      response_body=r.text[:500]),
                    tags=["broken-authentication", "security-question", "password-reset"],
                ))
                leaks += 1
                if leaks >= 3:
                    break

            # ------------------------------------------- user enumeration oracle
            # Only when we have a known-existing email (a question leak) and the
            # failed-login response materially differs from a non-existing user.
            existing = next((f for f in findings if "Security question exposed" in f.title), None)
            if existing is not None and login_paths:
                email = existing.title.rsplit(": ", 1)[-1]
                domain = email.split("@", 1)[-1]
                missing = f"no-such-{random.randrange(10**6):06d}@{domain}"
                login_url = urljoin(base + "/", login_paths[0].strip("/"))
                wrong = {"password": "DefinitivelyWrong!234"}
                r1 = anon.post(login_url, json={**wrong, "email": email})
                r2 = anon.post(login_url, json={**wrong, "email": missing})
                if r1 is not None and r2 is not None and login_oracle_differs(
                        r1.status_code, r1.text, r2.status_code, r2.text):
                    findings.append(Finding(confidence="confirmed", 
                        title="Login user-enumeration oracle (confirmed)",
                        severity="medium",
                        category="broken-authentication",
                        endpoint=login_url,
                        description=(
                            "Failed login responses differ between an existing and a "
                            "non-existing account, allowing reliable account enumeration."
                        ),
                        remediation="Return a single generic failure for unknown users and bad passwords, with uniform timing.",
                        evidence=Evidence(method="POST", url=login_url,
                                          request_body=json.dumps({**wrong, "email": email}),
                                          status=r1.status_code,
                                          response_headers=dict(r1.headers),
                                          response_body=r1.text[:400]),
                        tags=["broken-authentication", "user-enumeration"],
                    ))
        finally:
            if anon is not ctx.client:
                ctx.client.transcript.extend(anon.transcript)
        return findings
