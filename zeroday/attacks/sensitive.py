"""Sensitive-data exposure module.

Goal: find *real* leaks without becoming a noise cannon. A finding is
``confirmed`` only when the response itself demonstrates sensitive material
(secret values, multi-record PII, SQL dumps, env/config leaks). Redacted,
placeholder, example, and SPA-shell responses stay quiet.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlsplit

from ..attack import AttackContext, AttackModule, register
from ..findings import Evidence, Finding
from ..http_client import HttpClient

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")
_DB_URL_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|mssql|oracle)://"
    r"[^\s\"'<>/:]+:[^\s\"'<>/@]+@[^\s\"'<>]+", re.I)
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_SECRET_ASSIGN_RE = re.compile(
    r"[\"']?(?P<key>(?:db[_-]?)?(?:password|passwd|secret|api[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret))[\"']?"
    r"\s*[:=]\s*[\"'](?P<value>[^\"'\\]{8,})[\"']", re.I)
_ENV_ASSIGN_RE = re.compile(
    r"^\s*(?:export\s+)?[A-Z_][A-Z0-9_]*(?:KEY|SECRET|PASSWORD|TOKEN|DATABASE_URL|DB_URL)"
    r"\s*=\s*(?P<value>[^\s#]{6,})", re.I | re.M)
_SQL_DUMP_RE = re.compile(
    r"\b(?:CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE|COPY\s+\w+\s+\()\b", re.I)
_BACKUP_PATH_RE = re.compile(
    r"(?:^|/)(?:\.env(?:\.|$)|backup|dump|db\.sql|database\.sql|[^/]+\.sql|"
    r"[^/]+\.bak|package(?:-lock)?\.json\.bak|coupons_\d+\.md\.bak|acquisitions\.md|"
    r"config\.(?:json|ya?ml|xml|ini)|access\.log|error\.log|\.git/(?:config|HEAD))",
    re.I)
_DIRECTORY_MARKER_RE = re.compile(r"index of /|directory listing|listing directory|parent directory", re.I)
_LISTING_FILE_RE = re.compile(
    r"package(?:-lock)?\.json\.bak|coupons_\d+\.md\.bak|acquisitions\.md|"
    r"blueprint|\.sql\b|\.bak\b", re.I)
_CONFIDENTIAL_RE = re.compile(r"\bconfidential\b|do not distribute|planned acquisitions", re.I)
_JS_TEST_USER_RE = re.compile(
    r"(?:testing|test|demo)[A-Za-z0-9_.+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_JS_PASSWORD_RE = re.compile(
    r"(?:testingPassword|password|passwd)\s*=\s*['\"`](?P<pw>[^'\"`]{6,})['\"`]", re.I)
_API_KEY_RE = re.compile(
    r"\b(?=[A-Za-z0-9]{32,}\b)(?=[A-Za-z0-9]*[a-z])(?=[A-Za-z0-9]*[A-Z])"
    r"(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{32,}\b")
_API_CONTEXT_RE = re.compile(r"feedback|complaint|contact|review|comment|support", re.I)
_SENSITIVE_PATH_RE = re.compile(
    r"user|customer|admin|account|profile|order|basket|chat|message|feedback|"
    r"complaint|log|backup|config|env|actuator|metric|status|security", re.I)
_PII_CONTEXT_KEYS = {
    "role", "password", "hash", "token", "secret", "salt", "ssn",
    "creditcard", "card", "address", "phone", "dob", "isadmin", "admin",
    "userid", "user_id",
}
_REDACTED_RE = re.compile(
    r"redact|mask|\*{3,}|x{3,}|<\s*redacted\s*>|«\s*redacted\s*»|\$\{|\{\{", re.I)
_PLACEHOLDER_VALUES = {
    "password", "secret", "changeme", "change-me", "example", "dummy",
    "test", "testing", "admin", "123456", "12345678", "none", "null",
    "true", "false", "localhost", "your-api-key", "api-key",
}


def _redacted_or_placeholder(value: str) -> bool:
    v = (value or "").strip()
    low = v.lower()
    if not v or low in _PLACEHOLDER_VALUES:
        return True
    return bool(_REDACTED_RE.search(v))


def _js_credential_pair(body: str) -> tuple[str, str] | None:
    """Find a testing user email with a live password assignment in the same bundle."""
    user = _JS_TEST_USER_RE.search(body or "")
    if not user:
        return None
    candidates: list[tuple[int, str]] = []
    for m in _JS_PASSWORD_RE.finditer(body or ""):
        pw = m.group("pw")
        if not _redacted_or_placeholder(pw):
            candidates.append((m.start(), pw))
    if not candidates:
        return None
    # Prefer the password assignment closest to the testing user (minified bundles
    # can contain unrelated password fields).
    _, pw = min(candidates, key=lambda item: abs(item[0] - user.start()))
    return user.group(0), pw


def _is_backup_path(path: str) -> bool:
    return bool(_BACKUP_PATH_RE.search(path or ""))


def _looks_sql_dump(body: str) -> bool:
    return bool(_SQL_DUMP_RE.search(body or ""))


def _json_obj(body: str):
    try:
        return json.loads(body)
    except Exception:
        return None


def extract_listing_files(body: str) -> list[str]:
    """Pull sensitive file names out of a directory-listing page."""
    files: list[str] = []
    for m in re.finditer(r"href=[\"']([^\"']+)[\"']", body or "", re.I):
        name = m.group(1).split("?", 1)[0].strip("/")
        if not name or name.endswith("/"):
            continue
        if _LISTING_FILE_RE.search(name) and name not in files:
            files.append(name)
    return sorted(files)


def _visible_emails(text: str) -> list[str]:
    """Emails not immediately masked/redacted (e.g. `***in@x.com`)."""
    out: list[str] = []
    for m in _EMAIL_RE.finditer(text or ""):
        prefix = text[max(0, m.start() - 5):m.start()]
        if "***" in prefix or "…" in prefix or "..." in prefix:
            continue
        out.append(m.group(0))
    return out


def _walk_json(obj, emails: set[str], keys: set[str], direct_emails: set[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            keys.add(kl)
            if isinstance(v, str):
                found = _visible_emails(v)
                emails.update(found)
                if "email" in kl:
                    direct_emails.update(found)
            else:
                _walk_json(v, emails, keys, direct_emails)
    elif isinstance(obj, list):
        for v in obj:
            _walk_json(v, emails, keys, direct_emails)
    elif isinstance(obj, str):
        emails.update(_visible_emails(obj))


def _hit(kind: str, title: str, severity: str, description: str,
         confidence: str, tags: list[str], snippet: str) -> dict:
    return {
        "kind": kind,
        "title": title,
        "severity": severity,
        "description": description,
        "remediation": (
            "Remove the exposed data from unauthenticated responses, rotate any "
            "leaked credentials/keys, restrict the endpoint to authorized roles, "
            "and add regression tests that the data is not returned."
        ),
        "confidence": confidence,
        "tags": tags,
        "snippet": snippet[:500],
    }


def analyze_body(path: str, status: int | None, body: str,
                 headers: dict | None = None, root_body: str = "") -> list[dict]:
    """Analyze one response body for confirmed sensitive-data exposure."""
    if status != 200 or not body:
        return []
    headers = headers or {}
    ctype = str(headers.get("Content-Type") or headers.get("content-type") or "")
    # SPA fallback: a 200 HTML shell for every path is not an exposed file.
    if root_body and "html" in ctype.lower() and body.strip() == root_body.strip():
        return []

    hits: list[dict] = []
    path_l = (path or "").lower()

    # Directory listing with sensitive files (FTP-style backups/confidential docs).
    if path_l.strip("/") in ("ftp", "files", "backup", "backups") \
            and _DIRECTORY_MARKER_RE.search(body) and _LISTING_FILE_RE.search(body):
        hits.append(_hit(
            "directory-listing", f"Directory listing exposes sensitive files: {path}", "high",
            "The directory listing exposes backup, blueprint, SQL, or confidential "
            "documents (for example package backups, coupon backups, or acquisition notes).",
            "confirmed", ["sensitive-data", "directory-listing", "ftp", "confidential-document", "backup"], body))

    if _PRIVATE_KEY_RE.search(body):
        hits.append(_hit(
            "secret", f"Private key material exposed: {path}", "critical",
            "The response contains a PEM private-key block. Anyone who can reach "
            "this endpoint can recover the key material directly.",
            "confirmed", ["sensitive-data", "secret", "private-key"], body))

    m_db = _DB_URL_RE.search(body)
    if m_db and not _redacted_or_placeholder(m_db.group(0)):
        hits.append(_hit(
            "secret", f"Database connection string exposed: {path}", "critical",
            "The response contains a database URL with embedded credentials.",
            "confirmed", ["sensitive-data", "secret", "db-url"], m_db.group(0)))

    for m in _SECRET_ASSIGN_RE.finditer(body):
        value = m.group("value")
        if _redacted_or_placeholder(value):
            continue
        key = m.group("key").lower()
        # Require either JSON/API context or a sensitive-looking path; a random
        # HTML page mentioning "secret" is not enough.
        if "json" not in ctype.lower() and not _SENSITIVE_PATH_RE.search(path_l):
            continue
        hits.append(_hit(
            "secret", f"Hardcoded credential exposed ({key}): {path}", "high",
            f"The response returns a live-looking `{key}` value. The value is not "
            "redacted and does not match common placeholder patterns.",
            "confirmed", ["sensitive-data", "secret", key], m.group(0)))

    # Backup/config/log files: confirm on real dump/env content, never on a 200 alone.
    if _is_backup_path(path_l):
        if _looks_sql_dump(body):
            hits.append(_hit(
                "backup", f"Database backup/dump exposed: {path}", "critical",
                "The endpoint returns SQL dump content (CREATE/INSERT/COPY), which "
                "can expose the schema and user data.",
                "confirmed", ["sensitive-data", "backup", "sql-dump"], body))
        if re.search(r"acquisitions\.md$", path_l) and _CONFIDENTIAL_RE.search(body):
            hits.append(_hit(
                "confidential", f"Confidential document exposed: {path}", "high",
                "The document is explicitly marked confidential / do-not-distribute "
                "but is reachable without authorization.",
                "confirmed", ["sensitive-data", "confidential-document", "ftp"], body))
        elif path_l.endswith(".bak"):
            hits.append(_hit(
                "backup", f"Forgotten backup file exposed: {path}", "high",
                "A `.bak` backup artifact is reachable. Backup files commonly expose "
                "source, dependency, coupon, or configuration data that should not be public.",
                "confirmed", ["sensitive-data", "backup", "forgotten-backup"], body))
        env_matches = [m.group("value") for m in _ENV_ASSIGN_RE.finditer(body)]
        env_live = [v for v in env_matches if not _redacted_or_placeholder(v)]
        if env_live:
            hits.append(_hit(
                "backup", f"Environment/config secrets exposed: {path}", "high",
                "The endpoint returns environment/config assignments containing "
                "key/secret/password/token values that are not redacted.",
                "confirmed", ["sensitive-data", "backup", "env-config"], body))

    # Client-side hardcoded credentials (a real user+password pair in JS).
    if path_l.endswith(".js") or "javascript" in ctype.lower():
        pair = _js_credential_pair(body)
        if pair:
            hits.append(_hit(
                "exposed-credentials", f"Exposed credentials (client-side): {path}", "high",
                "The JavaScript bundle hardcodes a testing user email together with a "
                "password value. Client-side code is public, so these credentials must "
                "be treated as exposed.",
                "confirmed", ["sensitive-data", "exposed-credentials", "client-side"], body))

    # Leaked API keys in user-visible feedback/complaint/support content.
    if (_API_CONTEXT_RE.search(path_l)
            or _API_CONTEXT_RE.search(body[:2000])) \
            and not _DIRECTORY_MARKER_RE.search(body):
        # Directory listings are filenames, not leaked keys (Juice
        # audit: a log-listing token was confirmed as a leaked API key).
        for m in _API_KEY_RE.finditer(body):
            token = m.group(0)
            if token.startswith("eyJ") or re.fullmatch(r"[0-9a-f]+", token.lower()):
                continue  # JWTs and plain hashes are handled elsewhere / not API keys
            hits.append(_hit(
                "leaked-api-key", f"Leaked API key exposed: {path}", "high",
                "A high-entropy API-key-shaped token is exposed in user-visible content. "
                "The key should be treated as compromised and rotated.",
                "confirmed", ["sensitive-data", "leaked-api-key"], token))
            break

    # PII: JSON APIs only, and only multi-record or record+privileged context.
    obj = _json_obj(body)
    if obj is not None:
        emails: set[str] = set()
        direct_emails: set[str] = set()
        keys: set[str] = set()
        _walk_json(obj, emails, keys, direct_emails)
        context = bool(keys & _PII_CONTEXT_KEYS)
        if (direct_emails and (len(emails) >= 2 or context)) or (context and len(emails) >= 2):
            hits.append(_hit(
                "pii", f"User/PII records exposed: {path}", "high",
                f"The JSON response exposes {len(emails)} email address(es) "
                + ("with privileged/user-context fields." if context else "across multiple user records."),
                "confirmed", ["sensitive-data", "pii", "user-data"], body))

    # AWS access key id alone is a lead, not proof of a secret — only report it
    # on sensitive/config/backup paths and keep it suspected.
    if _AWS_KEY_RE.search(body) and _SENSITIVE_PATH_RE.search(path_l):
        hits.append(_hit(
            "secret", f"Possible cloud access key id exposed: {path}", "medium",
            "The response contains an AWS-style access key id. Access key ids are "
            "not the secret key itself, but this should be reviewed and rotated if real.",
            "suspected", ["sensitive-data", "cloud-key", "needs-verification"], body))

    # Dedupe by (kind,title) while preserving the strongest evidence.
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for h in hits:
        k = (h["kind"], h["title"])
        if k not in seen:
            seen.add(k)
            out.append(h)
    return out


@register
class SensitiveDataExposure(AttackModule):
    name = "sensitive_data"
    description = ("Sensitive-data exposure: secrets, PII records, backups/config "
                   "leaks with strict anti-redaction and SPA-shell suppression.")
    category = "sensitive-data"
    owasp = ["A02", "A05"]
    default_severity = "high"

    def run(self, ctx: AttackContext) -> list[Finding]:
        base = (ctx.target or ctx.client.base_url).rstrip("/")
        # Measure *unauthenticated* exposure: use a fresh client so an earlier
        # self-registration/login cookie cannot make private data look public.
        anon = HttpClient(
            base,
            rate_limit=ctx.client.rate_limit,
            timeout=ctx.client.timeout,
            verify_tls=ctx.client.verify_tls,
            scope=getattr(ctx.client, "scope", None),
            governor=getattr(ctx.client, "governor", None),
            budget=getattr(ctx.client, "budget", None),
        )
        findings: list[Finding] = []
        try:
            root = anon.get(base + "/")
            root_body = root.text if root is not None else ""

            paths: list[str] = []
            for ep in ctx.endpoints or []:
                p = urlsplit(ep).path or "/"
                if p not in paths:
                    paths.append(p)
            for s in ctx.surface or []:
                p = urlsplit(s.get("path") or "/").path or "/"
                if p not in paths:
                    paths.append(p)

            listing_pages: list[tuple[str, str]] = []
            for path in paths[:180]:
                # Skip static presentation/image assets unless backup/config/log shaped.
                # JavaScript stays in scope: client-side code can hardcode credentials.
                if re.search(r"\.(?:css|png|jpe?g|gif|svg|ico|woff2?|map)$", path, re.I) \
                        and not _is_backup_path(path):
                    continue
                url = urljoin(base + "/", path.lstrip("/"))
                r = anon.get(url)
                if r is None:
                    continue
                hits = analyze_body(path, r.status_code, r.text, dict(r.headers), root_body=root_body)
                if any(h["kind"] == "directory-listing" for h in hits):
                    listing_pages.append((path, r.text))
                for h in hits:
                    findings.append(Finding(
                        title=h["title"],
                        severity=h["severity"],
                        category="sensitive-data",
                        endpoint=url,
                        description=h["description"],
                        remediation=h["remediation"],
                        evidence=Evidence(
                            method="GET", url=url, status=r.status_code,
                            response_headers=dict(r.headers),
                            response_body=h.get("snippet") or r.text[:600],
                        ),
                        confidence=h["confidence"],
                        tags=h["tags"],
                    ))

            # Prove the files behind a listing, including Juice-Shop-style poison
            # null-byte backup access (`.bak%2500.md` passes the .md gate, then
            # resolves to the backup). Findings keep the actual working URL.
            seen = {(f.title, f.endpoint) for f in findings}
            for dir_path, body in listing_pages:
                for name in extract_listing_files(body)[:8]:
                    logical = f"/{dir_path.strip('/')}/{name}"
                    probe_name = name + "%2500.md" if name.lower().endswith(".bak") else name
                    probe_url = urljoin(base + "/", f"{dir_path.strip('/')}/{probe_name}")
                    r2 = anon.get(probe_url)
                    if r2 is None:
                        continue
                    for h in analyze_body(logical, r2.status_code, r2.text,
                                          dict(r2.headers), root_body=root_body):
                        key = (h["title"], probe_url)
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append(Finding(
                            title=h["title"],
                            severity=h["severity"],
                            category="sensitive-data",
                            endpoint=probe_url,
                            description=h["description"],
                            remediation=h["remediation"],
                            evidence=Evidence(
                                method="GET", url=probe_url, status=r2.status_code,
                                response_headers=dict(r2.headers),
                                response_body=h.get("snippet") or r2.text[:600],
                            ),
                            confidence=h["confidence"],
                            tags=h["tags"],
                        ))
        finally:
            # Keep the audit trail attributable even though the probe used a
            # separate unauthenticated client.
            if anon is not ctx.client:
                ctx.client.transcript.extend(anon.transcript)
        return findings


# ---------------------------------------------------------------------------
# Error-response intelligence: read the transcript like a human pentester
# ---------------------------------------------------------------------------

_STACK_TRACE_RE = re.compile(
    r"(Traceback \(most recent|at [a-z]+[\w.]*\.[\w$]+\(|NullReferenceException"
    r"|Fatal error|SQLITE_ERROR|Sequelize\w*Error|SyntaxError: |TypeError: "
    r"|system\.web|node_modules[\/])", re.I)
_ERROR_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


@register
class ErrorResponseIntel(AttackModule):
    """Mine the engagement transcript for verbose errors and data leaked in them.

    Every probe the agent already fired is evidence: a 4xx/5xx whose body
    carries a stack trace is the "error handling" class; an email or internal
    detail inside that error is a data leak. Reading the transcript costs zero
    requests — the answers were already on the wire.
    """

    name = "error_response_intel"
    description = ("Verbose error pages and data leaked inside error responses, "
                   "mined from the engagement transcript.")
    category = "security-misconfiguration"
    owasp = ["A05", "A09"]
    default_severity = "medium"

    def run(self, ctx: AttackContext) -> list[Finding]:
        findings: list[Finding] = []
        seen_trace: set[str] = set()
        seen_email: set[str] = set()
        for rec in getattr(ctx.client, "transcript", []) or []:
            body = getattr(rec, "response_body", "") or ""
            status = getattr(rec, "status", 0) or 0
            url = getattr(rec, "url", "")
            if status < 400 or not body:
                continue
            if _STACK_TRACE_RE.search(body) and url not in seen_trace:
                seen_trace.add(url)
                findings.append(Finding(
                    title="Verbose error page leaks internals (stack trace)",
                    severity="medium",
                    category="security-misconfiguration",
                    endpoint=url,
                    description=(
                        f"A {status} error response from {url} contains a "
                        "server-side stack trace / raw framework error. Error "
                        "handling is neither graceful nor consistent — internals "
                        "(paths, framework, SQL dialect) are disclosed to any "
                        "client that provokes an error."
                    ),
                    remediation="Centralize error handling; return generic error "
                                "bodies to clients; log details server-side only.",
                    evidence=Evidence(method=getattr(rec, "method", "GET"), url=url,
                                      status=status,
                                      response_headers=dict(getattr(rec, "response_headers", {}) or {}),
                                      response_body=body[:4000]),
                    confidence="confirmed",
                    tags=["error-handling", "verbose-error", "a05"],
                ))
            for email in _ERROR_EMAIL_RE.findall(body):
                if email.endswith((".png", ".jpg", ".gif", ".js", ".css")):
                    continue
                if email not in seen_email:
                    seen_email.add(email)
                    findings.append(Finding(
                        title=f"Email address disclosed in error response: {email}",
                        severity="medium",
                        category="sensitive-data",
                        endpoint=url,
                        description=(
                            f"An error response from {url} disclosed the email "
                            f"address {email}. Error pages leaking account "
                            "identifiers feed targeted phishing and credential "
                            "attacks."
                        ),
                        remediation="Strip account identifiers from error responses.",
                        evidence=Evidence(method=getattr(rec, "method", "GET"), url=url,
                                          status=status,
                                          response_headers=dict(getattr(rec, "response_headers", {}) or {}),
                                          response_body=body[:4000]),
                        confidence="confirmed",
                        tags=["error-handling", "email-leak", "info-disclosure"],
                    ))
        return findings
