"""Identity-diff / authz matrix — BOLA/IDOR proof across identities.

Phase 3 of the Beat-ARTEX roadmap. One request set (endpoints, or the
payload requests stored in a hunt report) is replayed as each configured
identity — ``anon``, ``userA``, ``userB``, ``admin`` (plus any custom
names) — and the responses are diffed deterministically: status, body
similarity, sensitive fields, and owner markers.

Precision rule (the whole point): a finding is **confirmed** only on
demonstrated cross-identity exposure —

* a non-owner, non-admin identity (or anon) receives another identity's
  private data, proven by that identity's owner marker (or an explicit
  ``owner`` hint + a body matching the owner's own response), on a
  resource that is not public (anon denied, explicitly auth-required,
  or a non-owner authenticated identity denied while anon is allowed), or
* anon receives auth-required data (explicitly flagged, an admin/private
  path carrying sensitive fields, or data another authenticated identity
  is denied).

Identical responses for everyone (including anon) with no sensitive
fields are **public** — no finding. ``401``/``403`` for non-owners is
**correct** — no finding. Ambiguous signals (everyone including anon
gets the same sensitive-looking body; two users get identical sensitive
values but no owner marker proves whose data it is) are **leads** in the
matrix verdict, never confirmed findings. Set a marker per identity
(the email/username/account id as it appears in that user's own data)
to turn those leads into proof.

Credentials come from the environment only. Config files hold *refs*
(env var names), never secret values::

    export ZERODAY_ID_USERA_COOKIE="session=<value from your test account>"
    export ZERODAY_ID_USERA_MARKER="alice@example.test"
    export ZERODAY_ID_USERB_AUTHORIZATION="Bearer <token>"
    export ZERODAY_ID_USERB_MARKER="bob@example.test"
    export ZERODAY_ID_ADMIN_COOKIE="session=<value>"
    # optional: ZERODAY_ID_<NAME>_TOKEN / _API_KEY / _HEADER / _HEADERS
    # optional: ZERODAY_IDENTITIES="userA,userB,admin,qa" (custom names)

or ``~/.zeroday/config.json``::

    {"identities": {"userA": {"cookie_env": "MY_USERA_COOKIE",
                              "markers": ["alice@example.test"],
                              "role": "user"}}}

Secret values are never stored in reports, the graph, feed lines, or
this module's serialized output: identities serialize as name/role/
header-names/env-var-names only, evidence headers are redacted, and any
exact credential value echoed by the target is scrubbed from bodies
before they are kept.

Scope: every replayed URL is checked against a :class:`~zeroday.scope.Scope`
built from the target origin (check + resolved-egress) before the dial;
the matrix can never widen scope. Non-loopback targets need explicit
approval, exactly like finding replay.
"""
from __future__ import annotations

import difflib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

from .findings import (REDACTED, Evidence, Finding, derive_quote,
                       redact_headers, redact_text, redact_url)
from .replay import is_loopback_url
from .scope import Scope

DEFAULT_IDENTITIES = ("anon", "userA", "userB", "admin")
BODY_CAP = 200_000
MAX_REQUESTS = 200

# JSON/form keys whose presence (with a non-empty value) marks a body as
# carrying private data. Deliberately conservative: generic keys like
# "name"/"id"/"role" alone do not make a response sensitive.
_SENSITIVE_KEYS = {
    "email", "e_mail", "phone", "phone_number", "mobile", "ssn",
    "social_security_number", "address", "street_address", "balance",
    "salary", "income", "account_number", "card_number", "iban",
    "date_of_birth", "dob", "private_note", "private_notes", "secret_note",
    "owner_email", "billing_address", "tax_id", "passport",
}
# Keys that identify *whose* object this is (values compared across
# identities; a shared distinctive value is a lead without a marker).
_OWNER_KEYS = {"owner_id", "user_id", "account_id", "owner", "owner_email",
               "customer_id", "created_by"}
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_ADMIN_PATH_RE = re.compile(r"(^|/)(admin|private|account|profile|settings|"
                            r"billing|internal)(/|$)", re.I)


# --------------------------------------------------------------------------- #
# Identity configuration (env refs only — secrets never persist)
# --------------------------------------------------------------------------- #

def _env_prefix(name: str) -> str:
    return "ZERODAY_ID_" + re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_")


def _role_for(name: str, configured: str | None = None) -> str:
    if configured:
        return str(configured).strip().lower()
    low = name.lower()
    if low in ("anon", "anonymous", "guest", "unauthenticated"):
        return "anon"
    if "admin" in low:
        return "admin"
    return "user"


@dataclass
class Identity:
    """One test identity. ``headers`` holds live credentials in memory
    only; every serialization path exposes names, never values."""

    name: str
    role: str = "user"                 # anon | user | admin
    headers: dict = field(default_factory=dict)
    markers: tuple = ()                # owner markers (email/username/id)
    env_refs: tuple = ()               # env var NAMES the creds came from

    @property
    def configured(self) -> bool:
        return self.role == "anon" or bool(self.headers)

    def secret_values(self) -> list[str]:
        """Exact credential strings to scrub from anything persisted."""
        out: list[str] = []
        for value in self.headers.values():
            v = str(value or "").strip()
            if len(v) >= 4:
                out.append(v)
            # Cookie components / bearer token are secrets on their own.
            for part in re.split(r"[;\s]+", v):
                piece = part.split("=", 1)[-1].strip()
                if len(piece) >= 6 and piece.lower() not in ("bearer", "basic"):
                    out.append(piece)
        return sorted(set(out), key=len, reverse=True)

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "role": self.role,
            "configured": self.configured,
            "header_names": sorted(self.headers),
            "env_refs": list(self.env_refs),
            "markers": len(self.markers),   # count only, never the values
        }

    def __repr__(self) -> str:  # never leak credentials via repr/logs
        return (f"Identity(name={self.name!r}, role={self.role!r}, "
                f"headers={sorted(self.headers)!r}, "
                f"markers={len(self.markers)})")


def _parse_header_blob(raw: str) -> dict:
    """``ZERODAY_ID_X_HEADERS``: JSON object, or ``Name: value`` lines."""
    raw = (raw or "").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items()}
    except (ValueError, TypeError):
        pass
    out = {}
    for line in re.split(r"[\n;]+", raw):
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip():
                out[k.strip()] = v.strip()
    return out


def _identity_from_env(name: str, environ: dict,
                       cfg: dict | None = None) -> Identity:
    cfg = cfg or {}
    prefix = _env_prefix(name)
    headers: dict[str, str] = {}
    refs: list[str] = []

    def take(env_name: str | None) -> str | None:
        if env_name and environ.get(env_name):
            refs.append(env_name)
            return environ[env_name]
        return None

    # Config refs first (explicit env var names), then the conventional
    # ZERODAY_ID_<NAME>_* vars. Config never carries literal secrets:
    # a literal-looking value in a *_env slot is treated as a var name
    # and simply will not resolve — fail-closed, never sent.
    cookie = take(cfg.get("cookie_env")) or take(f"{prefix}_COOKIE")
    if cookie:
        headers["Cookie"] = cookie
    auth = take(cfg.get("authorization_env")) or take(f"{prefix}_AUTHORIZATION")
    if auth:
        headers["Authorization"] = auth if " " in auth.strip() \
            else f"Bearer {auth.strip()}"
    token = take(cfg.get("token_env")) or take(f"{prefix}_TOKEN")
    if token and "Authorization" not in headers:
        headers["Authorization"] = f"Bearer {token.strip()}"
    api_key = take(cfg.get("api_key_env")) or take(f"{prefix}_API_KEY")
    if api_key:
        headers[str(cfg.get("api_key_header") or "X-Api-Key")] = api_key
    for header_name, env_name in (cfg.get("headers_env") or {}).items():
        value = take(str(env_name))
        if value:
            headers[str(header_name)] = value
    single = take(f"{prefix}_HEADER")
    if single:
        headers.update(_parse_header_blob(single))
    blob = take(f"{prefix}_HEADERS")
    if blob:
        headers.update(_parse_header_blob(blob))

    markers: list[str] = []
    for m in cfg.get("markers") or []:
        if str(m).strip():
            markers.append(str(m).strip())
    for var in (f"{prefix}_MARKER", f"{prefix}_MARKERS"):
        raw = environ.get(var)
        if raw:
            markers.extend(p.strip() for p in raw.split(",") if p.strip())
    role = _role_for(name, cfg.get("role") or environ.get(f"{prefix}_ROLE"))
    if role == "anon":
        headers = {}          # anon is anon, whatever was configured
        refs = []
    return Identity(name=name, role=role, headers=headers,
                    markers=tuple(dict.fromkeys(markers)),
                    env_refs=tuple(dict.fromkeys(refs)))


def _config_identities(config_path=None) -> dict:
    """Identity refs from ~/.zeroday/config.json (or an explicit path /
    ZERODAY_IDENTITIES_CONFIG). Returns {} on any problem."""
    path = config_path or os.environ.get("ZERODAY_IDENTITIES_CONFIG")
    candidates = [Path(path)] if path else [Path.home() / ".zeroday" / "config.json"]
    for cand in candidates:
        try:
            data = json.loads(Path(cand).expanduser().read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(data, dict) and isinstance(data.get("identities"), dict):
            return data["identities"]
    return {}


def load_identities(environ: dict | None = None, config_path=None,
                    names: list[str] | None = None) -> list[Identity]:
    """Configured identities, deterministic order: anon first, then the
    conventional userA/userB/admin, then customs in declared order.

    Unconfigured non-anon identities are still listed (``configured``
    False) so ``zeroday identities`` can show what is missing; the matrix
    only replays as configured ones.
    """
    environ = dict(os.environ if environ is None else environ)
    cfg = _config_identities(config_path)
    declared: list[str] = []
    if names:
        declared = list(names)
    elif environ.get("ZERODAY_IDENTITIES"):
        declared = [p.strip() for p in environ["ZERODAY_IDENTITIES"].split(",")
                    if p.strip()]
    ordered: list[str] = []
    for name in list(DEFAULT_IDENTITIES) + list(cfg) + declared:
        if name not in ordered:
            ordered.append(name)
    if declared:
        # An explicit list narrows the set (anon always rides along).
        keep = {"anon"} | set(declared) | set(cfg)
        ordered = [n for n in ordered if n in keep]
    identities = [_identity_from_env(n, environ, cfg.get(n) or {})
                  for n in ordered]
    identities.sort(key=lambda i: 0 if i.role == "anon" else 1)  # stable
    return identities


def identities_text(identities: list[Identity] | None = None) -> str:
    rows = identities if identities is not None else load_identities()
    lines = ["Identities for identity-diff / authz-matrix "
             "(credentials from env only, values never shown):"]
    for ident in rows:
        if ident.role == "anon":
            state = "always available (no credentials)"
        elif ident.configured:
            state = (f"configured via {', '.join(ident.env_refs) or 'env'}"
                     f" · headers: {', '.join(sorted(ident.headers))}")
        else:
            prefix = _env_prefix(ident.name)
            state = (f"NOT configured — set {prefix}_COOKIE or "
                     f"{prefix}_AUTHORIZATION")
        marker = f" · {len(ident.markers)} owner marker(s)" if ident.markers \
            else " · no owner marker (set " + _env_prefix(ident.name) + "_MARKER)"
        lines.append(f"  {ident.name:<10} [{ident.role}] {state}{marker}")
    lines.append("Markers = the email/username/id as it appears in that "
                 "user's own private data; they are what turns a diff "
                 "into proof.")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Request set
# --------------------------------------------------------------------------- #

@dataclass
class MatrixRequest:
    method: str
    url: str
    body: str | None = None
    headers: dict = field(default_factory=dict)   # non-credential headers
    owner: str | None = None        # identity that owns this object, if known
    auth_required: bool | None = None
    label: str = ""

    def key(self) -> tuple:
        return (self.method.upper(), self.url, self.body or "")

    def as_dict(self) -> dict:
        return {"method": self.method.upper(), "url": redact_url(self.url),
                "owner": self.owner, "auth_required": self.auth_required,
                "label": self.label}


def _abs_url(target: str, ref: str) -> str:
    ref = str(ref or "").strip()
    if ref.startswith(("http://", "https://")):
        return ref
    base = target if "://" in target else "http://" + target
    return urljoin(base.rstrip("/") + "/", ref.lstrip("/"))


def requests_from_endpoints(target: str, endpoints: list | None,
                            owner: str | None = None,
                            auth_required: bool | None = None
                            ) -> list[MatrixRequest]:
    out: list[MatrixRequest] = []
    seen: set = set()
    for ep in endpoints or []:
        if isinstance(ep, dict):
            path = ep.get("path") or ep.get("url") or ""
            method = str(ep.get("method") or "GET").upper()
        else:
            path, method = str(ep), "GET"
        if not path:
            continue
        req = MatrixRequest(method=method, url=_abs_url(target, path),
                            owner=owner, auth_required=auth_required,
                            label="endpoint")
        if req.key() not in seen:
            seen.add(req.key())
            out.append(req)
    return out


def requests_from_report(report: dict, target_base: str | None = None,
                         limit: int = MAX_REQUESTS) -> list[MatrixRequest]:
    """Endpoint + finding-payload request set from a hunt report dict.

    Finding payload requests keep their method/body (redacted bodies are
    dropped, never replayed with ``[redacted]`` in them); credential
    headers stored in the report are redacted there and stripped here —
    each identity supplies its own.
    """
    target = target_base or str(report.get("target") or "")
    out: list[MatrixRequest] = []
    seen: set = set()

    def add(req: MatrixRequest) -> None:
        if req.url and req.key() not in seen and len(out) < limit:
            seen.add(req.key())
            out.append(req)

    for finding in report.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        ev = ((finding.get("evidence_bundle") or {}).get("payload")
              or finding.get("evidence") or {})
        url = ev.get("url") or finding.get("endpoint") or ""
        if not url or str(ev.get("method") or "GET").upper() in (
                "INTERNAL", "BROWSER"):
            continue
        if target_base:
            b, u = urlsplit(_abs_url(target_base, "/")), urlsplit(url)
            url = urlunsplit((b.scheme, b.netloc, u.path or "/", u.query, ""))
        body = ev.get("request_body")
        if body and (REDACTED in str(body)
                     or str(body).startswith("<multipart:")):
            body = None
        headers = {k: v for k, v in redact_headers(
            ev.get("request_headers")).items()
            if v != REDACTED and k.lower() not in ("host", "content-length",
                                                   "cookie", "authorization")}
        add(MatrixRequest(method=str(ev.get("method") or "GET").upper(),
                          url=url, body=body, headers=headers,
                          label=f"finding {finding.get('stable_id') or ''}".strip()))
    info = report.get("info") or {}
    for req in requests_from_endpoints(target, info.get("endpoints")):
        add(req)
    for req in requests_from_endpoints(target, info.get("surface")):
        add(req)
    return out


# --------------------------------------------------------------------------- #
# Deterministic diff
# --------------------------------------------------------------------------- #

@dataclass
class IdentityResponse:
    identity: str
    role: str
    status: int | None = None
    body: str = ""
    headers: dict = field(default_factory=dict)
    error: str = ""
    sensitive_fields: list = field(default_factory=list)
    owner_values: dict = field(default_factory=dict)
    markers_found: list = field(default_factory=list)  # owner identity names
    similarity: float | None = None    # vs owner/first-success body
    verdict: str = "unknown"           # owner|denied|public|exposed|allowed|lead|error|skipped

    @property
    def success(self) -> bool:
        return self.status is not None and 200 <= self.status < 300

    @property
    def denied(self) -> bool:
        return self.status in (401, 403)

    def as_dict(self) -> dict:
        return {"identity": self.identity, "role": self.role,
                "status": self.status, "error": self.error,
                "body_chars": len(self.body or ""),
                "similarity": (round(self.similarity, 3)
                               if self.similarity is not None else None),
                "sensitive_fields": list(self.sensitive_fields),
                "markers_found": list(self.markers_found),
                "verdict": self.verdict}


def _walk_json(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k), v
            yield from _walk_json(v, prefix)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk_json(item, prefix)


def analyze_body(body: str) -> tuple[list[str], dict]:
    """(sensitive field names, owner-key values) in a response body."""
    sensitive: set[str] = set()
    owner_values: dict[str, str] = {}
    try:
        data = json.loads(body or "")
    except (ValueError, TypeError):
        data = None
    if isinstance(data, (dict, list)):
        for key, value in _walk_json(data):
            lk = key.lower()
            if value in (None, "", [], {}):
                continue
            if lk in _SENSITIVE_KEYS:
                sensitive.add(lk)
            if lk in _OWNER_KEYS and isinstance(value, (str, int)):
                owner_values.setdefault(lk, str(value))
    else:
        text = body or ""
        if _EMAIL_RE.search(text):
            sensitive.add("email")
        for key in _SENSITIVE_KEYS:
            if re.search(rf"(?i)\b{re.escape(key)}\b\s*[:=]", text):
                sensitive.add(key)
    return sorted(sensitive), owner_values


def _similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a[:4000], b[:4000]).ratio()


@dataclass
class MatrixRow:
    request: MatrixRequest
    responses: dict = field(default_factory=dict)  # identity -> IdentityResponse
    verdict: str = "unknown"   # confirmed|correct|public|lead|unknown|skipped
    reason: str = ""

    def as_dict(self) -> dict:
        return {"request": self.request.as_dict(), "verdict": self.verdict,
                "reason": self.reason,
                "responses": {k: v.as_dict()
                              for k, v in self.responses.items()}}


@dataclass
class MatrixResult:
    target: str
    identities: list = field(default_factory=list)
    rows: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    feed: list = field(default_factory=list)
    error: str = ""

    @property
    def confirmed(self) -> int:
        return sum(1 for f in self.findings
                   if getattr(f, "classification", "") == "confirmed"
                   or getattr(f, "confidence", "") == "confirmed")

    def as_dict(self) -> dict:
        return {"target": redact_url(self.target),
                "identities": [i.as_dict() for i in self.identities],
                "rows": [r.as_dict() for r in self.rows],
                "findings": [f.as_dict() for f in self.findings],
                "confirmed": self.confirmed,
                "error": self.error}

    def render(self) -> str:
        lines = [f"Authz matrix — {redact_url(self.target)}",
                 "identities: " + ", ".join(
                     f"{i.name}[{i.role}]" for i in self.identities)]
        if self.error:
            lines.append(f"error: {self.error}")
        for row in self.rows:
            req = row.request
            lines.append(f"\n{req.method.upper()} {redact_url(req.url)}"
                         f"  -> {row.verdict}"
                         + (f" ({row.reason})" if row.reason else ""))
            for name, resp in row.responses.items():
                sim = (f" sim={resp.similarity:.2f}"
                       if resp.similarity is not None else "")
                extra = ""
                if resp.sensitive_fields:
                    extra += f" sensitive={','.join(resp.sensitive_fields)}"
                if resp.markers_found:
                    extra += f" markers-of={','.join(resp.markers_found)}"
                if resp.error:
                    extra += f" error={resp.error}"
                lines.append(f"  {name:<10} {resp.status} "
                             f"{resp.verdict}{sim}{extra}")
        lines.append(f"\n{self.confirmed} confirmed authz finding(s) · "
                     f"{sum(1 for r in self.rows if r.verdict == 'lead')} "
                     f"lead row(s) · "
                     f"{sum(1 for r in self.rows if r.verdict in ('correct', 'public'))} "
                     f"correct/public row(s)")
        for f in self.findings:
            lines.append(f"  [{f.severity.upper()}] {f.title} "
                         f"[{f.stable_id}]")
        return "\n".join(lines)


def _scrub(text: str, secrets: list[str]) -> str:
    out = redact_text(text or "")
    for secret in secrets:
        if secret and len(secret) >= 4:
            out = out.replace(secret, REDACTED)
    return out


def _evidence_for(req: MatrixRequest, ident: Identity,
                  resp: IdentityResponse, role: str,
                  secrets: list[str]) -> Evidence:
    headers = dict(req.headers or {})
    headers.update(ident.headers)     # redacted by Evidence.as_dict
    return Evidence(method=req.method.upper(), url=req.url,
                    request_headers=headers, request_body=req.body,
                    status=resp.status, response_headers=resp.headers,
                    response_body=_scrub(resp.body, secrets)[:8000],
                    role=role)


def _make_finding(req, viewer: Identity, owner_name: str, viewer_resp,
                  owner_resp, denied_resp, identities_by_name,
                  secrets, kind: str) -> Finding:
    if kind == "anon":
        title = ("Broken access control (IDOR/BOLA) — anonymous accessed "
                 f"auth-required data owned by {owner_name} "
                 "(identity-diff confirmed)")
    elif owner_name == "admin" or identities_by_name.get(
            owner_name, Identity(owner_name)).role == "admin":
        title = (f"Broken access control (IDOR/BOLA) — {viewer.name} "
                 "accessed admin data (identity-diff confirmed)")
    else:
        title = (f"IDOR/BOLA — {viewer.name} accessed {owner_name}'s "
                 "private data (identity-diff confirmed)")
    severity = "critical" if owner_name == "admin" else "high"
    ev = _evidence_for(req, viewer, viewer_resp, "payload", secrets)
    finding = Finding(
        title=title, severity=severity, category="broken_access_control",
        endpoint=req.url,
        description=(
            f"Identity-diff matrix: {viewer.name} ({viewer.role}) received "
            f"HTTP {viewer_resp.status} for {req.method.upper()} "
            f"{redact_url(req.url)} with {owner_name}'s private data "
            f"(sensitive fields: "
            f"{', '.join(viewer_resp.sensitive_fields) or 'owner marker'}; "
            f"body similarity to the owner's own response: "
            f"{viewer_resp.similarity if viewer_resp.similarity is None else round(viewer_resp.similarity, 2)}). "
            "Cross-identity exposure was demonstrated, not inferred from "
            "status alone; public/identical and 401/403 responses are "
            "never flagged by this check."),
        remediation=(
            "Enforce object-level authorization on every request: verify "
            "the authenticated identity owns (or is explicitly granted) "
            "the requested object before returning it, deny by default "
            "for anonymous and non-owner identities, and add cross-user "
            "regression tests (userA/userB/anon/admin)."),
        evidence=ev, confidence="confirmed",
        tags=["identity-diff", "authz-matrix", "bola", "idor",
              f"viewer:{viewer.name}", f"owner:{owner_name}"])
    if owner_resp is not None:
        owner_ident = identities_by_name.get(owner_name) or Identity(owner_name)
        finding.baseline_evidence = _evidence_for(
            req, owner_ident, owner_resp, "baseline", secrets).redacted()
    if denied_resp is not None:
        denied_ident = identities_by_name.get(denied_resp.identity) \
            or Identity(denied_resp.identity)
        finding.negative_control_evidence = _evidence_for(
            req, denied_ident, denied_resp, "negative_control",
            secrets).redacted()
    # Verbatim quote: prefer the line carrying the owner's marker.
    body = ev.response_body or ""
    quote = ""
    owner_ident = identities_by_name.get(owner_name)
    for marker in (owner_ident.markers if owner_ident else ()):
        idx = body.find(marker)
        if idx >= 0:
            start = body.rfind("\n", 0, idx) + 1
            end = body.find("\n", idx)
            quote = body[start:end if end > idx else idx + 200].strip()[:200]
            break
    finding.evidence_quote = quote if quote and quote in body \
        else derive_quote(ev)
    finding.quote_verified = bool(finding.evidence_quote
                                  and finding.evidence_quote in body)
    from .validation import calibrate
    calibrate(finding)
    return finding


def diff_row(req: MatrixRequest, responses: dict,
             identities: list[Identity], secrets: list[str]
             ) -> tuple[MatrixRow, list[Finding]]:
    """Deterministic verdict for one request across identities."""
    by_name = {i.name: i for i in identities}
    row = MatrixRow(request=req, responses=responses)
    findings: list[Finding] = []
    if not responses or all(r.verdict == "skipped" for r in responses.values()):
        row.verdict = "skipped"
        row.reason = "scope gate refused every identity"
        return row, findings
    if all(r.error for r in responses.values()):
        row.verdict = "unknown"
        row.reason = "no identity got a response"
        return row, findings

    anon = next((r for r in responses.values() if r.role == "anon"), None)
    successes = [r for r in responses.values() if r.success]
    denied = [r for r in responses.values() if r.denied]
    # Owner: explicit hint wins; else the identity whose marker appears
    # in its own successful response; else an admin marker in any body.
    owner_name = req.owner
    if not owner_name:
        for resp in successes:
            if resp.identity in resp.markers_found:
                owner_name = resp.identity
                break
    if not owner_name:
        for resp in successes:
            for marker_owner in resp.markers_found:
                if by_name.get(marker_owner) and \
                        by_name[marker_owner].role == "admin":
                    owner_name = marker_owner
                    break
    owner_resp = responses.get(owner_name) if owner_name else None
    reference = owner_resp if (owner_resp and owner_resp.success) else \
        (successes[0] if successes else None)
    for resp in responses.values():
        if reference is not None and resp.success:
            resp.similarity = _similarity(reference.body, resp.body)

    public = bool(anon and anon.success and successes and all(
        _similarity(anon.body, r.body) >= 0.95 for r in successes))
    auth_required = req.auth_required
    if auth_required is None:
        auth_required = bool(
            (anon and anon.denied and successes)
            or (denied and anon and anon.success
                and any(r.role != "anon" for r in denied))
            or (_ADMIN_PATH_RE.search(urlsplit(req.url).path or "")
                and any(r.sensitive_fields for r in successes)))

    for resp in responses.values():
        if resp.error:
            resp.verdict = "error"
        elif resp.denied:
            resp.verdict = "denied"
        elif not resp.success:
            resp.verdict = "unknown"
        elif owner_name and resp.identity == owner_name:
            resp.verdict = "owner"
        elif resp.role == "admin":
            resp.verdict = "allowed"      # admin access is expected
        elif public and not resp.sensitive_fields and not auth_required:
            resp.verdict = "public"
        else:
            resp.verdict = "allowed"

    # --- confirmed exposures ------------------------------------------- #
    for resp in responses.values():
        if not resp.success or resp.role == "admin":
            continue
        viewer = by_name.get(resp.identity) or Identity(resp.identity,
                                                        role=resp.role)
        exposed_owner = None
        kind = "anon" if resp.role == "anon" else "cross"
        if owner_name and resp.identity != owner_name:
            marker_proof = owner_name in resp.markers_found
            hint_proof = bool(req.owner) and (
                marker_proof or resp.sensitive_fields
                and (resp.similarity or 0) >= 0.8)
            if marker_proof or hint_proof:
                exposed_owner = owner_name
        if exposed_owner is None and resp.role == "anon" and auth_required \
                and (resp.sensitive_fields or resp.markers_found
                     or (owner_resp and (resp.similarity or 0) >= 0.8)):
            exposed_owner = owner_name or "an authenticated user"
            kind = "anon"
        if exposed_owner is None:
            continue
        # Public resources are never findings: if anon and everyone get
        # the identical body and nothing marks it auth-required, the
        # marker is public data (e.g. a public profile), not a breach.
        if public and not auth_required:
            resp.verdict = "lead" if resp.sensitive_fields else "public"
            continue
        resp.verdict = "exposed"
        denied_resp = denied[0] if denied else None
        findings.append(_make_finding(
            req, viewer, exposed_owner, resp,
            owner_resp if owner_resp is not resp else None,
            denied_resp, by_name, secrets, kind))

    if findings:
        row.verdict = "confirmed"
        row.reason = "; ".join(
            f"{r.identity} exposed" for r in responses.values()
            if r.verdict == "exposed")
        return row, findings

    # --- leads (ambiguous — never confirmed) ---------------------------- #
    lead_reason = ""
    user_success = [r for r in successes if r.role == "user"]
    if public and any(r.sensitive_fields for r in successes):
        lead_reason = ("identical sensitive-looking response for anon and "
                       "authenticated identities — verify it is intended "
                       "public; set owner markers to prove exposure")
    elif len(user_success) >= 2 and anon and anon.denied:
        shared = set(user_success[0].owner_values.values())
        for resp in user_success[1:]:
            shared &= set(resp.owner_values.values())
        same_sensitive = bool(shared) or (
            all(r.sensitive_fields for r in user_success)
            and _similarity(user_success[0].body,
                            user_success[1].body) >= 0.95)
        if same_sensitive and not owner_name:
            lead_reason = ("multiple users received identical sensitive "
                           "data and anon was denied, but no owner "
                           "marker proves whose data it is — set "
                           "ZERODAY_ID_<NAME>_MARKER and re-run")
    if lead_reason:
        row.verdict = "lead"
        row.reason = lead_reason
        for resp in successes:
            if resp.verdict == "allowed":
                resp.verdict = "lead"
        return row, findings

    if public:
        row.verdict = "public"
        row.reason = "identical response for anon and authenticated identities"
    elif denied and successes:
        row.verdict = "correct"
        row.reason = "non-owner/anon identities denied (401/403)"
    elif successes and not denied:
        row.verdict = "correct" if owner_name else "unknown"
        row.reason = ("only the owner/admin succeeded" if owner_name
                      else "no denial and no owner marker — nothing proven")
    else:
        row.verdict = "unknown"
        row.reason = "no successful response to diff"
    return row, findings


# --------------------------------------------------------------------------- #
# Matrix runner
# --------------------------------------------------------------------------- #

def run_authz_matrix(target: str, requests: list[MatrixRequest],
                     identities: list[Identity] | None = None, *,
                     approved: bool = False, timeout: float = 10.0,
                     scope=None,
                     rate_limit: float = 0.0, on_event=None,
                     client_factory=None) -> MatrixResult:
    """Replay ``requests`` as each configured identity and diff.

    Scope is built from ``target`` and checked (string + resolved
    egress) before every dial. Non-loopback requires ``approved``.
    ``client_factory(identity)`` may inject a session-like object with
    ``request(method, url, headers=, data=, timeout=, allow_redirects=)``
    for tests; by default a fresh ``requests.Session`` per identity is
    used so cookies can never bleed between identities.
    """
    import time as _time

    identities = identities if identities is not None else load_identities()
    active = [i for i in identities if i.configured]
    result = MatrixResult(target=target, identities=active)
    secrets = sorted({s for i in active for s in i.secret_values()},
                     key=len, reverse=True)

    def emit(text: str, **kw) -> None:
        text = _scrub(text, secrets)
        result.feed.append(text)
        if on_event is not None:
            try:
                on_event({"type": "identity", "text": text, **kw})
            except Exception:
                pass

    if not active or all(i.role == "anon" for i in active):
        result.error = ("no authenticated identity configured — set "
                        "ZERODAY_ID_USERA_COOKIE / _AUTHORIZATION (and "
                        "USERB/ADMIN) first; see `zeroday identities`")
        emit(f"👤 identity-diff: {result.error}")
        return result
    if not requests:
        result.error = "no requests to replay (give an endpoint or a report)"
        emit(f"👤 identity-diff: {result.error}")
        return result
    if not is_loopback_url(target) and not approved:
        result.error = ("non-loopback authz-matrix needs approval "
                        "(--yes on the CLI, yes in chat)")
        emit(f"👤 identity-diff blocked: {result.error}")
        return result
    try:
        # Session scope (exact-host) wins; never re-widen via from_target.
        scope = scope or Scope.from_target(target)
    except ValueError as e:
        result.error = f"unparseable target: {e}"
        emit(f"👤 identity-diff blocked: {result.error}")
        return result

    sessions = {}
    if client_factory is None:
        import requests as _requests
        for ident in active:
            sessions[ident.name] = _requests.Session()
    emit(f"👤 identity-diff: {len(requests)} request(s) × "
         f"{len(active)} identities ({', '.join(i.name for i in active)}) "
         f"vs {redact_url(target)}")

    for req in requests[:MAX_REQUESTS]:
        responses: dict[str, IdentityResponse] = {}
        ok_url, reason = scope.check_url(req.url)
        ok_egress, _ips, eg_reason = (scope.egress_resolved_allowed(req.url)
                                      if ok_url else (False, [], reason))
        for ident in active:
            resp = IdentityResponse(identity=ident.name, role=ident.role)
            responses[ident.name] = resp
            path = urlsplit(req.url).path or "/"
            if not (ok_url and ok_egress):
                resp.verdict = "skipped"
                resp.error = f"scope gate refused: {reason if not ok_url else eg_reason}"
                emit(f"👤 identity {ident.name} → {req.method.upper()} "
                     f"{path} → skipped (scope gate)",
                     identity=ident.name)
                continue
            headers = {k: v for k, v in (req.headers or {}).items()
                       if k.lower() not in ("cookie", "authorization",
                                            "host", "content-length")}
            headers.update(ident.headers)
            body = req.body
            if body and REDACTED in str(body):
                body = None
            try:
                if client_factory is not None:
                    http = client_factory(ident)
                else:
                    http = sessions[ident.name]
                raw = http.request(req.method.upper(), req.url,
                                   headers=headers or None, data=body,
                                   timeout=timeout, verify=False,
                                   allow_redirects=False)
            except Exception as e:
                resp.error = f"transport error: {type(e).__name__}"
                resp.verdict = "error"
                emit(f"👤 identity {ident.name} → {req.method.upper()} "
                     f"{path} → error ({type(e).__name__})",
                     identity=ident.name)
                continue
            if raw is None:
                resp.error = "transport error: no response"
                resp.verdict = "error"
                emit(f"👤 identity {ident.name} → {req.method.upper()} "
                     f"{path} → error (no response)", identity=ident.name)
                continue
            resp.status = raw.status_code
            resp.body = _scrub((raw.text or "")[:BODY_CAP], secrets)
            resp.headers = redact_headers(dict(raw.headers or {}))
            resp.sensitive_fields, resp.owner_values = analyze_body(resp.body)
            resp.markers_found = [
                other.name for other in active
                if other.markers and any(m in resp.body for m in other.markers)]
            emit(f"👤 identity {ident.name} → {req.method.upper()} {path} "
                 f"→ {resp.status}"
                 + (f" · sensitive={','.join(resp.sensitive_fields)}"
                    if resp.sensitive_fields else "")
                 + (f" · markers-of={','.join(resp.markers_found)}"
                    if resp.markers_found else ""),
                 identity=ident.name, status=resp.status)
            if rate_limit:
                _time.sleep(rate_limit)
        row, row_findings = diff_row(req, responses, active, secrets)
        result.rows.append(row)
        result.findings.extend(row_findings)
        emit(f"👤 authz {req.method.upper()} "
             f"{urlsplit(req.url).path or '/'} → {row.verdict}"
             + (f" ({row.reason})" if row.reason else ""))
    emit(f"👤 identity-diff done: {result.confirmed} confirmed authz "
         f"finding(s) across {len(result.rows)} request(s)")
    return result
