"""Finding model with severity, confidence, and evidence-bound proof.

Evidence-bound findings (Beat-ARTEX phase 1): a confirmed finding carries
not just a claim but the exact request/response that proved it — payload,
plus baseline and negative-control request/response pairs where the hunt
pipeline captured them — a verbatim evidence quote that is *checked*
against the stored response body, a stable ID that survives re-runs and
report round-trips, and secret redaction at every serialization boundary
(Authorization / Cookie / API keys never land in a report, PoC, or
transcript). ``zeroday replay <id>`` re-sends the stored payload request
and diffs the answer (see :mod:`zeroday.replay`).
"""

from __future__ import annotations

import hashlib
import itertools
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

# Severity ordering for sorting/dedupe.
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Stored evidence bodies are capped so reports stay readable; the SHA-256
# is over the full body, so truncation is detectable, never silent.
EVIDENCE_BODY_CAP = 8000
REDACTED = "[redacted]"

# --------------------------------------------------------------------------- #
# Secret redaction — applied at serialization, never optional.
# --------------------------------------------------------------------------- #

_SECRET_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "apikey", "x-auth-token", "auth-token",
    "x-session-token", "session-token", "x-csrf-token", "csrf-token",
}
_SECRET_KEYS = {
    "password", "passwd", "pwd", "secret", "api_key", "apikey", "api-key",
    "access_token", "refresh_token", "auth_token", "token", "session",
    "sessionid", "session_id", "private_key", "client_secret",
}
_SECRET_TEXT_PATTERNS = [
    (re.compile(r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|"
                r"x-api-key|api[-_ ]?key)(\s*[:=]\s*)(?:bearer\s+|basic\s+)?[^\s\"',;]+"),
     r"\1\2" + REDACTED),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}"), "Bearer " + REDACTED),
    (re.compile(r"\b(?:sk|pk|ghp|gho|ghu|ghs|ghr|xox[baprs]|sk-ant|sk-proj)"
                r"[-_][A-Za-z0-9_\-]{8,}"), REDACTED),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"(?i)([\"']?(?:password|passwd|secret|api[_-]?key|"
                r"access[_-]?token|client[_-]?secret)[\"']?\s*[:=]\s*[\"'])"
                r"[^\"']+([\"'])"), r"\1" + REDACTED + r"\2"),
    (re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token)"
                r"(\s*=\s*)[^\s&\"',;]+"), r"\1\2" + REDACTED),
    # Phase 13 audit additions: shapes the first pass missed.
    # JWTs anywhere (header.payload.signature, base64url).
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\."
                r"[A-Za-z0-9_\-]{8,}\b"), REDACTED),
    # PEM private-key blocks.
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?"
                r"-----END [A-Z ]*PRIVATE KEY-----", re.S), REDACTED),
    # token/session/cookie assignments in text, JSON-ish, and form bodies.
    (re.compile(r"(?i)([\"']?(?:access[_-]?token|refresh[_-]?token|"
                r"auth[_-]?token|id[_-]?token|session(?:id|_id)?|token|"
                r"client[_-]?secret|private[_-]?key)[\"']?\s*[:=]\s*[\"'])"
                r"[^\"']+([\"'])"), r"\1" + REDACTED + r"\2"),
    (re.compile(r"(?i)\b(access[_-]?token|refresh[_-]?token|auth[_-]?token|"
                r"id[_-]?token|sessionid|session_id|token)"
                r"(\s*=\s*)[^\s&\"',;]+"), r"\1\2" + REDACTED),
    # Cookie-pair material: session-like cookie names with values.
    (re.compile(r"(?i)\b(session|sessionid|sid|auth|jwt|connect\.sid)"
                r"(\s*=\s*)[^\s;,\"']{8,}"), r"\1\2" + REDACTED),
    # More provider key shapes.
    (re.compile(r"\b(?:github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{16,}|"
                r"AIza[A-Za-z0-9_\-]{30,}|hf_[A-Za-z0-9]{30,})\b"), REDACTED),
]


def redact_text(text: Any) -> str:
    """Strip credential-shaped material from free text (bodies, PoCs)."""
    out = "" if text is None else str(text)
    for pat, repl in _SECRET_TEXT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def redact_headers(headers: dict | None) -> dict[str, str]:
    """Copy of ``headers`` with credential values replaced by [redacted]."""
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        out[str(k)] = REDACTED if str(k).lower() in _SECRET_HEADERS \
            else redact_text(v)
    return out


def redact_url(url: Any) -> str:
    """Redact userinfo and secret-shaped query parameters from a URL."""
    raw = "" if url is None else str(url)
    try:
        parts = urlsplit(raw)
    except ValueError:
        return redact_text(raw)
    if not parts.netloc:
        return redact_text(raw)
    netloc = parts.netloc
    if "@" in netloc:  # user:pass@host — credentials never persist
        netloc = REDACTED + "@" + netloc.rsplit("@", 1)[1]
    # Preserve the query byte-for-byte (payload encoding is evidence);
    # only secret parameter values are swapped out, in place.
    query = parts.query
    if query:
        query = re.sub(
            r"(?i)(^|[&;])(" + "|".join(sorted(_SECRET_KEYS)) + r")=[^&;]*",
            lambda m: f"{m.group(1)}{m.group(2)}={REDACTED}", query)
    fragment = parts.fragment
    if fragment and "=" in fragment:
        fragment = re.sub(
            r"(?i)(^|[&;])(" + "|".join(sorted(_SECRET_KEYS)) + r")=[^&;]*",
            lambda m: f"{m.group(1)}{m.group(2)}={REDACTED}", fragment)
    return redact_text(urlunsplit(
        (parts.scheme, netloc, parts.path, query, fragment)))


def redact_body(body: Any) -> str | None:
    """Redact secret fields from a request/response body (JSON or form)."""
    if body is None:
        return None
    text = str(body)
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        data = None
    if isinstance(data, (dict, list)):
        def _walk(obj):
            if isinstance(obj, dict):
                return {k: (REDACTED if str(k).lower() in _SECRET_KEYS
                            else _walk(v)) for k, v in obj.items()}
            if isinstance(obj, list):
                return [_walk(v) for v in obj]
            return obj
        return json.dumps(_walk(data))
    return redact_text(text)


# --------------------------------------------------------------------------- #
# Evidence
# --------------------------------------------------------------------------- #

@dataclass
class Evidence:
    """One request/response pair. ``role`` says what it proves:
    ``payload`` (the attack), ``baseline`` (ordinary request), or
    ``negative_control`` (benign lookalike that must NOT show the effect).
    """

    method: str
    url: str
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str | None = None
    status: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    role: str = "payload"

    def body_snippet(self, limit: int = 400) -> str:
        return self.response_body[:limit]

    def redacted(self) -> "Evidence":
        """A copy safe to persist: secrets out, body capped."""
        return Evidence(
            method=self.method, url=redact_url(self.url),
            request_headers=redact_headers(self.request_headers),
            request_body=redact_body(self.request_body),
            status=self.status,
            response_headers=redact_headers(self.response_headers),
            response_body=redact_text(self.response_body or "")[:EVIDENCE_BODY_CAP],
            role=self.role)

    def as_dict(self) -> dict[str, Any]:
        safe = self.redacted()
        return {
            "role": safe.role,
            "method": safe.method,
            "url": safe.url,
            "request_headers": safe.request_headers,
            "request_body": safe.request_body,
            "status": safe.status,
            "response_headers": safe.response_headers,
            "response_body": safe.response_body,
            "response_body_truncated": len(self.response_body or "") > EVIDENCE_BODY_CAP,
            # Hash-addressed evidence: SHA-256 of the full (pre-cap)
            # request+response snapshot makes it tamper-evident offline.
            "sha256": self.sha256(),
        }

    def sha256(self) -> str:
        """SHA-256 over the canonical request+response snapshot."""
        canonical = (
            f"{self.method} {redact_url(self.url)}\n"
            f"{redact_body(self.request_body) or ''}\n"
            f"{self.status}\n{redact_text(self.response_body or '')}"
        )
        return hashlib.sha256(canonical.encode("utf-8", "replace")).hexdigest()

    @classmethod
    def from_dict(cls, data: dict | None, role: str = "payload") -> "Evidence | None":
        if not isinstance(data, dict) or not data:
            return None
        return cls(
            method=str(data.get("method") or "GET"),
            url=str(data.get("url") or ""),
            request_headers=dict(data.get("request_headers") or {}),
            request_body=data.get("request_body"),
            status=data.get("status"),
            response_headers=dict(data.get("response_headers") or {}),
            response_body=str(data.get("response_body") or ""),
            role=str(data.get("role") or role))


def evidence_from_record(record: Any, role: str = "payload") -> Evidence:
    """Build Evidence from an HttpClient transcript Record (or dict)."""
    def _get(name, default=None):
        if isinstance(record, dict):
            return record.get(name, default)
        return getattr(record, name, default)
    return Evidence(
        method=str(_get("method") or "GET"), url=str(_get("url") or ""),
        request_headers=dict(_get("request_headers") or {}),
        request_body=_get("request_body"), status=_get("status"),
        response_headers=dict(_get("response_headers") or {}),
        response_body=str(_get("response_body") or ""), role=role)


# --------------------------------------------------------------------------- #
# Finding
# --------------------------------------------------------------------------- #

def _normalize_title(title: str) -> str:
    """Title identity for the stable ID: gate edits ('(confirmed)' stripped,
    severity recalibration) must not change a finding's ID mid-run."""
    t = re.sub(r"\s*\((?:confirmed[^)]*)\)\s*$", "", title or "", flags=re.I)
    t = re.sub(r"\s*—\s*confirmed.*$", "", t, flags=re.I)
    return re.sub(r"\s+", " ", t).strip().lower()


@dataclass
class Finding:
    """A single security finding, tied to reproducible evidence."""

    title: str
    severity: str  # critical | high | medium | low | info
    category: str
    endpoint: str
    description: str
    remediation: str
    evidence: Evidence
    confidence: str = "suspected"  # confirmed | suspected | hardening — earned, never default
    classification: str = ""  # confirmed | lead | hardening (set by validation gate)
    tags: list[str] = field(default_factory=list)
    poc: str = ""  # ready-to-run reproduction command (curl), filled if absent
    id: int = field(default_factory=itertools.count(1).__next__)
    # Evidence bundle (phase 1): payload is ``evidence`` above (legacy key,
    # unchanged); baseline / negative control are attached by the pipeline
    # from the HTTP transcript where captured.
    baseline_evidence: Evidence | None = None
    negative_control_evidence: Evidence | None = None
    evidence_quote: str = ""       # verbatim substring of payload response body
    quote_verified: bool = False   # quote checked against stored body
    stable_id: str = ""            # deterministic ZD-<12 hex>, persisted

    def __post_init__(self) -> None:
        if self.evidence is not None and not getattr(self.evidence, "role", ""):
            self.evidence.role = "payload"
        if not self.stable_id:
            self.stable_id = self.compute_stable_id()

    def compute_stable_id(self) -> str:
        """Deterministic ID from identity fields only — same bug, same
        target, same request => same ID across runs, processes, and report
        round-trips. Deliberately excludes severity/confidence/body (the
        gate recalibrates those) and the process-local counter ``id``."""
        ev = self.evidence
        key = "|".join([
            (self.category or "").strip().lower(),
            _normalize_title(self.title),
            (getattr(ev, "method", "") or "").upper(),
            redact_url(getattr(ev, "url", "") or self.endpoint or ""),
        ])
        return "ZD-" + hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:12]

    def evidence_bundle(self) -> dict[str, Evidence | None]:
        return {"payload": self.evidence,
                "baseline": self.baseline_evidence,
                "negative_control": self.negative_control_evidence}

    def as_dict(self) -> dict[str, Any]:
        if not self.stable_id:
            self.stable_id = self.compute_stable_id()
        bundle = {}
        for role, ev in self.evidence_bundle().items():
            bundle[role] = ev.as_dict() if ev is not None else None
        return {
            "id": self.id,
            "stable_id": self.stable_id,
            "title": redact_text(self.title),
            "severity": self.severity,
            "category": self.category,
            "endpoint": redact_url(self.endpoint),
            "confidence": self.confidence,
            "classification": self.classification,
            "description": redact_text(self.description),
            "remediation": redact_text(self.remediation),
            "tags": [redact_text(t) for t in (self.tags or [])],
            "poc": redact_text(self.poc),
            "evidence_quote": redact_text(self.evidence_quote),
            "quote_verified": bool(self.quote_verified),
            # Legacy key: the payload evidence, exactly as before.
            "evidence": bundle["payload"],
            "evidence_bundle": bundle,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        """Rebuild a Finding from report JSON (old reports included:
        missing bundle/quote/stable_id degrade gracefully)."""
        bundle = data.get("evidence_bundle") or {}
        payload = Evidence.from_dict(bundle.get("payload") or data.get("evidence"),
                                     "payload") \
            or Evidence(method="GET", url=str(data.get("endpoint") or ""))
        f = cls(
            title=str(data.get("title") or "?"),
            severity=str(data.get("severity") or "info"),
            category=str(data.get("category") or ""),
            endpoint=str(data.get("endpoint") or payload.url),
            description=str(data.get("description") or ""),
            remediation=str(data.get("remediation") or ""),
            evidence=payload,
            confidence=str(data.get("confidence") or "suspected"),
            classification=str(data.get("classification") or ""),
            tags=list(data.get("tags") or []),
            poc=str(data.get("poc") or ""),
            baseline_evidence=Evidence.from_dict(bundle.get("baseline"), "baseline"),
            negative_control_evidence=Evidence.from_dict(
                bundle.get("negative_control"), "negative_control"),
            evidence_quote=str(data.get("evidence_quote") or ""),
            quote_verified=bool(data.get("quote_verified")),
            stable_id=str(data.get("stable_id") or ""),
        )
        if isinstance(data.get("id"), int):
            f.id = data["id"]
        if not f.stable_id:
            f.stable_id = f.compute_stable_id()
        return f


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.id))


# --------------------------------------------------------------------------- #
# Verbatim evidence quote — checked, not trusted
# --------------------------------------------------------------------------- #

# Proof markers worth quoting when present (the substring that IS the proof).
_QUOTE_MARKERS = (
    "root:x:0:0:", "root:/root:", "; for 16-bit app support", "ami-id",
    "instance-id", "security-credentials", "callback hit", "canary callback",
    "Traceback (most recent call last)", "<svg/onload", "823543",
)


def derive_quote(evidence: Evidence | None, limit: int = 200) -> str:
    """Pick a verbatim quote from the payload response body: a proof-marker
    line when one exists, else the first distinctive line. Always an exact
    substring of the (redacted, stored) body, or '' when there is no body."""
    if evidence is None:
        return ""
    body = redact_text(evidence.response_body or "")[:EVIDENCE_BODY_CAP]
    if not body.strip():
        return ""
    for marker in _QUOTE_MARKERS:
        idx = body.find(marker)
        if idx >= 0:
            start = max(body.rfind("\n", 0, idx) + 1, idx - 40)
            end = body.find("\n", idx)
            quote = body[start:end if end > idx else idx + limit].strip()
            if quote and quote in body:
                return quote[:limit]
    for line in body.splitlines():
        line = line.strip()
        if len(line) >= 8 and line in body:
            return line[:limit]
    return body.strip()[:limit]


def verify_quote(finding: Finding, quote: str | None = None) -> bool:
    """True iff the quote appears verbatim in the stored payload body.

    The check runs against the redacted body exactly as persisted, so a
    quote that only existed pre-redaction (or was invented by a module /
    LLM) fails — that is the point."""
    q = finding.evidence_quote if quote is None else quote
    if not q:
        return False
    body = redact_text(getattr(finding.evidence, "response_body", "") or "")
    return q in body[:EVIDENCE_BODY_CAP] or q in body


def enforce_quote(finding: Finding) -> bool:
    """Bind + check the evidence quote. Returns True when verified.

    A non-empty quote that does NOT appear in the stored body flags the
    finding ``quote-mismatch`` and downgrades a confirmed claim to
    suspected (the validation gate then classifies it as a lead) — an
    unverifiable quote can never carry a confirmed finding. An empty
    quote (header-only proof, e.g. open redirect) is not a mismatch."""
    if not finding.evidence_quote:
        finding.evidence_quote = derive_quote(finding.evidence)
    if not finding.evidence_quote:
        finding.quote_verified = False
        return False
    ok = verify_quote(finding)
    finding.quote_verified = ok
    if not ok:
        if "quote-mismatch" not in finding.tags:
            finding.tags.append("quote-mismatch")
        if finding.confidence == "confirmed":
            finding.confidence = "suspected"
        finding.classification = ""  # force the gate to re-classify
    return ok


# --------------------------------------------------------------------------- #
# Central evidence capture from the HTTP transcript
# --------------------------------------------------------------------------- #

_CONTROL_MARKERS = ("benign-control", "zd-benign", "nonexistent-zd-control",
                    "zd-control", "benign_control")


def _is_control(record: Any) -> bool:
    hay = f"{getattr(record, 'url', '') if not isinstance(record, dict) else record.get('url', '')} " \
          f"{(getattr(record, 'request_body', '') or '') if not isinstance(record, dict) else (record.get('request_body') or '')}"
    return any(m in hay for m in _CONTROL_MARKERS)


def _rec_path(record: Any) -> str:
    url = record.get("url", "") if isinstance(record, dict) \
        else getattr(record, "url", "")
    return urlsplit(str(url or "")).path or "/"


def attach_evidence_bundle(finding: Finding, transcript: list | None) -> Finding:
    """Fill payload/baseline/negative-control evidence from the transcript.

    Central capture: modules keep constructing ``Evidence`` exactly as
    before; the pipeline calls this with the HttpClient transcript and the
    exact request/response pairs are bound to the finding. Payload match is
    method+URL (last wins — the confirming attempt); baseline is the
    earliest ordinary request to the same path; negative control is a
    same-path request carrying a benign-control marker. Anything not
    captured stays None — never fabricated."""
    records = list(transcript or [])
    ev = finding.evidence
    if ev is None:
        return finding
    if records and ev.url:
        exact = [r for r in records
                 if str((r.get("method") if isinstance(r, dict)
                         else getattr(r, "method", "")) or "").upper()
                 == (ev.method or "").upper()
                 and str((r.get("url") if isinstance(r, dict)
                          else getattr(r, "url", "")) or "") == ev.url]
        if exact:
            rec = evidence_from_record(exact[-1], "payload")
            # Fill gaps; prefer the wire body when the module stored a
            # prefix/snippet of it. Synthetic proof bodies (callback hits)
            # are not substrings of the wire body and are kept.
            if not ev.request_headers and rec.request_headers:
                ev.request_headers = rec.request_headers
            if not ev.request_body and rec.request_body:
                ev.request_body = rec.request_body
            if ev.status is None:
                ev.status = rec.status
            if not ev.response_headers and rec.response_headers:
                ev.response_headers = rec.response_headers
            wire = rec.response_body or ""
            if wire and (not ev.response_body
                         or (ev.response_body in wire
                             and len(wire) > len(ev.response_body))):
                ev.response_body = wire
        path = urlsplit(ev.url).path or "/"
        same_path = [r for r in records if _rec_path(r) == path
                     and str((r.get("url") if isinstance(r, dict)
                              else getattr(r, "url", "")) or "") != ev.url]
        if finding.negative_control_evidence is None:
            controls = [r for r in same_path if _is_control(r)]
            if controls:
                finding.negative_control_evidence = evidence_from_record(
                    controls[-1], "negative_control")
        if finding.baseline_evidence is None:
            ordinary = [r for r in same_path if not _is_control(r)]
            # Prefer a bare-path request (no query) as the baseline.
            ordinary.sort(key=lambda r: bool(urlsplit(str(
                (r.get("url") if isinstance(r, dict)
                 else getattr(r, "url", "")) or "")).query))
            if ordinary:
                finding.baseline_evidence = evidence_from_record(
                    ordinary[0], "baseline")
    # Persist only redacted copies in the bundle slots.
    if finding.baseline_evidence is not None:
        finding.baseline_evidence = finding.baseline_evidence.redacted()
    if finding.negative_control_evidence is not None:
        finding.negative_control_evidence = \
            finding.negative_control_evidence.redacted()
    if not finding.stable_id:
        finding.stable_id = finding.compute_stable_id()
    enforce_quote(finding)
    return finding


def build_poc(evidence: Evidence, endpoint: str) -> str:
    """Render a ready-to-run curl command reproducing a finding.

    Credential headers are shown redacted — a PoC is shareable evidence,
    not a credential leak; the operator substitutes their own session.
    Falls back to a GET of the endpoint when the evidence carries no
    usable request detail.
    """
    method = (evidence.method or "GET").upper()
    url = redact_url(evidence.url or endpoint)
    parts = ["curl", "-i", "-s"]
    if method != "GET":
        parts.append("-X")
        parts.append(method)
    body = redact_body(evidence.request_body)
    if body:
        try:
            json.loads(body)
            parts += ["-H", "'Content-Type: application/json'"]
            parts += ["--data", _shq(body)]
        except (ValueError, TypeError):
            parts += ["--data", _shq(body)]
    for k, v in redact_headers(evidence.request_headers).items():
        lk = k.lower()
        if lk in ("content-type", "content-length", "host"):
            continue
        if lk in ("authorization", "cookie") and v:
            parts += ["-H", _shq(f"{k}: {v}")]
    parts.append(_shq(url))
    return " ".join(parts)


def _shq(s: str) -> str:
    return "'" + str(s).replace("'", "'\\''") + "'"
