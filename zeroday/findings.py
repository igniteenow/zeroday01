"""Finding model with severity, confidence, and evidence."""

from __future__ import annotations

import itertools
import json
from dataclasses import dataclass, field
from typing import Any

# Severity ordering for sorting/dedupe.
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Evidence:
    """The request/response pair that proves a finding."""

    method: str
    url: str
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str | None = None
    status: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""

    def body_snippet(self, limit: int = 400) -> str:
        return self.response_body[:limit]

    def as_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.url,
            "request_headers": self.request_headers,
            "request_body": self.request_body,
            "status": self.status,
            "response_headers": self.response_headers,
            "response_body": self.body_snippet(),
            # Hash-addressed evidence (adopted from ARTEX): the SHA-256 of the
            # full response body makes the snapshot tamper-evident — a report
            # written against this evidence can be verified offline.
            "sha256": self.sha256(),
        }

    def sha256(self) -> str:
        """SHA-256 over the canonical request+response snapshot."""
        import hashlib
        canonical = (
            f"{self.method} {self.url}\n{self.request_body or ''}\n"
            f"{self.status}\n{self.response_body}"
        )
        return hashlib.sha256(canonical.encode("utf-8", "replace")).hexdigest()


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

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "endpoint": self.endpoint,
            "confidence": self.confidence,
            "classification": self.classification,
            "description": self.description,
            "remediation": self.remediation,
            "tags": self.tags,
            "poc": self.poc,
            "evidence": self.evidence.as_dict(),
        }


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.id))


def build_poc(evidence: Evidence, endpoint: str) -> str:
    """Render a ready-to-run curl command reproducing a finding.

    This is what makes a finding *provable* rather than asserted: a reviewer (or
    an LLM judge on a benchmark) can paste the command and observe the same
    response. Falls back to a GET of the endpoint when the evidence carries no
    usable request detail.
    """
    method = (evidence.method or "GET").upper()
    url = evidence.url or endpoint
    parts = ["curl", "-i", "-s"]
    if method != "GET":
        parts.append("-X")
        parts.append(method)
    body = evidence.request_body
    if body:
        # Prefer JSON when the body looks like JSON; otherwise form data.
        try:
            json.loads(body)
            parts += ["-H", "'Content-Type: application/json'"]
            parts += ["--data", _shq(body)]
        except (ValueError, TypeError):
            parts += ["--data", _shq(body)]
    for k, v in (evidence.request_headers or {}).items():
        lk = k.lower()
        if lk in ("content-type", "content-length", "host"):
            continue
        if lk in ("authorization", "cookie") and v:
            parts += ["-H", _shq(f"{k}: {v}")]
    parts.append(_shq(url))
    return " ".join(parts)


def _shq(s: str) -> str:
    return "'" + str(s).replace("'", "'\\''") + "'"
