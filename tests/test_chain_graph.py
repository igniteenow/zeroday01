"""Tests for chain composition: tiny proven bugs composed into big attack paths.

Pure reasoning over synthetic findings — no network.
"""

from __future__ import annotations

from zeroday.chain_graph import RULES, compose_chains
from zeroday.findings import Evidence, Finding


def _f(title, tags, confidence="confirmed", category="test"):
    return Finding(title=title, severity="medium", category=category,
                   endpoint="http://t/x", description="d", remediation="r",
                   evidence=Evidence(method="GET", url="http://t/x"),
                   confidence=confidence, tags=tags)


def test_credential_stuffing_chain_composes():
    findings = [
        _f("User enumeration oracle via login response", ["user-enumeration"]),
        _f("Weak password policy allows trivial passwords", ["weak-password"]),
    ]
    out = compose_chains(findings)
    assert len(out) == 1
    c = out[0]
    assert c.category == "chain-composition"
    assert c.severity == "critical"
    assert c.confidence == "suspected"  # composed, not executed: lead
    assert "credential-stuffing-ato" in c.tags
    # Provenance: both parents linked.
    assert sum(1 for t in c.tags if t.startswith("chain:")) == 2


def test_one_suspected_link_keeps_chain_suspected():
    """The no-false-positive gate: a chain is only as strong as its weakest link."""
    findings = [
        _f("User enumeration oracle via login response", ["user-enumeration"]),
        _f("Weak password policy allows trivial passwords", ["weak-password"],
           confidence="suspected"),
    ]
    out = compose_chains(findings)
    assert len(out) == 1
    assert out[0].confidence == "suspected"  # never inflated


def test_missing_link_means_no_chain():
    findings = [_f("User enumeration oracle", ["user-enumeration"])]
    assert compose_chains(findings) == []


def test_unrelated_findings_compose_nothing():
    findings = [
        _f("Verbose error page", ["verbose-errors"]),
        _f("Missing X-Frame-Options", ["security-headers"]),
    ]
    assert compose_chains(findings) == []


def test_jwt_plus_idor_composes_full_read():
    findings = [
        _f("JWT accepts alg=none", ["jwt"]),
        _f("IDOR: user object readable by id", ["idor"]),
    ]
    out = compose_chains(findings)
    assert len(out) == 1
    assert "forged-identity-full-read" in out[0].tags
    assert out[0].severity == "critical"


def test_rule_fires_once_even_with_multiple_matches():
    findings = [
        _f("User enumeration oracle A", ["user-enumeration"]),
        _f("User enumeration oracle B", ["user-enumeration"]),
        _f("Weak password policy", ["weak-password"]),
    ]
    out = compose_chains(findings)
    assert len([c for c in out if "credential-stuffing-ato" in c.tags]) == 1


def test_composed_evidence_is_internal_and_references_parents():
    findings = [
        _f("JWT accepts alg=none", ["jwt"]),
        _f("IDOR: user object readable by id", ["idor"]),
    ]
    out = compose_chains(findings)
    ev = out[0].evidence
    assert ev.method == "INTERNAL"  # pure composition — no new target traffic
    assert "#" in ev.response_body


def test_every_rule_has_provenance_fields():
    for rule in RULES:
        assert rule.needs and rule.severity in ("high", "critical")
        assert rule.impact and rule.remediation
