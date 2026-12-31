"""Brain-layer tests: the human-pentester engine proven on live fixtures.

Each integration test runs HackerBrain against a real ThreadingHTTPServer
fixture with a real bug class and asserts (a) the finding with confirmed
confidence, and (b) the thinking transcript shows the human trail —
curiosity → hypothesis → poke → (chain) → proof.
"""

from __future__ import annotations

import re

import pytest

from brain_lab import SURFACES, serve
from zeroday.brain import (HackerBrain, LessonBook, Mutator, Notebook,
                           _sample_value)
from zeroday.http_client import HttpClient


@pytest.fixture()
def lab(request):
    base, shutdown = serve(request.param)
    yield base
    shutdown()


def run_brain(base: str, surface: list[dict]) -> tuple:
    client = HttpClient(base, rate_limit=0, timeout=5.0)
    brain = HackerBrain(client)
    result = brain.hunt(surface)
    return brain, result


def stages(result) -> list[str]:
    return [line.split("]", 1)[0][1:] for line in result.transcript]


# ------------------------------------------------------------- ShopApp

@pytest.mark.parametrize("lab", ["shop"], indirect=True)
def test_shop_business_logic_confirmed(lab):
    brain, result = run_brain(lab, SURFACES["shop"])
    cats = {f.category for f in result.findings}
    assert "price-manipulation" in cats, result.transcript
    assert "workflow-skip" in cats, result.transcript
    assert "coupon-reuse" in cats, result.transcript
    assert all(f.confidence == "confirmed" for f in result.findings)
    for f in result.findings:
        assert f.evidence.status == 200
    seq = stages(result)
    for stage in ("explore", "hypothesis", "poke", "judgment", "proof"):
        assert stage in seq
    assert "proof" not in seq[:seq.index("hypothesis")]  # proof comes last


@pytest.mark.parametrize("lab", ["shop"], indirect=True)
def test_shop_reflection_is_not_reported_as_price_bug(lab):
    # Judgment: /product reflects price=-50 but never applies credit —
    # skepticism must keep that out of the findings.
    _, result = run_brain(lab, SURFACES["shop"])
    for f in result.findings:
        if f.category == "price-manipulation":
            assert "/order" in f.endpoint
            assert "credit" in (f.evidence.response_body or "").lower()


# ------------------------------------------------------------- RaceApp

@pytest.mark.parametrize("lab", ["race"], indirect=True)
def test_race_condition_confirmed(lab):
    brain, result = run_brain(lab, SURFACES["race"])
    races = [f for f in result.findings if f.category == "race-condition"]
    assert races, result.transcript
    assert races[0].confidence == "confirmed"
    assert "concurrent" in races[0].evidence.response_body
    # The transcript shows the human path: reuse refused → race tried.
    text = "\n".join(result.transcript)
    assert "already used" in text.lower()
    assert "TOCTOU" in text or "concurrent" in text


# ------------------------------------------------------------ ChainApp

@pytest.mark.parametrize("lab", ["chain"], indirect=True)
def test_chain_tiny_plus_tiny_equals_critical(lab):
    brain, result = run_brain(lab, SURFACES["chain"])
    by_cat = {f.category: f for f in result.findings}
    assert "data-read" in by_cat, result.transcript          # the IDOR
    assert "admin-access" in by_cat, result.transcript       # the chain
    assert by_cat["admin-access"].severity == "critical"
    assert "ADMIN PANEL" in (by_cat["admin-access"].evidence.response_body
                             or "")
    # IDOR evidence is the swapped id, not the baseline.
    assert "/api/users/2" in by_cat["data-read"].endpoint
    # The chain is narrated: tiny + tiny = critical.
    text = "\n".join(result.transcript)
    assert "tiny" in text and "critical" in text


@pytest.mark.parametrize("lab", ["chain"], indirect=True)
def test_curiosity_notices_role_leak(lab):
    _, result = run_brain(lab, SURFACES["chain"])
    curiosity = [l for l in result.transcript if l.startswith("[curiosity]")]
    assert any("role" in l.lower() or "email" in l.lower()
               for l in curiosity)


# --------------------------------------------------------------- WafApp

@pytest.mark.parametrize("lab", ["waf"], indirect=True)
def test_waf_bypass_via_mutation_and_learning(lab):
    brain, result = run_brain(lab, SURFACES["waf"])
    sqli = [f for f in result.findings if f.category == "sqli"]
    assert sqli, result.transcript
    assert sqli[0].severity == "critical"
    assert "ZDLAB-DB-VERSION" in (sqli[0].evidence.response_body or "")
    # The mutant that won is recorded as a lesson.
    wins = result.stats["lessons"]
    assert any("waf-bypass" in k and "comment" in str(v)
               for k, v in wins.items())
    # Transcript shows the blocked → mutate → won arc.
    text = "\n".join(result.transcript)
    assert "blocked" in text
    assert "mutate-comment" in text


# --------------------------------------------------------- unit: notebook

def test_notebook_dedupes_and_prioritizes():
    nb = Notebook()
    h1 = nb.open("idor", "/api/users/1", "id")
    h2 = nb.open("idor", "/api/users/1", "id")  # same thread
    assert h1 is h2 and len(nb.entries) == 1
    assert h2.score > 80  # bumped, not cloned
    nb.open("sqli", "/search", "q")
    assert nb.next_open().kind == "sqli"  # higher base priority


# ---------------------------------------------------------- unit: mutator

def test_mutator_families_transform():
    m = Mutator()
    payload = "x' union select version()-- -"
    assert "/**/" in m.mutate(payload, "comment")
    assert "\t" in m.mutate(payload, "tab")
    assert "%2520" in m.mutate(payload, "double-encode")
    assert "%0a" in m.mutate(payload, "newline")
    cased = m.mutate(payload, "case")
    assert cased != payload and cased.lower() == payload.lower()


def test_lessonbook_ranks_by_wins():
    lb = LessonBook()
    lb.record("waf-bypass", "modsec", "comment")
    lb.record("waf-bypass", "modsec", "comment")
    ranked = lb.rank("waf-bypass", "modsec", list(Mutator.FAMILIES))
    assert ranked[0] == "comment"


def test_sample_values_are_param_aware():
    assert _sample_value("price") == "10"
    assert _sample_value("user_id") == "1"
    assert _sample_value("step") == "1"
    assert _sample_value("code") == "SAVE10"


# -------------------------------------------------- unit: verdict honesty

@pytest.mark.parametrize("lab", ["shop"], indirect=True)
def test_verdict_is_never_safe(lab):
    _, result = run_brain(lab, SURFACES["shop"])
    assert result.verdict.startswith("UNKNOWN")
    assert "hardened" in result.verdict
