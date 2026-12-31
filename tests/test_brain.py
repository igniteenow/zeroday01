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
    brain = HackerBrain(client, allow_state_changing=True)  # local lab opt-in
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
    assert _sample_value("code") == "ZDPROBE"  # generated probe, not a fixture code


# -------------------------------------------------- unit: verdict honesty

@pytest.mark.parametrize("lab", ["shop"], indirect=True)
def test_verdict_is_never_safe(lab):
    _, result = run_brain(lab, SURFACES["shop"])
    assert result.verdict.startswith("UNKNOWN")
    assert "hardened" in result.verdict


# =======================================================================
# Phase-1 brain-core fixes: curiosity→hypotheses, surface feed,
# de-fixturing, tight markers, validation gate, persisted lessons,
# LLM suggestions (fail-closed), honest counts, approval-gated race.
# =======================================================================

import json as _json
import pathlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from zeroday.brain import Observation, Poke, _normalize_surface
from zeroday.governor import NoiseGovernor
from zeroday.knowledge import KnowledgeStore


def serve_handler(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return (f"http://127.0.0.1:{server.server_address[1]}",
            lambda: (server.shutdown(), server.server_close()))


class _StubClient:
    base_url = "http://lab.local"
    transcript: list = []


# ------------------------------------------------ curiosity baseline diff

def test_curiosity_baseline_diff_status_length_timing():
    brain = HackerBrain(_StubClient(), allow_state_changing=True)
    entry = {"path": "/api/items/1", "method": "GET", "params": [],
             "fields": {}}
    for i in range(3):
        brain._observations.append(Observation(
            url=f"http://lab.local/api/items/{i + 1}", status=403,
            length=20, elapsed_ms=10, body="forbidden"))
    odd_obs = Observation(url="http://lab.local/api/items/9", status=200,
                          length=900, elapsed_ms=2000, body="x" * 900)
    brain._observations.append(odd_obs)
    kinds = {o.kind for o in brain._curious(odd_obs, entry)}
    assert {"status-flip", "length-delta", "timing-delta"} <= kinds


def test_curiosity_oddities_feed_hypotheses():
    # Reflection oddity on a param with no name signal must still open
    # an injection thread (oddities are not discarded).
    brain = HackerBrain(_StubClient(), allow_state_changing=True)
    entry = {"path": "/lookup", "method": "GET", "params": ["ref"],
             "fields": {"ref": "zdprobe"}}
    obs = Observation(url="http://lab.local/lookup?ref=zdprobe",
                      status=200, length=30, elapsed_ms=5,
                      body="result for zdprobe")
    brain._observations.append(obs)
    oddities = brain._curious(obs, entry)
    brain._hypothesize_from(entry, obs, oddities)
    kinds = {(h.kind, h.endpoint, h.param)
             for h in brain.notebook.entries}
    assert ("injection", "/lookup", "ref") in kinds


# ------------------------------------------------------- surface feed

def test_surface_normalization_forms_and_dicts():
    entries = _normalize_surface({
        "endpoints": [{"url": "/api/users/1?verbose=1", "method": "GET"},
                      {"path": "/order", "method": "POST",
                       "params": {"price": "10", "item": "x"}}],
        "forms": [{"action": "/coupon/redeem", "method": "post",
                   "fields": [{"name": "code", "value": ""},
                              {"name": "qty", "value": "1"}]}],
    })
    by_path = {(e["method"], e["path"]): e for e in entries}
    assert by_path[("GET", "/api/users/1")]["params"] == ["verbose"]
    assert by_path[("POST", "/order")]["fields"]["price"] == "10"
    form = by_path[("POST", "/coupon/redeem")]
    assert form["params"] == ["code", "qty"]


@pytest.mark.parametrize("lab", ["shop"], indirect=True)
def test_post_endpoints_are_walked_and_forms_feed_hypotheses(lab):
    surface = [{"path": "/", "method": "GET"},
               {"form": {"action": "/coupon/redeem", "method": "POST",
                         "fields": [{"name": "code", "value": ""}]}}]
    brain, result = run_brain(lab, surface)
    text = "\n".join(result.transcript)
    assert "POST" in text and "/coupon/redeem → 200" in text
    assert "coupon-reuse" in {f.category for f in result.findings}


def test_discovery_from_html_js_and_advertised_code():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/":
                body = ('<html><a href="/api/users/1">u</a>'
                        '<form action="/redeem" method="post">'
                        '<input name="code"></form>'
                        '<script>fetch("/api/orders?ref=5");'
                        'const promo = "coupon code: WELCOME25";'
                        '</script></html>')
            elif path == "/api/users/1":
                body = _json.dumps({"id": 1, "email": "a@lab.local"})
            else:
                body = "ok"
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            body = b"ALREADY USED"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    base, shutdown = serve_handler(Handler)
    try:
        brain, result = run_brain(base, [{"path": "/", "method": "GET"}])
    finally:
        shutdown()
    paths = {e["path"] for e in brain._surface}
    assert {"/api/users/1", "/redeem", "/api/orders"} <= paths
    assert "WELCOME25" in result.stats["discovered_codes"]
    assert any(h.kind == "coupon-abuse" for h in brain.notebook.entries)


# --------------------------------------------------------- de-fixturing

def test_no_fixture_constants_in_brain_source():
    src = pathlib.Path(__file__).resolve().parent.parent \
        .joinpath("zeroday", "brain.py").read_text()
    assert "SAVE10" not in src
    assert "credit applied" not in src.lower()
    assert '"/admin"' not in src and "'/admin'" not in src


@pytest.mark.parametrize("lab", ["chain"], indirect=True)
def test_flow_uses_discovered_paths_not_constants(lab):
    # Surface without any privileged path named: discovery from the
    # root body must supply register/login/privileged paths.
    brain, result = run_brain(lab, [{"path": "/", "method": "GET"},
                                    {"path": "/api/users/1",
                                     "method": "GET"}])
    assert "admin-access" in {f.category for f in result.findings}, \
        result.transcript


# -------------------------------------------------------- tight markers

def test_idor_requires_foreign_identity_not_just_json():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = b'{"ok": true}'  # brace + 200, no identity data
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    base, shutdown = serve_handler(Handler)
    try:
        _, result = run_brain(base, [{"path": "/api/users/1",
                                      "method": "GET"}])
    finally:
        shutdown()
    assert not [f for f in result.findings
                if f.category == "data-read"
                and f.confidence == "confirmed"]


def test_idor_own_record_echo_is_not_proof():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            # Server ignores the id and always returns our own record.
            body = _json.dumps({"id": 1, "email": "me@lab.local"}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    base, shutdown = serve_handler(Handler)
    try:
        _, result = run_brain(base, [{"path": "/api/users/1",
                                      "method": "GET"}])
    finally:
        shutdown()
    assert not [f for f in result.findings
                if f.confidence == "confirmed"]


def test_sqli_version_furniture_is_not_proof():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            q = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
            if "'" in q and "union" not in q.lower():
                body, status = "sqlite3.OperationalError: syntax error", 500
            else:
                # Version number in page furniture, payload or not.
                body, status = f"results for {q} — app v1.2.3", 200
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    base, shutdown = serve_handler(Handler)
    try:
        _, result = run_brain(base, [{"path": "/search", "method": "GET",
                                      "params": ["q"]}])
    finally:
        shutdown()
    assert not [f for f in result.findings
                if f.confidence == "confirmed"], result.transcript


# ------------------------------------------- gate + honest counts

@pytest.mark.parametrize("lab", ["waf"], indirect=True)
def test_error_probe_escalates_without_inflating_counts(lab):
    _, result = run_brain(lab, SURFACES["waf"])
    assert result.stats["confirmed_findings"] == 1
    assert result.stats["hypotheses"].get("escalated", 0) >= 1
    assert "1 confirmed finding(s)" in result.verdict
    for f in result.findings:
        assert f.classification == "confirmed"
        assert "gate:confirmed" in f.tags


def test_validation_gate_downgrades_unproven_claim():
    brain = HackerBrain(_StubClient(), allow_state_changing=True)
    h = brain._open("injection", "/x", "q", "GET", note="test")
    poke = Poke(technique="mystery", method="GET",
                url="http://lab.local/x", impact="mystery",
                severity="critical")
    obs = Observation(url="http://lab.local/x", status=200, length=4,
                      elapsed_ms=1, body="okay")
    outcome = brain._confirm(h, poke, obs, proof="claimed, not proven")
    assert outcome == "open"
    assert h.state != "confirmed"
    assert brain.findings[0].confidence == "suspected"
    assert brain.findings[0].classification == "lead"


# ------------------------------------------------- lessons persistence

@pytest.mark.parametrize("lab", ["waf"], indirect=True)
def test_lessons_persist_via_knowledge_store(lab, tmp_path):
    store = KnowledgeStore(str(tmp_path / "knowledge.db"))
    client = HttpClient(lab, rate_limit=0, timeout=5.0)
    brain = HackerBrain(client, knowledge=store,
                        allow_state_changing=True)
    result = brain.hunt(SURFACES["waf"])
    assert any(f.category == "sqli" for f in result.findings)
    # A fresh brain on the same store starts warm.
    brain2 = HackerBrain(HttpClient(lab, rate_limit=0, timeout=5.0),
                         knowledge=store, allow_state_changing=True)
    assert brain2.lessons.loaded >= 1
    ranked = brain2.lessons.rank("waf-bypass", "", list(Mutator.FAMILIES))
    assert ranked[0] == "comment"
    store.close()


def test_lessonbook_in_memory_fallback_on_store_failure():
    class BrokenStore:
        def recall_lessons(self, **kw):
            raise RuntimeError("db gone")

        def record_lesson(self, **kw):
            raise RuntimeError("db gone")

    lb = LessonBook(BrokenStore(), host="lab.local")
    lb.record("waf-bypass", "ctx", "comment")  # must not raise
    assert lb.rank("waf-bypass", "ctx", list(Mutator.FAMILIES))[0] \
        == "comment"


# ------------------------------------------------------------------ LLM

class _FakeLLM:
    enabled = True

    def __init__(self, text):
        self.text = text
        self.prompts = []

    def complete(self, system, user, max_tokens=800):
        self.prompts.append(user)
        return self.text


@pytest.mark.parametrize("lab", ["waf"], indirect=True)
def test_llm_suggestions_validated_against_surface(lab):
    llm = _FakeLLM(_json.dumps([
        {"kind": "sqli", "endpoint": "/search", "param": "q",
         "payload": "x' UNION SELECT version()-- -",
         "rationale": "search looks injectable"},
        {"kind": "sqli", "endpoint": "/etc/passwd", "param": "q",
         "payload": "x", "rationale": "off-surface: must be rejected"},
        {"kind": "rce", "endpoint": "/search", "param": "q",
         "payload": "id", "rationale": "unknown kind: rejected"},
    ]))
    client = HttpClient(lab, rate_limit=0, timeout=5.0)
    brain = HackerBrain(client, llm=llm, allow_state_changing=True)
    result = brain.hunt(SURFACES["waf"])
    text = "\n".join(result.transcript)
    assert "1 suggestion(s) accepted" in text
    assert "2 rejected" in text
    assert not any(h.endpoint == "/etc/passwd"
                   for h in brain.notebook.entries)
    # The accepted suggestion still had to prove itself differentially.
    assert any(f.category == "sqli" and f.confidence == "confirmed"
               for f in result.findings)


@pytest.mark.parametrize("lab", ["waf"], indirect=True)
def test_llm_failure_is_fail_closed(lab):
    class BoomLLM:
        enabled = True

        def complete(self, *a, **kw):
            raise RuntimeError("provider down")

    client = HttpClient(lab, rate_limit=0, timeout=5.0)
    brain = HackerBrain(client, llm=BoomLLM(),
                        allow_state_changing=True)
    result = brain.hunt(SURFACES["waf"])
    assert "fail-closed" in "\n".join(result.transcript)
    assert any(f.category == "sqli" for f in result.findings)


# ------------------------------------------------- approval + governor

@pytest.mark.parametrize("lab", ["race"], indirect=True)
def test_race_default_denied_without_approval(lab):
    client = HttpClient(lab, rate_limit=0, timeout=5.0)
    brain = HackerBrain(client)  # no opt-in, no callback: deny
    result = brain.hunt(SURFACES["race"])
    assert not [f for f in result.findings
                if f.confidence == "confirmed"]
    assert result.stats["hypotheses"].get("blocked", 0) >= 1
    assert "not approved" in "\n".join(result.transcript)


@pytest.mark.parametrize("lab", ["race"], indirect=True)
def test_approval_callback_can_deny_state_changing(lab):
    seen = []

    def deny(action):
        seen.append(action)
        return False

    client = HttpClient(lab, rate_limit=0, timeout=5.0)
    brain = HackerBrain(client, approval=deny,
                        allow_state_changing=True)  # callback wins
    result = brain.hunt(SURFACES["race"])
    assert seen and all(a["state_changing"] for a in seen)
    assert not [f for f in result.findings
                if f.confidence == "confirmed"]


@pytest.mark.parametrize("lab", ["race"], indirect=True)
def test_race_respects_governor(lab):
    governor = NoiseGovernor(1000.0)  # fast, but must be consulted
    client = HttpClient(lab, rate_limit=0.001, timeout=5.0,
                        governor=governor)
    brain = HackerBrain(client, allow_state_changing=True)
    result = brain.hunt(SURFACES["race"])
    assert any(f.category == "race-condition" for f in result.findings)
    # Explore + reuse + 6 race clones all passed the governor gate.
    assert governor.stats["acquired"] >= 6
    assert client.governor is governor


# ------------------------------------------------------------- goals

def test_goals_steer_hypothesis_priority():
    money = HackerBrain(_StubClient(), goals=("money",),
                        allow_state_changing=True)
    money._open("mass-assignment", "/register", "role", "POST", note="")
    money._open("price-tamper", "/order", "price", "GET", note="")
    assert money.notebook.next_open().kind == "price-tamper"
    admin = HackerBrain(_StubClient(), goals=("admin",),
                        allow_state_changing=True)
    admin._open("price-tamper", "/order", "price", "GET", note="")
    admin._open("mass-assignment", "/register", "role", "POST", note="")
    assert admin.notebook.next_open().kind == "mass-assignment"


# -------------------------------------------------------------- benign

def test_benign_app_zero_confirmed():
    import os
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..",
                                    "demo"))
    from benign_app import Handler as BenignHandler
    base, shutdown = serve_handler(BenignHandler)
    try:
        brain, result = run_brain(base, [{"path": "/", "method": "GET"}])
    finally:
        shutdown()
    confirmed = [f for f in result.findings
                 if f.confidence == "confirmed"]
    assert confirmed == [], result.transcript
    assert result.stats["confirmed_findings"] == 0
