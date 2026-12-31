"""Phase 4 coordinator + objective workers + validator + alloy."""
from types import SimpleNamespace

from zeroday.coordinator import (Budget, Coordinator, Objective,
                                 WorkerResult, validate_findings)
from zeroday.findings import Evidence, Finding


def _finding(title="SQL injection in q", confidence="confirmed"):
    return Finding(title=title, severity="high", category="injection",
                   endpoint="/search", description="d", remediation="r",
                   evidence=Evidence(method="GET", url="/search", status=200,
                                     response_headers={},
                                     response_body="syntax error"),
                   confidence=confidence, tags=[])


class FakeLLM:
    def __init__(self, name):
        self.enabled = True
        self.model = name
        self.calls = []

    def complete(self, system, user, **kw):
        self.calls.append(user)
        return '{"focus_paths": ["/api/search", "/invented"], "why": "q param"}'

    @staticmethod
    def parse_json(text):
        from zeroday.llm import LLM
        return LLM.parse_json(text)


def test_objective_workers_fresh_context_and_coverage():
    seen = []

    def executor(objective, llm):
        seen.append((objective.module, objective.proven_facts,
                     objective.budget.max_requests))
        if objective.module == "sqli":
            return [_finding()]
        return []

    coord = Coordinator(max_workers=2)
    objs = [Objective(module="sqli", title="prove sqli",
                      surface_paths=("/search",), priority=0.9),
            Objective(module="xss", title="prove xss",
                      surface_paths=("/echo",), priority=0.5)]
    results = coord.run(objs, executor, label="attack")
    assert {r.objective.module for r in results} == {"sqli", "xss"}
    assert all(facts == () or all("confirmed" in f for f in facts)
               for _m, facts, _b in seen)
    assert ("sqli", "/search") in coord.coverage
    assert coord.stats["workers"] == 2
    assert any("SQL injection" in f for f in coord.proven_facts)


def test_failed_worker_retries_fresh_different_path_with_facts():
    attempts = []

    def executor(objective, llm):
        attempts.append((objective.attempt, objective.strategy,
                         objective.proven_facts))
        if objective.attempt == 1:
            return WorkerResult(objective=objective,
                                error="TimeoutError: slow")
        return [_finding("Reflected XSS executed")]

    coord = Coordinator(max_workers=1, max_retries=1)
    coord.proven_facts.append("confirmed: earlier bug at /x")
    results = coord.run([Objective(module="xss", priority=0.9)], executor)
    assert [a[0] for a in attempts] == [1, 2]
    assert attempts[1][1] == "alternate-path"
    assert any("attempt 1 failed" in f for f in attempts[1][2])
    assert any("earlier bug" in f for f in attempts[1][2])
    assert coord.stats["retries"] == 1
    assert results[-1].findings


def test_retry_cap_and_budget_retirement():
    calls = {"n": 0}

    def always_fail(objective, llm):
        calls["n"] += 1
        return WorkerResult(objective=objective, error="boom")

    coord = Coordinator(max_workers=1, max_retries=2)
    coord.run([Objective(module="m")], always_fail)
    assert calls["n"] == 3  # attempt + 2 retries, then retired

    def over_budget(objective, llm):
        return WorkerResult(objective=objective, findings=[],
                            requests_used=9999)

    coord = Coordinator(max_workers=1)
    [r] = coord.run([Objective(module="m",
                               budget=Budget(max_requests=10))],
                    over_budget)
    assert r.retired == "budget"
    assert coord.stats["retired_budget"] == 1


def test_alloy_alternates_and_retry_swaps_model():
    a, b = FakeLLM("model-a"), FakeLLM("model-b")
    used = []

    def executor(objective, llm):
        used.append((objective.module, objective.attempt,
                     getattr(llm, "model", None)))
        if objective.module == "m0" and objective.attempt == 1:
            return WorkerResult(objective=objective, error="boom")
        return []

    coord = Coordinator(max_workers=1, max_retries=1,
                        models=[("primary", a), ("secondary", b)])
    coord.run([Objective(module=f"m{i}", priority=1 - i * 0.1)
               for i in range(4)], executor)
    first_attempts = [u for u in used if u[1] == 1]
    assert [u[2] for u in first_attempts] == \
        ["model-a", "model-b", "model-a", "model-b"]
    retry = [u for u in used if u[1] == 2]
    assert retry and retry[0][2] == "model-b"  # alloy swap on retry
    assert "alloy" in coord.alloy_label()
    assert coord.stats["models_used"] == {"primary": 2, "secondary": 3}


def test_single_model_and_deterministic_unchanged():
    a = FakeLLM("only")
    seen = []
    coord = Coordinator(max_workers=1, models=[("primary", a)])
    coord.run([Objective(module="m1"), Objective(module="m2")],
              lambda o, llm: seen.append(llm.model) or [])
    assert seen == ["only", "only"]
    coord = Coordinator(max_workers=1, models=[])
    coord.run([Objective(module="m")],
              lambda o, llm: seen.append(llm) or [])
    assert seen[-1] is None
    assert "deterministic" in coord.alloy_label()


def test_validator_gate_and_replay_downgrade():
    events = []
    weak = _finding("Redirect to sensitive path `/.env`")
    strong = _finding()
    summary = validate_findings([weak, strong], on_event=events.append)
    assert summary == {"proposed": 2, "confirmed": 1, "leads": 0,
                       "hardening": 1, "downgraded": 1, "replayed": 0}
    assert weak.classification == "hardening"
    assert events[0]["type"] == "validator"

    summary = validate_findings([strong], replay=lambda f: False)
    assert summary["confirmed"] == 0 and summary["downgraded"] == 1
    assert strong.classification == "lead"
    assert "validator:replay-failed" in strong.tags


def test_secondary_model_from_env(monkeypatch):
    monkeypatch.setenv("PENTEST_LLM_SECONDARY_API_KEY", "k2")
    monkeypatch.setenv("PENTEST_LLM_SECONDARY_BASE_URL",
                       "http://127.0.0.1:11434/v1")
    monkeypatch.setenv("PENTEST_LLM_SECONDARY_MODEL", "llama3.1")
    from zeroday.llm import alloy_models, secondary_llm
    sec = secondary_llm()
    assert sec is not None and sec.model == "llama3.1" and sec.enabled
    roster = alloy_models(FakeLLM("primary-model"))
    assert [n for n, _ in roster] == ["primary", "secondary"]


def test_llm_worker_steer_fresh_context_scope_below_model():
    from zeroday.agent import PentestAgent
    agent = PentestAgent.__new__(PentestAgent)
    agent.info = {}
    agent.findings = []
    llm = FakeLLM("steer")
    objective = Objective(module="sqli", title="prove sqli",
                          priority=0.9,
                          proven_facts=("confirmed: x at /y",),
                          model_name="primary")
    surface = [{"method": "GET", "path": "/api/search", "params": ["q"]},
               {"method": "GET", "path": "/api/users", "params": ["id"]},
               {"method": "POST", "path": "/login",
                "params": ["email", "password"]}]
    narrowed = agent._llm_steer(objective, llm, surface)
    paths = [r["path"] for r in narrowed]
    assert "/api/search" in paths and "/login" in paths  # auth row kept
    assert "/invented" not in paths  # model cannot invent surface
    assert "confirmed: x" in llm.calls[0]  # proven facts transferred
    # Low-priority objectives spend no LLM call.
    low = Objective(module="headers", priority=0.3)
    assert agent._llm_steer(low, llm, surface) is None
    assert len(llm.calls) == 1
