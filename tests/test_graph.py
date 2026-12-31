"""Phase 4: lite dual graph (asset + exploration) in SQLite.

Persistence + dedupe, computed coverage, coverage-driven dispatch
ordering, resume skipping already-covered endpoint+module pairs, and
CLI/chat surfaces. Secrets never enter the graph.
"""
import json

from zeroday.findings import Evidence, Finding
from zeroday.graph import (DualGraph, endpoint_paths, filter_ctx_surface,
                           normalize_path, order_modules_untested_first,
                           render_coverage, render_graph,
                           untested_paths_for)
from zeroday.livefeed import format_plain

TARGET = "http://127.0.0.1:5001"


def _seed(graph):
    hunt = graph.start_hunt(TARGET, goal="hunt demo")
    graph.record_surface(
        TARGET,
        endpoints=["/", "/search?q=hello", "/api/users/1"],
        surface=[{"method": "GET", "path": "/search", "params": ["q"]},
                 {"method": "POST", "path": "/login",
                  "params": ["email", "password"]}])
    return hunt


def test_graph_persistence_and_dedupe(tmp_path):
    path = tmp_path / "graph.db"
    with DualGraph(path) as graph:
        hunt = _seed(graph)
        # Same surface again: dedupe, not duplicate nodes.
        graph.record_surface(
            TARGET, endpoints=["/", "/search?q=hello", "/api/users/1"],
            surface=[{"method": "GET", "path": "/search", "params": ["q"]}])
        graph.record_fact("fingerprint: demo", hunt_id=hunt,
                          anchor="host:127.0.0.1",
                          dedupe_key=f"fact:fp:{hunt}")
        graph.record_fact("fingerprint: demo", hunt_id=hunt,
                          anchor="host:127.0.0.1",
                          dedupe_key=f"fact:fp:{hunt}")
        graph.record_intent("attack module sqli", hunt_id=hunt,
                            dedupe_key=f"intent:{hunt}:sqli")
        finding = Finding(
            title="SQL injection (confirmed)", severity="critical",
            category="injection", endpoint=f"{TARGET}/search?q='",
            description="d", remediation="r", confidence="confirmed",
            evidence=Evidence(method="GET", url=f"{TARGET}/search?q='",
                              status=200, response_body="error"))
        finding.classification = "confirmed"
        graph.record_finding(finding, target=TARGET, hunt_id=hunt)
        graph.record_finding(finding, target=TARGET, hunt_id=hunt)
        graph.record_coverage(TARGET, "/search", "sqli", hunt_id=hunt,
                              findings=1)
        graph.record_coverage(TARGET, "/search", "sqli", hunt_id=hunt,
                              findings=1)
        graph.finish_hunt(hunt)
        summary = graph.summary(TARGET)
    assert summary["nodes"]["host"] == 1
    assert summary["nodes"]["service"] == 1
    # /, /search, /api/users/1, POST /login
    assert summary["nodes"]["endpoint"] == 4
    assert summary["nodes"]["param"] == 3       # q, email, password
    assert summary["edges"] >= 7
    assert summary["exploration"]["goal"] == 1
    assert summary["exploration"]["fact"] == 1  # deduped
    assert summary["exploration"]["intent"] == 1
    assert summary["exploration"]["finding"] == 1  # deduped by stable id
    assert summary["exploration"]["coverage"] == 1
    assert summary["hunts"][0]["status"] == "completed"
    assert summary["findings"][0]["anchor"].endswith("GET /search")
    # Reopen: everything persisted.
    with DualGraph(path) as graph:
        again = graph.summary(TARGET)
        assert again["nodes"] == summary["nodes"]
        assert graph.covered_pairs(TARGET) == {("/search", "sqli")}


def test_coverage_computation(tmp_path):
    with DualGraph(tmp_path / "g.db") as graph:
        hunt = _seed(graph)
        modules = ["sqli", "xss"]
        # 4 endpoint paths x 2 modules = 8 cells; test 3.
        graph.record_coverage(TARGET, "/search", "sqli", hunt_id=hunt)
        graph.record_coverage(TARGET, "/search", "xss", hunt_id=hunt)
        graph.record_coverage(TARGET, "/", "sqli", hunt_id=hunt)
        graph.record_coverage(TARGET, "/login", "sqli", hunt_id=hunt,
                              status="stalled")
        cov = graph.coverage(TARGET, modules=modules)
    assert cov["endpoints"] == 4
    assert cov["cells_total"] == 8
    assert cov["cells_tested"] == 3
    assert cov["cells_stalled"] == 1
    assert cov["pct"] == 37.5
    assert cov["per_endpoint"]["/search"]["pct"] == 100.0
    assert cov["per_endpoint"]["/api/users/1"]["pct"] == 0.0
    assert cov["per_module"]["sqli"]["tested_endpoints"] == 2
    assert cov["untested_cells"] == 5
    assert "37.5%" in render_coverage(cov)


def test_dispatch_ordering_and_resume_helpers():
    paths = ["/a", "/b", "/c"]
    covered = {("/a", "sqli"), ("/b", "sqli"), ("/a", "xss")}
    # xss has 2 untested, sqli 1, ssrf 3 -> ssrf, xss, sqli.
    assert order_modules_untested_first(
        ["sqli", "xss", "ssrf"], paths, covered) == ["ssrf", "xss", "sqli"]
    # No prior coverage: plan order unchanged (determinism).
    assert order_modules_untested_first(
        ["sqli", "xss"], paths, set()) == ["sqli", "xss"]
    assert untested_paths_for("sqli", paths, covered) == ["/c"]
    eps, surf = filter_ctx_surface(
        ["/a", "/b", "/c"],
        [{"path": "/a", "params": []}, {"path": "/c", "params": ["q"]}],
        {"/c"})
    assert eps == ["/c"] and [s["path"] for s in surf] == ["/c"]
    assert endpoint_paths(["/a?x=1", "/a"], [{"path": "/b"}]) == ["/a", "/b"]
    assert normalize_path("http://h/api/users/1?token=secret") == \
        "/api/users/1"


def test_secrets_never_enter_graph(tmp_path):
    path = tmp_path / "g.db"
    secret = "session=super-secret-value-123"
    with DualGraph(path) as graph:
        hunt = graph.start_hunt(TARGET)
        graph.record_surface(TARGET, endpoints=[f"/cb?token={secret}"])
        graph.record_fact(f"cookie {secret}", hunt_id=hunt,
                          detail={"cookie": secret, "note": secret})
        finding = Finding(
            title=f"leak {secret}", severity="high", category="x",
            endpoint=f"{TARGET}/cb?token={secret}", description="d",
            remediation="r",
            evidence=Evidence(method="GET", url=f"{TARGET}/cb",
                              request_headers={"Cookie": secret},
                              response_body=secret))
        graph.record_finding(finding, target=TARGET, hunt_id=hunt)
    assert b"super-secret-value-123" not in path.read_bytes()


# ------------------------------------------------------------- agent wiring

class _FakeEngine:
    """Records which modules ran with which ctx endpoints, and puts a
    wire-transcript request on each dispatched endpoint (coverage cells
    are earned by actual requests, not by dispatch alone)."""

    calls = []
    errors = {}
    attempts = {}
    failed_attempts = {}
    agent = None

    def run(self, ctx, names=None, on_module=None, on_module_start=None):
        from types import SimpleNamespace
        for name in names or []:
            _FakeEngine.calls.append((name, list(ctx.endpoints),
                                      [s["path"] for s in ctx.surface]))
            if on_module_start:
                on_module_start(name)
            if _FakeEngine.agent is not None:
                for ep in ctx.endpoints:
                    _FakeEngine.agent.client.transcript.append(
                        SimpleNamespace(url=TARGET + ep))
            if on_module:
                on_module(name, [])
        return []

    def run_module(self, name, ctx):
        return []


def _agent(tmp_path, monkeypatch, resume=False):
    import zeroday.agent as agent_mod
    monkeypatch.setattr(agent_mod, "AttackEngine", _FakeEngine)
    _FakeEngine.calls = []
    agent = agent_mod.PentestAgent(
        TARGET, out_dir=str(tmp_path), use_toolchain=False,
        enable_browser=False, graph_db=str(tmp_path / "graph.db"),
        resume=resume, auto_skill=False,
        # Dispatch-order assertions are serial semantics; parallel
        # dispatch is covered in tests/test_parallel_budget.py.
        workers=1)
    agent.info["endpoints"] = ["/a", "/b"]
    agent.info["surface"] = [{"method": "GET", "path": "/a", "params": ["q"]},
                             {"method": "GET", "path": "/b", "params": []}]
    agent._record_graph_surface()
    _FakeEngine.agent = agent
    return agent


def test_hunt_writes_graph_and_coverage_feed(tmp_path, monkeypatch):
    agent = _agent(tmp_path, monkeypatch)
    events = []
    agent.on_event = events.append
    agent.run_modules(["sqli", "xss"], label="attack")
    cov = agent.graph.coverage(TARGET, modules=["sqli", "xss"])
    assert cov["cells_tested"] == 4       # 2 endpoints x 2 modules
    assert cov["pct"] == 100.0
    feed = [format_plain(e) for e in events]
    assert any("coverage" in line and "%" in line for line in feed)
    summary = agent.graph.summary(TARGET)
    assert summary["exploration"]["goal"] == 1
    assert summary["exploration"]["intent"] == 2
    assert summary["exploration"]["coverage"] == 4


def test_resume_skips_covered_pairs(tmp_path, monkeypatch):
    agent = _agent(tmp_path, monkeypatch, resume=False)
    agent.run_modules(["sqli"], label="attack")
    assert _FakeEngine.calls == [("sqli", ["/a", "/b"], ["/a", "/b"])]

    # Resume: sqli fully covered -> skipped; xss runs on both endpoints.
    resumed = _agent(tmp_path, monkeypatch, resume=True)
    events = []
    resumed.on_event = events.append
    resumed.run_modules(["sqli", "xss"], label="attack")
    assert [c[0] for c in _FakeEngine.calls] == ["xss"]
    assert resumed._module_ledger["sqli"]["skipped_resume"] == 1
    assert any(e.get("state") == "skipped" for e in events)

    # Partial coverage: only the untested endpoint is dispatched.
    partial = _agent(tmp_path, monkeypatch, resume=True)
    partial.graph.record_coverage(TARGET, "/a", "ssrf",
                                  hunt_id=partial.hunt_id)
    partial.run_modules(["ssrf"], label="attack")
    assert _FakeEngine.calls[-1] == ("ssrf", ["/b"], ["/b"])


def test_coverage_driven_dispatch_order_in_agent(tmp_path, monkeypatch):
    agent = _agent(tmp_path, monkeypatch)
    agent.graph.record_coverage(TARGET, "/a", "sqli", hunt_id=agent.hunt_id)
    agent.graph.record_coverage(TARGET, "/b", "sqli", hunt_id=agent.hunt_id)
    agent.run_modules(["sqli", "xss"], label="attack")
    # xss (2 untested) before sqli (0 untested), despite plan order.
    assert [c[0] for c in _FakeEngine.calls] == ["xss", "sqli"]


# ------------------------------------------------------------------ CLI/chat

def test_cli_coverage_and_graph(tmp_path, capsys):
    path = str(tmp_path / "graph.db")
    with DualGraph(path) as graph:
        hunt = _seed(graph)
        graph.record_coverage(TARGET, "/search", "sqli", hunt_id=hunt)
    from zeroday.cli import main
    assert main(["coverage", TARGET, "--graph-db", path]) == 0
    out = capsys.readouterr().out
    assert "Coverage" in out and "%" in out
    assert main(["coverage", TARGET, "--graph-db", path, "--json"]) == 0
    cov = json.loads(capsys.readouterr().out)
    assert cov["cells_tested"] == 1 and cov["endpoints"] == 4
    assert main(["graph", TARGET, "--graph-db", path]) == 0
    out = capsys.readouterr().out
    assert "Dual graph" in out and "asset graph" in out
    assert main(["graph", "--graph-db", path, "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["nodes"]["endpoint"] == 4
    assert "Dual graph" in render_graph(summary)


def test_chat_coverage_graph_resume_intents(tmp_path, monkeypatch):
    path = str(tmp_path / "graph.db")
    monkeypatch.setenv("ZERODAY_GRAPH_DB", path)
    with DualGraph(path) as graph:
        hunt = _seed(graph)
        graph.record_coverage(TARGET, "/search", "sqli", hunt_id=hunt)
    from zeroday.agent_chat import AgentChat, parse_intent
    assert parse_intent("coverage").name == "coverage"
    assert parse_intent("graph").name == "graph"
    resume = parse_intent("resume hunt")
    assert resume.name == "hunt" and resume.args["resume"] is True
    chat = AgentChat(session_dir=False, target=TARGET)
    result = chat.handle("coverage")
    assert result.intent == "coverage" and "Coverage" in result.text
    assert "%" in result.text
    result = chat.handle("graph")
    assert result.intent == "graph" and "Dual graph" in result.text
