"""Dispatch-dedupe regression tests (demo-hunt speed regression).

Root cause pinned here: a placeholder finding endpoint
``/api/v1/users/<id>`` joined the coverage frontier as concrete
surface; modules appended their own ID segment, minting
``/api/v1/users/<id>/{id}``, then ``/{id}/{id}``… — every round
dispatched all 36 risk modules serially against the new placeholder
chain (demo: 86s/2439req -> 875s/14108req). The contract now:

* placeholder paths and ID variants of a known template never seed
  frontier cells or late-path discovery;
* a module+endpoint+param+actor dispatch already covered is skipped,
  a partially-new surface is narrowed to the uncovered rows;
* frontier cells a module already covered resolve without dispatch;
* a frontier round is ONE parallel dispatch, not one serial
  dispatch per module;
* an errored (stalled) module records no coverage, so its surface
  may still be retried by a later wave.
"""
from __future__ import annotations

import pytest

from zeroday.agent import PentestAgent
from zeroday.attack import AttackModule, _REGISTRY, register
from zeroday.findings import Evidence, Finding


def _agent(tmp_path, **kw) -> PentestAgent:
    return PentestAgent(
        "http://127.0.0.1:1",
        out_dir=str(tmp_path),
        use_toolchain=False,
        enable_browser=False,
        enable_smuggling=False,
        enable_race=False,
        workers=kw.pop("workers", 1),
        auto_skill=False,
        ledger_db=str(tmp_path / "ledger.db"),
        graph_db=str(tmp_path / "graph.db"),
        knowledge_db=str(tmp_path / "knowledge.db"),
        skill_state_dir=str(tmp_path / "skill-state"),
        **kw,
    )


class _Counting(AttackModule):
    name = "zz_dedupe_counting"
    description = "records dispatches"
    category = "test"
    owasp = ["A05"]
    calls: list = []

    def run(self, ctx):
        type(self).calls.append(
            (list(ctx.endpoints),
             [(r.get("path"), tuple(r.get("params") or []))
              for r in ctx.surface]))
        return []


class _Boom(AttackModule):
    name = "zz_dedupe_boom"
    description = "always raises"
    category = "test"
    owasp = ["A05"]
    calls = 0

    def run(self, ctx):
        type(self).calls += 1
        raise RuntimeError("boom")


@pytest.fixture
def counting():
    _Counting.calls = []
    register(_Counting)
    yield _Counting
    _REGISTRY.pop(_Counting.name, None)


@pytest.fixture
def boom():
    _Boom.calls = 0
    register(_Boom)
    yield _Boom
    _REGISTRY.pop(_Boom.name, None)


def _surface(agent, rows):
    agent.info["endpoints"] = [r[0] for r in rows]
    agent.info["surface"] = [
        {"method": "GET", "path": p, "params": list(params)}
        for p, params in rows]


# ------------------------------------------------------------------ #
# Template / placeholder frontier identity
# ------------------------------------------------------------------ #

def test_template_path_collapses_ids_not_versions():
    t = PentestAgent._template_path
    assert t("/api/v1/users/1") == "/api/v1/users/{id}"
    assert t("/api/v1/users/2") == "/api/v1/users/{id}"
    assert t("/api/v1/users/<id>") == "/api/v1/users/{id}"
    assert t("/api/v1/users/{id}/{id}") == "/api/v1/users/{id}/{id}"
    assert t("/api/v2/users/1") != t("/api/v1/users/1")
    assert t("/admin/") == t("/admin")
    assert t("/") == "/"
    assert PentestAgent._is_placeholder_path("/api/v1/users/<id>")
    assert PentestAgent._is_placeholder_path("/x/{id}")
    assert not PentestAgent._is_placeholder_path("/api/v1/users/1")


def test_placeholder_and_id_variant_never_seed_frontier(
        tmp_path, counting):
    agent = _agent(tmp_path)
    added = agent._frontier_seed(
        ["/api/v1/users/1"], [_Counting.name])
    assert added == 1
    # Placeholder + ID variant of the seeded template: no new cells.
    assert agent._frontier_seed(
        ["/api/v1/users/<id>", "/api/v1/users/2",
         "/api/v1/users/<id>/{id}"], [_Counting.name]) == 0
    snap = agent.frontier_snapshot()
    assert snap["cells_total"] == 1
    assert snap["untested"] == 1
    assert snap["dedupe"]["placeholder_paths_ignored"] >= 2


def test_late_discovery_ignores_placeholder_chain(tmp_path, counting):
    agent = _agent(tmp_path)
    _surface(agent, [("/api/v1/users/1", ["id"])])
    agent._frontier_seed(["/api/v1/users/1"], [_Counting.name])
    agent.info["endpoints"] += [
        "/api/v1/users/<id>", "/api/v1/users/<id>/{id}",
        "/api/v1/users/7"]
    agent.findings = [Finding(
        title="IDOR", severity="high", category="access",
        endpoint="http://127.0.0.1:1/api/v1/users/<id>/{id}/{id}",
        description="d", remediation="r",
        evidence=Evidence(method="GET",
                          url="http://127.0.0.1:1/api/v1/users/1",
                          status=200),
        confidence="confirmed")]
    assert agent._discover_new_paths() == []
    assert agent.frontier_snapshot()["untested"] == 1  # only the seed


def test_genuinely_new_late_path_still_vetoes(tmp_path, counting):
    agent = _agent(tmp_path)
    _surface(agent, [("/", [])])
    agent._frontier_seed(["/"], [_Counting.name])
    agent.info["endpoints"].append("/late-admin")
    assert agent._discover_new_paths() == ["/late-admin"]
    assert agent.frontier_snapshot()["untested"] == 2


# ------------------------------------------------------------------ #
# Subset skip / narrowing / param + actor sensitivity
# ------------------------------------------------------------------ #

def test_subset_dispatch_skipped_across_labels(tmp_path, counting):
    agent = _agent(tmp_path)
    _surface(agent, [("/a", ["q"]), ("/b", ["id"]), ("/login", [])])
    agent.run_modules([_Counting.name], label="attack")
    # Pivot-style subset: same module, subset surface, same actor.
    agent.run_modules(
        [_Counting.name],
        surface=[{"method": "GET", "path": "/a", "params": ["q"]}],
        endpoints=["/a"], label="pivot")
    assert len(_Counting.calls) == 1
    assert agent._module_ledger[_Counting.name][
        "skipped_duplicate"] == 1
    assert agent.info["dispatch_dedupe"]["skipped_dispatches"] == 1


def test_partially_new_surface_narrowed_to_uncovered(
        tmp_path, counting):
    agent = _agent(tmp_path)
    _surface(agent, [("/a", ["q"]), ("/login", [])])
    agent.run_modules([_Counting.name], label="attack")
    agent.run_modules(
        [_Counting.name],
        surface=[{"method": "GET", "path": "/a", "params": ["q"]},
                 {"method": "GET", "path": "/new", "params": ["x"]},
                 {"method": "GET", "path": "/login", "params": []}],
        endpoints=["/a", "/new", "/login"], label="frontier")
    assert len(_Counting.calls) == 2
    endpoints, rows = _Counting.calls[1]
    assert "/new" in endpoints and "/a" not in endpoints
    # Auth-context row retained so the module can still log in.
    assert "/login" in endpoints
    assert [p for p, _ in rows] == ["/new", "/login"]
    assert agent.info["dispatch_dedupe"]["narrowed_dispatches"] == 1


def test_new_param_on_covered_path_reruns(tmp_path, counting):
    agent = _agent(tmp_path)
    _surface(agent, [("/a", ["q"])])
    agent.run_modules([_Counting.name], label="attack")
    agent.run_modules(
        [_Counting.name],
        surface=[{"method": "GET", "path": "/a",
                  "params": ["q", "debug"]}],
        endpoints=["/a"], label="pivot")
    assert len(_Counting.calls) == 2


def test_different_actor_reruns(tmp_path, counting):
    agent = _agent(tmp_path)
    _surface(agent, [("/a", ["q"])])
    agent.run_modules([_Counting.name], label="attack")

    class _Session:
        authenticated = True
    agent.session = _Session()
    agent.run_modules([_Counting.name], label="pivot")
    assert len(_Counting.calls) == 2


def test_errored_module_records_no_coverage(tmp_path, boom):
    agent = _agent(tmp_path)
    _surface(agent, [("/a", ["q"])])
    agent.run_modules([_Boom.name], label="attack")
    first = _Boom.calls  # attempt + retry-once
    assert first == 2
    # No coverage recorded: a later wave may retry the surface
    # (the exact-signature backstop only blocks identical repeats,
    # so use a narrowed-but-overlapping surface here).
    agent.run_modules(
        [_Boom.name],
        surface=[{"method": "GET", "path": "/a", "params": ["q"]},
                 {"method": "GET", "path": "/b", "params": []}],
        endpoints=["/a", "/b"], label="pivot")
    assert _Boom.calls > first


# ------------------------------------------------------------------ #
# Frontier resolution by coverage + one parallel dispatch per round
# ------------------------------------------------------------------ #

def test_frontier_cell_resolved_by_prior_coverage(tmp_path, counting):
    agent = _agent(tmp_path)
    _surface(agent, [("/a", ["q"]), ("/b", ["id"])])
    agent.run_modules([_Counting.name], label="attack")
    assert len(_Counting.calls) == 1
    # Frontier seeds late (e.g. module added after wave 1): cells for
    # already-dispatched paths resolve without re-dispatch.
    added = agent._frontier_seed(["/a", "/b"], [_Counting.name])
    assert added == 0
    snap = agent.frontier_phase()
    assert snap["untested"] == 0
    assert snap["rounds"] == 0
    assert len(_Counting.calls) == 1


def test_frontier_round_is_one_dispatch(tmp_path, counting):
    agent = _agent(tmp_path, workers=4)
    _surface(agent, [("/", [])])
    names = []
    for i in range(3):
        cls = type(f"_C{i}", (AttackModule,), {
            "name": f"zz_dedupe_frontier_{i}",
            "description": "x", "category": "test", "owasp": ["A05"],
            "run": lambda self, ctx: []})
        register(cls)
        names.append(cls.name)
    try:
        agent._frontier_seed(["/late"], names)
        calls = []
        orig = agent._run_modules

        def recording(ns, ctx, label="attack"):
            calls.append((list(ns), label))
            return orig(ns, ctx, label=label)
        agent._run_modules = recording
        snap = agent.frontier_phase()
        assert snap["untested"] == 0
        assert calls == [(sorted(names), "frontier")]
    finally:
        for n in names:
            _REGISTRY.pop(n, None)
