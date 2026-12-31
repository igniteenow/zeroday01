"""Event-driven planner (scorecard #12): persistent todo/intent queue,
debounce/quiet replanning, steer/kill, mutation leases, frontier veto.

The simulated finding stream at the bottom is the acceptance test:
confirmed findings landing mid-hunt enqueue intents, the planner
dispatches the follow-ups before termination, and the transcript
shows every replan line.
"""
from __future__ import annotations

import pytest

from zeroday.findings import Evidence, Finding
from zeroday.livefeed import format_markup, format_plain
from zeroday.planner import (Planner, TodoStore, intents_for_event,
                             intents_for_finding)


def _finding(title, category, endpoint, tags=None, confidence="confirmed",
             severity="high"):
    return Finding(
        title=title, severity=severity, category=category,
        endpoint=endpoint, description="d", remediation="r",
        evidence=Evidence(method="GET",
                          url="http://127.0.0.1:1" + endpoint, status=200),
        confidence=confidence, tags=list(tags or []))


def _store(tmp_path):
    return TodoStore(tmp_path / "planner.db")


def _planner(tmp_path, **kw):
    kw.setdefault("debounce_s", 0)
    return Planner(_store(tmp_path), "hunt-test", "http://127.0.0.1:1",
                   **kw)


# ------------------------------------------------------------- lifecycle

def test_todo_lifecycle_pending_running_done(tmp_path):
    store = _store(tmp_path)
    intent, created = store.add_intent(
        "h1", "schema_extract", endpoint="/search", priority=90,
        dedupe_key="schema_extract:/search")
    assert created and intent.state == "pending"
    claimed = store.claim_next("h1", owner="w1")
    assert claimed.id == intent.id and claimed.state == "running"
    assert claimed.attempts == 1 and claimed.lease_owner == "w1"
    done = store.complete(intent.id, "schema proven")
    assert done.state == "done" and done.result == "schema proven"
    assert done.lease_owner is None
    snap = store.snapshot("h1")
    assert snap["counts"]["done"] == 1 and not snap["termination_veto"]
    events = [e["event"] for e in store.events("h1")]
    assert events == ["created", "claimed", "done"]


def test_blocked_failed_retry_and_exhaustion(tmp_path):
    store = _store(tmp_path)
    blocked, _ = store.add_intent("h1", "identity_diff", endpoint="/api")
    store.claim_next("h1")
    out = store.block(blocked.id, "no identities configured")
    assert out.state == "blocked"
    assert out.block_reason == "no identities configured"
    # Blocked never vetoes termination forever; resume requeues it.
    assert not store.termination_veto("h1")
    assert store.resume(blocked.id).state == "pending"
    store.cancel(blocked.id)

    flaky, _ = store.add_intent("h1", "module", endpoint="/x",
                                max_attempts=2)
    store.claim_next("h1")
    assert store.fail(flaky.id, "boom").state == "pending"  # retry left
    store.claim_next("h1")
    assert store.fail(flaky.id, "boom again").state == "failed"
    assert store.snapshot("h1")["counts"]["failed"] == 1


def test_pause_resume_steer_cancel_and_kill_wins(tmp_path):
    store = _store(tmp_path)
    a, _ = store.add_intent("h1", "module", endpoint="/a", priority=10)
    b, _ = store.add_intent("h1", "module", endpoint="/b", priority=20)
    # Steer: reprioritize + annotate + retarget an open intent.
    steered = store.steer(a.id, priority=99, note="operator: this first",
                          endpoint="/a/deep?token=secretvalue")
    assert steered.priority == 99 and steered.endpoint == "/a/deep"
    assert "this first" in steered.steer_note
    claimed = store.claim_next("h1")
    assert claimed.id == a.id  # steered priority wins the queue
    # Pause a running intent releases it; resume requeues.
    assert store.pause(a.id).state == "paused"
    assert store.claim_next("h1").id == b.id
    # Kill a running intent: a late completion cannot resurrect it.
    assert store.cancel(b.id, "operator kill").state == "cancelled"
    assert store.complete(b.id, "late finish") is None
    assert store.get(b.id).state == "cancelled"
    assert store.resume(a.id).state == "pending"
    # Terminal intents cannot be steered.
    assert store.steer(b.id, priority=1) is None


def test_persistence_and_dedupe_across_reopen(tmp_path):
    path = tmp_path / "planner.db"
    store = TodoStore(path)
    intent, _ = store.add_intent(
        "h1", "schema_extract", endpoint="/search",
        dedupe_key="schema_extract:/search")
    store.claim_next("h1")
    store.complete(intent.id, "done before restart")
    store.close()

    reopened = TodoStore(path)  # planner wake-up in a new process
    again, created = reopened.add_intent(
        "h1", "schema_extract", endpoint="/search",
        dedupe_key="schema_extract:/search")
    # Same finding re-observed after completion: no fresh dispatch.
    assert not created and again.id == intent.id
    assert again.state == "done"
    assert reopened.count("h1") == 1
    reopened.close()


def test_payload_and_endpoint_never_store_secrets(tmp_path):
    planner = _planner(tmp_path)
    finding = _finding(
        "Default credentials password=hunter2secret accepted",
        "authentication", "/login?password=hunter2secret",
        tags=["default-credentials"])
    created = planner.observe_finding(finding)
    assert [i.kind for i in created] == ["login_attempt"]
    intent = created[0]
    assert intent.endpoint == "/login"
    assert "hunter2secret" not in str(intent.payload)
    assert "hunter2secret" not in intent.title


# ---------------------------------------------------------------- leases

def test_mutation_lease_serializes_mutations_readonly_proceeds(tmp_path):
    store = _store(tmp_path)
    m1, _ = store.add_intent("h1", "login_attempt", endpoint="/login",
                             priority=90, mutation=True, host="127.0.0.1")
    m2, _ = store.add_intent("h1", "login_attempt", endpoint="/admin",
                             priority=85, mutation=True, host="127.0.0.1")
    ro, _ = store.add_intent("h1", "identity_diff", endpoint="/api",
                             priority=10, host="127.0.0.1")
    assert store.claim_next("h1", owner="w1").id == m1.id
    # Second mutation is lease-blocked; read-only work proceeds past it.
    assert store.claim_next("h1", owner="w2").id == ro.id
    assert store.get(m2.id).state == "pending"
    store.complete(ro.id)
    assert store.claim_next("h1", owner="w2") is None  # only m2, leased
    store.complete(m1.id)  # releases the mutation lease
    assert store.claim_next("h1", owner="w2").id == m2.id


def test_lease_expiry_reclaims_crashed_worker(tmp_path):
    store = _store(tmp_path)
    intent, _ = store.add_intent("h1", "login_attempt", endpoint="/login",
                                 mutation=True, host="127.0.0.1",
                                 max_attempts=2)
    claimed = store.claim_next("h1", owner="dead-worker",
                               lease_ttl_s=10, now=1000.0)
    assert claimed.state == "running"
    # Heartbeat extends; expiry before the new deadline reclaims nothing.
    assert store.heartbeat(intent.id, lease_ttl_s=10, now=1005.0)
    assert store.expire_leases("h1", now=1012.0) == 0
    # Past expiry: back to pending, mutation lease freed.
    assert store.expire_leases("h1", now=1020.0) == 1
    assert store.get(intent.id).state == "pending"
    assert store.snapshot("h1")["mutation_leases"] == []
    # Second crash exhausts attempts -> failed, never wedged running.
    store.claim_next("h1", owner="dead-2", lease_ttl_s=10, now=2000.0)
    assert store.expire_leases("h1", now=2100.0) == 1
    assert store.get(intent.id).state == "failed"


# ------------------------------------------------------- event -> intent

@pytest.mark.parametrize("finding,kinds", [
    (_finding("SQL injection in q", "injection", "/search",
              ["sqli", "error-based"]), ["schema_extract"]),
    (_finding("Blind SQL injection", "injection", "/item",
              ["blind-sqli"]), ["schema_extract"]),
    (_finding("IDOR on user record", "broken access control",
              "/api/users/1", ["idor"]), ["identity_diff"]),
    (_finding("JWT alg confusion", "authentication", "/api/me",
              ["jwt"]), ["identity_diff"]),
    (_finding("Default credentials accepted", "authentication",
              "/login", ["default-credentials"]), ["login_attempt"]),
    (_finding("SQL injection in q", "injection", "/search", ["sqli"],
              confidence="suspected"), []),          # lead: no intent
    (_finding("Schema extracted via SQLi", "injection", "/search",
              ["exploit-escalation"]), []),          # follow-up, no loop
    (_finding("Missing CSP header", "hardening", "/",
              confidence="hardening"), []),
])
def test_event_to_intent_rules(finding, kinds):
    assert [s["kind"] for s in intents_for_finding(finding)] == kinds


def test_new_endpoint_and_session_events():
    specs = intents_for_event({"kind": "new_endpoint",
                               "endpoint": "/api/admin/export?x=1"})
    assert [s["kind"] for s in specs] == ["frontier_expand"]
    assert specs[0]["endpoint"] == "/api/admin/export"
    assert intents_for_event({"kind": "new_endpoint",
                              "endpoint": "/app.js"}) == []
    specs = intents_for_event({"kind": "session_authenticated"})
    assert [s["kind"] for s in specs] == ["identity_diff"]


# --------------------------------------------------- debounce / quiet / caps

def test_debounce_coalesces_burst_into_one_replan(tmp_path):
    now = [100.0]
    planner = Planner(_store(tmp_path), "h1", "http://127.0.0.1:1",
                      debounce_s=5.0, clock=lambda: now[0])
    for path in ("/a", "/b", "/c"):
        planner.observe_finding(_finding(
            "SQL injection", "injection", path, ["sqli"]))
    assert planner.store.count("h1") == 3  # queued immediately, durable
    assert not planner.should_replan(now=now[0] + 1)   # inside debounce
    now[0] += 6
    assert planner.should_replan()                     # quiet elapsed
    planner.begin_replan()
    assert planner.replans == 1                        # one wake-up
    assert not planner.should_replan()                 # nothing new


def test_quiet_mode_suppresses_unchanged_fingerprint_in_flight(tmp_path):
    now = [0.0]
    planner = Planner(_store(tmp_path), "h1", "http://127.0.0.1:1",
                      debounce_s=1.0, clock=lambda: now[0])
    finding = _finding("SQL injection", "injection", "/search", ["sqli"])
    planner.observe_finding(finding)
    now[0] += 2
    assert planner.should_replan()
    planner.begin_replan()
    claimed = planner.claim_next()          # work now in flight
    assert claimed.state == "running"
    planner.begin_replan()                  # fingerprint = running set
    # Same finding re-observed: wake-up requested, fingerprint
    # unchanged, work in flight -> quiet suppression, no replan round.
    planner.observe_finding(finding)
    now[0] += 2
    assert not planner.should_replan()
    assert planner.quiet_suppressed == 1
    # Force (termination gate) always replans.
    assert planner.should_replan(force=True)


def test_caps_and_termination_veto(tmp_path):
    planner = _planner(tmp_path, max_intents=2, max_dispatches=1)
    planner.add_intent("module", endpoint="/a", priority=50)
    planner.add_intent("module", endpoint="/b", priority=50)
    planner.observe_finding(_finding(
        "SQL injection", "injection", "/search", ["sqli"]))
    assert planner.dropped_over_cap == 1     # hard intent cap
    assert planner.termination_veto()        # non-trivial pending
    assert planner.claim_next() is not None
    assert planner.claim_next() is None      # dispatch budget spent

    trivial = _planner(tmp_path / "t")
    trivial.add_intent("module", endpoint="/note", priority=5)
    assert not trivial.termination_veto()    # trivial never holds hunt
    paused = trivial.add_intent("module", endpoint="/later", priority=90)
    trivial.pause_intent(paused.id)
    assert not trivial.termination_veto()    # operator pause, no veto


# ------------------------------------------------------------- livefeed

def test_livefeed_planner_lines():
    line = format_plain({"type": "planner",
                         "text": "🧭 planner replan: dispatch"
                                 " schema_extract intent #1 → /search"})
    assert "planner replan: dispatch schema_extract" in line
    bare = format_plain({"type": "planner", "intent": {
        "kind": "identity_diff", "id": 3, "endpoint": "/api",
        "state": "pending"}})
    assert bare.startswith("🧭 planner replan: identity_diff #3")
    assert "PLANNER" in format_plain(
        {"type": "phase", "key": "planner", "label": "Replan"})
    assert "#64d2ff" in format_markup({"type": "planner", "text": "x"})


# ------------------------------------------------- agent: simulated stream

def _agent(tmp_path, events, **kw):
    from zeroday.agent import PentestAgent
    kw.setdefault("planner_debounce_s", 0)
    return PentestAgent(
        "http://127.0.0.1:1", out_dir=str(tmp_path),
        use_toolchain=False, enable_browser=False,
        enable_smuggling=False, enable_race=False,
        planner_db=str(tmp_path / "planner.db"),
        graph_db=str(tmp_path / "graph.db"),
        ledger_db=str(tmp_path / "ledger.db"),
        knowledge_db=str(tmp_path / "knowledge.db"),
        on_event=events.append, **kw)


def test_simulated_finding_stream_replans_and_dispatches(
        tmp_path, monkeypatch):
    for var in list(__import__("os").environ):
        if var.startswith("ZERODAY_ID_"):
            monkeypatch.delenv(var)
    events: list[dict] = []
    agent = _agent(tmp_path, events)
    agent._frontier_modules = ["sqli", "idor"]
    agent._known_paths = {"/search", "/login", "/api/users/1"}
    agent.info["endpoints"] = ["/search", "/login", "/api/users/1",
                               "/api/admin/export"]

    # Mid-hunt finding stream: each confirmed finding queues its
    # follow-up intent the moment it lands.
    stream = [
        _finding("SQL injection in q", "injection", "/search",
                 ["sqli", "error-based"]),
        _finding("IDOR on user record", "broken access control",
                 "/api/users/1", ["idor"]),
        _finding("Default credentials accepted", "authentication",
                 "/login", ["default-credentials"]),
        _finding("Possible SQL injection", "injection", "/other",
                 ["sqli"], confidence="suspected"),  # lead: no intent
    ]
    agent.findings = list(stream)
    agent._found(stream)
    agent._discover_new_paths()  # late endpoint -> frontier intent
    queued = [(i.kind, i.state) for i in
              agent.planner.store.list_intents(agent.hunt_id)]
    # The lead creates no schema intent, but its endpoint is still new
    # surface: two frontier intents (/other + /api/admin/export),
    # coalesced into one dispatch below.
    assert queued == [("schema_extract", "pending"),
                      ("login_attempt", "pending"),
                      ("identity_diff", "pending"),
                      ("frontier_expand", "pending"),
                      ("frontier_expand", "pending")]
    assert agent.planner.termination_veto()

    # Dispatch through real seams: schema via the exploit escalator,
    # login/frontier via module dispatch (recorded), identity-diff
    # through its real gate (no identities configured -> blocked).
    import zeroday.exploit as exploit
    monkeypatch.setattr(
        exploit, "exploit_findings",
        lambda client, fs, session=None, browser=None: [
            _finding("Schema extracted via SQLi", "injection", "/search",
                     ["exploit-escalation"])])
    module_calls = []

    def fake_run_modules(names, ctx, label="attack"):
        module_calls.append((list(names), label))
        # Emulate the real dispatch resolving its frontier cells.
        for key in list(agent._frontier_cells):
            if key[1] in names:
                agent._frontier_cells[key] = "resolved"
        return []
    monkeypatch.setattr(agent, "_run_modules", fake_run_modules)

    snap = agent.planner_phase(force=True)
    trace = [(t["kind"], t["status"]) for t in snap["trace"]]
    assert trace == [("schema_extract", "done"),
                     ("login_attempt", "done"),
                     ("identity_diff", "blocked"),
                     ("frontier_expand", "done")]
    assert ("default_credentials", "login_harvest") in [
        tuple(n) for n, _ in module_calls]
    assert any(label == "frontier" for _, label in module_calls)
    # Escalation finding joined the hunt; blocked intent is recorded
    # with its reason and does not veto termination.
    assert any("Schema extracted" in f.title for f in agent.findings)
    # Planner-proven schema is tagged so exploit_phase won't re-dump it.
    assert "planner:schema-proven" in stream[0].tags
    assert snap["counts"]["blocked"] == 1
    # schema + login + both frontier intents (coalesced) are done.
    assert snap["counts"]["done"] == 4
    assert not snap["termination_veto"]
    assert agent.info["planner"]["trace"] == snap["trace"]

    # Transcript: every replan step is a livefeed line, in order.
    lines = [format_plain(e) for e in events]
    planner_lines = [ln for ln in lines if "planner replan:" in ln]
    assert any("queued schema_extract" in ln for ln in planner_lines)
    dispatch_lines = [ln for ln in planner_lines
                      if "planner replan: dispatch " in ln]
    assert [ln.split("dispatch ")[1].split(" intent")[0]
            for ln in dispatch_lines] == [
                "schema_extract", "login_attempt", "identity_diff",
                "frontier_expand"]
    assert any("identity_diff intent" in ln and "blocked" in ln
               for ln in planner_lines)

    # No infinite loop: re-observing the same stream + another forced
    # replan dispatches nothing new (dedupe in every state).
    agent._found(stream)
    before = agent.planner.dispatches
    agent.planner_phase(force=True)
    assert agent.planner.dispatches == before


def test_agent_steer_kill_api_and_dispatch_budget(tmp_path, monkeypatch):
    events: list[dict] = []
    agent = _agent(tmp_path, events, max_planner_dispatches=1)
    calls = []
    monkeypatch.setattr(
        agent, "_run_modules",
        lambda names, ctx, label="attack": calls.append(list(names)) or [])

    first = agent.planner_add_intent(
        "module", endpoint="/a", priority=50,
        payload={"modules": ["sqli"]})
    second = agent.planner_add_intent(
        "module", endpoint="/b", priority=50,
        payload={"modules": ["idor"]})
    agent.planner_pause_intent(first.id)
    agent.planner_steer_intent(second.id, priority=99,
                               note="operator: b first")
    snap = agent.planner_phase(force=True)
    # Paused intent untouched; steered intent dispatched; budget=1.
    assert calls == [["idor"]]
    assert snap["counts"]["paused"] == 1
    assert snap["counts"]["done"] == 1

    agent.planner_resume_intent(first.id)
    agent.planner_cancel_intent(first.id, reason="operator kill")
    snap = agent.planner_phase(force=True)
    assert calls == [["idor"]]  # killed intent never dispatched
    assert snap["counts"]["cancelled"] == 1
    lines = [format_plain(e) for e in events]
    assert any("planner replan: killed intent" in ln for ln in lines)
    assert any("planner replan: steered intent" in ln for ln in lines)
