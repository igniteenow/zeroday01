"""Hermes report quality + autonomous decider + Ahmi photo fixes.

Covers: Hermes final-report structure (chat + evidence), real session
stats, versioned skill self-improvement with next-hunt lesson reuse,
snapshot finding delta, vague-order decisions (scope/recon/hypotheses),
blocker/stuck pivots, idle choice, why-explanations, kitty CSI-u input
leak, external-toolchain hard caps/heartbeat/abandon, and specialist
narration sequencing. No network: fake agents + local sleep processes.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import time

import pytest

from zeroday import decider
from zeroday.hermes_report import (SessionStats, build_hermes_report,
                                   choose_blocker, stats_line_from_info)

NOW = 1767225600.0  # 2026-01-01


def _rows():
    return [
        {"severity": "high", "title": "SQL injection in login",
         "endpoint": "/login", "confidence": "confirmed",
         "classification": "confirmed", "stable_id": "ZD-aaa111",
         "category": "sqli", "first_seen_at": NOW - 86400 * 10,
         "evidence": {"method": "GET", "url": "https://x/login?id=1'",
                      "status": 500, "sha256": "abcdef0123456789"},
         "evidence_quote": "SQL syntax error", "quote_verified": True},
        {"severity": "medium", "title": "Possible IDOR on orders",
         "endpoint": "/api/orders/2", "confidence": "suspected",
         "classification": "lead", "stable_id": "ZD-bbb222",
         "category": "idor"},
        {"severity": "low", "title": "Missing CSP header",
         "endpoint": "/", "confidence": "hardening",
         "classification": "hardening", "stable_id": "ZD-ccc333"},
    ]


# ---------------------------------------------------------------- Hermes
def test_hermes_structure_first_session():
    rep = build_hermes_report(
        kind="Hunt", target="https://example.com", findings=_rows(),
        actions=["ran the full hunt pipeline"],
        delta={"has_prior": False},
        evidence_path="/tmp/ev.hermes.md",
        stats_line="Session: read 3 skills · ran 38 commands · task 2m 00s",
        self_improvement_line="Self-improvement review: Skill "
                              "'sqli-error-based' patched "
                              "(references/example-com-hunt.md)",
        now=NOW)
    t = rep["text"]
    assert t.startswith("Hunt done. Here's the state, tight and "
                        "evidence-backed.")
    for section in ("WHAT I DID", "CONFIRMED (live, right now)",
                    "NEW SINCE LAST SESSION", "THE ONE BLOCKER"):
        assert section in t
    assert "1. [HIGH] SQL injection in login" in t
    assert "ZD-aaa111" in t and "10d ago" in t
    assert "evidence:" in t and "SQL syntax error" in t
    # leads/hardening aggregated, never listed as findings
    assert "1 unverified lead(s)" in t
    assert "1 hardening observation(s)" in t
    assert "Possible IDOR" not in t.split("THE ONE BLOCKER")[0] \
        or "Leads/hardening" in t
    assert "first session" in t.lower() and "no delta" in t.lower()
    assert "Exact question:" in t and "What's needed:" in t
    assert "/tmp/ev.hermes.md" in t
    assert "One ask: (a)" in t and "(b)" in t
    assert t.count("One ask:") == 1
    assert "Self-improvement review: Skill 'sqli-error-based' patched" in t
    assert "Session: read 3 skills" in t
    assert rep["counts"] == {"confirmed": 1, "leads": 1, "hardening": 1}
    # evidence version numbers every confirmed finding too
    assert "1. [HIGH]" in rep["evidence_text"]


def test_hermes_no_confirmed_no_claim():
    rep = build_hermes_report(findings=_rows()[1:], now=NOW)
    assert "None confirmed — no proof, no claim" in rep["text"]
    assert rep["counts"]["confirmed"] == 0


def test_blocker_is_highest_value_lead_with_needed():
    blocker = choose_blocker(_rows(), {})
    assert "IDOR" in blocker["lead"] or "orders" in blocker["lead"]
    assert blocker["question"] and blocker["needed"]


def test_session_stats_real_counters_only():
    st = SessionStats()
    st.begin_task()
    st.record_tool("write_file", {"path": "a.py"}, {"path": "a.py"})
    st.record_tool("write_file", {"path": "a.py"}, {"path": "a.py"})
    st.record_tool("read_file", {"path": "b.py"}, {"path": "b.py"})
    st.record_tool("load_skill", {"name": "jwt-attacks"},
                   {"name": "jwt-attacks"})
    st.record_tool("run_command", {}, {"exit": 1})       # ran, failed
    st.record_tool("run_command", {}, {"blocked": True})  # never ran
    st.record_tool("web_research", {"query": "cve"}, {"ok": True})
    line = st.line(elapsed_s=65)
    assert "edited 1 file" in line and "read 1 file" in line
    assert "read 1 skill" in line and "ran 1 command" in line
    assert "searched web 1 time" in line
    assert "requests" not in line          # unknown = omitted
    st.record_hunt_info({"requests_made": 120,
                         "skills_used": [{"name": "sqli-error-based"}]},
                        agent_key="a1")
    st.record_hunt_info({"requests_made": 120}, agent_key="a1")
    assert st.requests == 120              # no double-count on reuse
    assert "120 requests" in st.line(elapsed_s=65)


def test_stats_line_from_info_omits_unknown():
    assert stats_line_from_info({}) == ""
    line = stats_line_from_info({"requests_made": 5, "duration_s": 30})
    assert "5 requests" in line and "skill" not in line


def test_snapshot_finding_delta(tmp_path):
    from zeroday.snapshots import (diff_snapshot, make_artifact,
                                   record_snapshot)
    store = str(tmp_path / "snaps.json")
    old = [make_artifact("surface", "endpoints", endpoints=["/a"],
                         finding_ids=["ZD-1", "ZD-2"])]
    record_snapshot("https://example.com", old, store_path=store)
    new = [make_artifact("surface", "endpoints",
                         endpoints=["/a", "/b"],
                         finding_ids=["ZD-2", "ZD-3"])]
    d = diff_snapshot("https://example.com", new, store_path=store)
    assert d["has_prior"] is True
    assert d["new_findings"] == ["ZD-3"]
    assert d["removed_findings"] == ["ZD-1"]
    assert "/b" in d["new_endpoints"]
    # absence of capture is not proof of disappearance
    bare = [make_artifact("config", "x", content="{}")]
    d2 = diff_snapshot("https://example.com", bare, store_path=store)
    assert d2["removed_findings"] == [] and d2["removed_endpoints"] == []
    # first visit: has_prior False
    d3 = diff_snapshot("https://other.example", new, store_path=store)
    assert d3["has_prior"] is False


def test_skill_patch_versioned_builtin_untouched(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    from zeroday import skills as sk
    builtin = os.path.join(os.path.dirname(sk.__file__), "skills",
                           "jwt-attacks.md")
    before = open(builtin).read()
    out = sk.patch_skill_with_case_study(
        "jwt-attacks", case_title="example.com hunt 2026-01-01",
        lessons=["confirmed: alg=none accepted on /api/me"],
        target="https://example.com")
    assert out["line"].startswith(
        "Self-improvement review: Skill 'jwt-attacks' patched "
        "(references/")
    assert os.path.isfile(out["skill_path"])
    assert os.path.isfile(out["case_path"])
    assert open(builtin).read() == before          # builtin untouched
    hist = open(os.path.join(os.path.dirname(out["skill_path"]),
                             "history.jsonl")).read().strip().splitlines()
    assert len(hist) == 1
    out2 = sk.patch_skill_with_case_study(
        "jwt-attacks", case_title="example.com hunt 2026-01-02",
        lessons=["confirmed: kid injection via jku"],
        target="https://example.com")
    assert out2["version"] != out["version"]       # version bumped
    hist = open(os.path.join(os.path.dirname(out["skill_path"]),
                             "history.jsonl")).read().strip().splitlines()
    assert len(hist) == 2                          # append-only
    # recalled lesson is available for visible reuse next hunt
    lib = sk.SkillLibrary()
    lib.reload()
    skill = lib.get("jwt-attacks")
    assert skill is not None
    lesson = sk.recalled_case_lesson(skill)
    assert lesson and "confirmed:" in lesson


# ---------------------------------------------------------------- decider
def test_decide_scope_vague_never_widens():
    scope, d = decider.decide_scope("hunt microsoft.com",
                                    "https://microsoft.com")
    assert scope["include_subdomains"] is False
    assert "exact host" in d.narration()
    assert "skipping" in d.narration() and "confidence" in d.narration()
    pinned = {"hosts": ["microsoft.com"], "include_subdomains": True,
              "excluded": []}
    scope2, d2 = decider.decide_scope("hunt microsoft.com",
                                      "https://microsoft.com", pinned)
    assert scope2["include_subdomains"] is True    # explicit wins


def test_decide_recon_order_and_hypotheses_ev():
    d = decider.decide_recon_order({})
    assert d.action == "fingerprint" and d.specialist == "recon"
    assert "Deciding:" in d.narration() and "EV" in d.narration()
    hyps = decider.decide_hypotheses(
        {"tech": ["php"], "params": ["id"], "endpoints": ["/login"]})
    assert hyps and all(h.expected_value > 0 for h in hyps)
    evs = [h.expected_value for h in hyps]
    assert evs == sorted(evs, reverse=True)


def test_decide_next_blocker_pivot_and_stop():
    blocker = {"lead": "IDOR needs second account", "human_only": True,
               "needed_short": "a second account", "kind": "lead"}
    d = decider.decide_next({"blocker": blocker, "findings": _rows(),
                             "observations": {"endpoints": ["/x"]}})
    assert d.action != "stop"          # pivots itself, no menu
    assert "Deciding:" in d.narration()
    d_stop = decider.decide_next({"blocker": blocker,
                                  "user_said_stop": True})
    assert d_stop.action in ("stop", "report", "stop_report") \
        or "stop" in d_stop.label.lower()
    assert decider.user_said_stop("hunt x then stop")
    assert not decider.user_said_stop("hunt x")


def test_decide_next_stuck_surface_pivots():
    d = decider.decide_next({"stuck_waves": 3, "findings": [],
                             "observations": {"endpoints": ["/a"]},
                             "tried": ["attack"]})
    assert d.action != "attack" or "pivot" in d.narration().lower() \
        or "frontier" in d.narration().lower() \
        or "fresh" in d.narration().lower()


def test_decide_idle_never_invents_target():
    assert "idle" in decider.decide_idle_next([], {}).label.lower()
    now = time.time()
    jobs = [{"target": "https://a.example", "next_run": now - 3600},
            {"target": "https://b.example", "next_run": now - 60}]
    d = decider.decide_idle_next(
        jobs, {"https://b.example": 40}, now=now)
    assert "example" in d.narration()


def test_explain_decisions_from_log():
    _, d = decider.decide_scope("hunt x.com", "https://x.com")
    text = decider.explain_decisions([d.as_dict()],
                                     question="why did you do that")
    assert "exact host" in text


def test_decide_abandon_tool():
    d = decider.decide_abandon_tool("nuclei", 120, 120)
    assert "abandoning nuclei" in d.narration()
    assert "UNKNOWN" in d.narration()


# ------------------------------------------------- vague order, end to end
class _FakeFinding:
    severity, title, endpoint = "high", "SQLi in login", "/login"
    confidence, classification = "confirmed", "confirmed"
    stable_id, category = "ZD-fake01", "sqli"


class _FakeAgent:
    def __init__(self, target, **kw):
        self.target, self.out_dir = target, kw.get("out_dir", ".")
        self.source_dir = kw.get("source_dir")
        self.info = {"requests_made": 42,
                     "skills_used": [{"name": "sqli-error-based"}]}
        self.findings = []

    def run(self):
        self.findings = [_FakeFinding()]
        return {"findings": self.findings, "paths": {}}


class _FakeExecutor:
    def __init__(self, agent):
        self.agent = agent

    def call(self, name, args):
        return json.dumps({"ok": True, "tool": name,
                           "endpoints": ["/login"], "surface": []})


def test_vague_order_decides_acts_reports_no_questions(tmp_path,
                                                         monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("ZERODAY_SNAPSHOT_STORE", str(tmp_path / "snaps"))
    from zeroday.agent_chat import AgentChat
    ctl = AgentChat(session_dir=False,
                    agent_factory=lambda t, **k: _FakeAgent(t, **k),
                    executor_factory=_FakeExecutor,
                    out_dir=str(tmp_path / "out"))
    events = []
    r = ctl.handle("hunt example.com", on_event=events.append)
    assert r.ok
    assert "Hunt done. Here's the state" in r.text
    assert "CONFIRMED (live, right now)" in r.text
    assert "THE ONE BLOCKER" in r.text and "One ask: (a)" in r.text
    assert "Self-improvement review: Skill" in r.text
    assert "42 requests" in r.text
    narr = "\n".join(str(e.get("text") or "") for e in events)
    assert "Deciding:" in (narr + r.text)      # decisions visible
    assert "exact host" in (narr + r.text)     # scope decided itself
    # second run: lesson/case-study visibly reused + delta vs last time
    r2 = ctl.handle("hunt example.com", on_event=events.append)
    assert r2.ok and "Hunt done" in r2.text
    assert "first session" not in r2.text.lower()
    why = ctl.handle("why did you do that")
    assert "exact host" in why.text or "Deciding" in why.text \
        or "decision" in why.text.lower()


# ------------------------------------------------------- photo fix 1: CSI-u
def test_kitty_csi_u_strip_and_code_preserved():
    from zeroday.chat import strip_mouse_sequences as f
    assert f("[107;;107u[100;;100u") == ""
    assert f("[97u") == "" and f("[?25l") == "" and f("[>4;1m") == ""
    assert f("x = a[0]  # arr[A]") == "x = a[0]  # arr[A]"
    assert f("arr[0] = [1;2]") == "arr[0] = [1;2]"
    assert f("[<div>") == "[<div>"


def test_kitty_leak_char_by_char_during_hunt():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        app._chat_llm = type("B", (), {"enabled": False})()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            app._busy = True
            app.state = "hunting"
            box.focus()
            for ch in "[107;;107u[100;;100u":
                await pilot.press(ch)
            await pilot.pause(0.6)
            assert box.text == "", repr(box.text)
            # normal typing preserved, incl. bracket/semicolon code
            for ch in "hunt x [1;2]":
                await pilot.press(ch)
            await pilot.pause(0.6)
            assert box.text == "hunt x [1;2]", repr(box.text)
            app._busy = False
    asyncio.run(go())


# ------------------------------------------------- photo fix 2: toolchain
def test_toolchain_hard_cap_heartbeat_abandon():
    from zeroday.toolchain import _run
    events = []
    started = time.monotonic()
    code, _out, meta = _run(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        timeout=1.2, tool="nuclei", on_event=events.append,
        heartbeat_s=0.4)
    elapsed = time.monotonic() - started
    assert elapsed < 5                      # capped, hunt moves on
    assert meta["timed_out"] is True
    statuses = [e["status"] for e in events]
    assert statuses[0] == "started" and "heartbeat" in statuses
    assert statuses[-1] == "timeout"
    assert "Deciding: abandoning nuclei" in events[-1]["text"]
    assert "UNKNOWN" in events[-1]["text"]


def test_toolchain_budget_skips_and_caps():
    from zeroday import toolchain
    assert toolchain.TOOL_TIMEOUTS["nuclei"] <= 120
    assert toolchain.toolchain_budget() <= 300
    events = []
    # No tools installed in CI for these names is fine either way:
    # collect must return inside budget with meta, never hang.
    started = time.monotonic()
    out = toolchain.collect("http://127.0.0.1:9", "127.0.0.1",
                            on_event=events.append, budget_s=2)
    assert time.monotonic() - started < 10
    assert out["_meta"]["budget_s"] == 2


# ---------------------------------------------- photo fix 3: narration order
def test_specialist_narration_order_recon_first_validator_last():
    from zeroday.specialists import SPECIALISTS, run_specialists
    events = []
    tasks = {a: ["t"] for a in SPECIALISTS if a != "validator"}
    run_specialists(tasks, lambda agent, task, ctx: [],
                    on_event=events.append,
                    validator=lambda f: {"confirmed": 0, "leads": 0})
    starts = [e["agent"] for e in events
              if e.get("type") == "agent" and e.get("state") == "running"]
    assert starts[0] == "recon"
    assert starts.index("surface") < starts.index("validator")
    assert starts[-1] == "validator"
    texts = [e["text"] for e in events if e.get("type") == "agent"]
    assert any("[parallel discovery]" in t for t in texts)
    assert any("[after discovery]" in t for t in texts)


def test_validator_narration_deferred_until_surface_mapped():
    from zeroday.agent import PentestAgent
    agent = PentestAgent("http://127.0.0.1:9", use_toolchain=False,
                         enable_browser=False)
    events = []
    agent._emit = events.append

    class F:
        severity, title, endpoint = "low", "Missing CSP", "/"
        confidence, classification = "hardening", "hardening"
        stable_id, category, tags = "ZD-x1", "headers", []

    agent._found([F()])                     # recon batch, pre-surface
    assert not any("Agent validator" in str(e.get("text") or "")
                   for e in events)
    assert agent._validator_deferred == 1
    agent._surface_mapped = True
    agent._found([F()])                     # now in order
    assert any("Agent validator: validating and chaining"
               in str(e.get("text") or "") for e in events)


def test_markup_bracket_labels_do_not_crash_tui():
    # [parallel discovery] / [HIGH] in narration crashed Rich markup
    # parsing (160x45 screenshot). Plain text must render escaped.
    from rich.text import Text
    from zeroday.livefeed import format_markup
    for kind in ("narration", "toolchain", "coordinator", "agent"):
        out = format_markup({"type": kind, "state": "running",
                             "text": "Agent recon: mapping… "
                                     "[parallel discovery] [HIGH]"})
        Text.from_markup(out)  # must not raise
