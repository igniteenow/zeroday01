"""Unified agent chat: intent routing, session follow-ups, approval gate,
redaction, LLM tool loop (fake brain), no-LLM fallback, CLI + Deck wiring.

No network, no external targets: hunts/tools run against fakes injected
through agent_factory/executor_factory; source work uses tmp trees.
"""

from __future__ import annotations

import json

import pytest

from zeroday.agent_chat import (AgentChat, AgentChatSession, parse_intent,
                                redact)


# --------------------------------------------------------------------------- #
# Fakes
# --------------------------------------------------------------------------- #

class FakeFinding:
    def __init__(self, severity="high", title="SQLi in login",
                 endpoint="/login", confidence="confirmed"):
        self.severity, self.title = severity, title
        self.endpoint, self.confidence = endpoint, confidence


class FakeAgent:
    def __init__(self, target, **kw):
        self.target = target
        self.source_dir = kw.get("source_dir")
        self.out_dir = kw.get("out_dir", ".")
        self.info = {}
        self.findings = []

    def run(self):
        self.findings = [FakeFinding()]
        return {"findings": self.findings,
                "paths": {"json": "reports/x.json", "md": "reports/x.md"}}


class FakeExecutor:
    def __init__(self, agent):
        self.agent = agent
        self.calls = []

    def call(self, name, args):
        self.calls.append((name, args))
        if name == "recon":
            return json.dumps({"tech": ["nginx"], "waf": [],
                               "findings_so_far": 0})
        if name == "enumerate":
            return json.dumps({"endpoints": ["/", "/login"],
                               "surface": [{"path": "/login"}],
                               "authenticated": False,
                               "findings_so_far": 0})
        if name == "attack":
            self.agent.findings.append(FakeFinding(title="Reflected XSS"))
            return json.dumps({"ran": args.get("modules") or ["plan"],
                               "new_findings": [{"title": "Reflected XSS"}],
                               "findings_so_far": len(self.agent.findings)})
        if name == "get_findings":
            return json.dumps({"count": len(self.agent.findings),
                               "findings": []})
        if name == "report":
            return json.dumps({"paths": {"json": "reports/x.json"},
                               "total_findings": len(self.agent.findings)})
        if name == "run_command":
            return json.dumps({"exit": 0, "stdout": "uid=1000",
                               "stderr": ""})
        if name == "create_tool":
            return json.dumps({"tool": "t.py", "exit": 0, "stdout": "ok"})
        return json.dumps({"ok": True, "tool": name})


def make_ctl(tmp_path=None, **kw):
    kw.setdefault("session_dir", False)
    kw.setdefault("agent_factory", lambda t, **k: FakeAgent(t, **k))
    kw.setdefault("executor_factory", FakeExecutor)
    return AgentChat(**kw)


class FakeLLM:
    """Scripted tool-calling brain: recon first, then a final answer."""

    enabled = True
    model = "fake-1"
    provider = "fake"
    last_error = None

    def __init__(self, script=None):
        self.script = list(script or [])
        self.calls = []

    def chat(self, messages, tools=None, **kw):
        self.calls.append({"messages": messages, "tools": tools})
        if self.script:
            return self.script.pop(0)
        return {"choices": [{"message": {"content": "done", "tool_calls": []}}]}


def tool_call(name, args, cid="c1"):
    return {"choices": [{"message": {
        "content": "",
        "tool_calls": [{"id": cid, "function": {
            "name": name, "arguments": json.dumps(args)}}]}}]}


def final(text):
    return {"choices": [{"message": {"content": text, "tool_calls": []}}]}


# --------------------------------------------------------------------------- #
# Intent routing
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("text,intent", [
    ("hey, hunt http://127.0.0.1:5001", "hunt"),
    ("can you scan https://example.com please", "hunt"),
    ("http://127.0.0.1:5001", "hunt"),
    ("recon http://127.0.0.1:5001", "recon"),
    ("enumerate", "enumerate"),
    ("now attack injection", "attack"),
    ("attack sqli", "attack"),
    ("read the source in ./app", "list_source"),
    ("can you read the source code?", "list_source"),
    ("audit ./app for auth bugs", "audit"),
    ("read ./app/auth.py", "read_file"),
    ("read that file", "read_file"),
    ("summarize findings", "findings"),
    ("show me the findings", "findings"),
    ("report", "report"),
    ("schedule http://127.0.0.1:3000 every 2h", "schedule"),
    ("jobs", "jobs"),
    ("doctor", "doctor"),
    ("skills", "skills"),
    ("status", "status"),
    ("help", "help"),
    ("stop", "stop"),
    ("set target http://127.0.0.1:5001", "set_target"),
    ("set source ./app", "set_source"),
    ("hey", "greeting"),
    ("hey, how are you?", "greeting"),
    ("let's just talk", "casual"),
    ("what is SQL injection?", "chat"),
])
def test_parse_intent(text, intent):
    assert parse_intent(text).name == intent


def test_parse_intent_hunt_target_extracted():
    intent = parse_intent("hey, hunt http://127.0.0.1:5001.")
    assert intent.args["target"] == "http://127.0.0.1:5001"


# --------------------------------------------------------------------------- #
# Deterministic flow + follow-ups
# --------------------------------------------------------------------------- #

def test_hunt_loopback_no_approval_and_followups():
    ctl = make_ctl()
    r = ctl.handle("hey, hunt http://127.0.0.1:5001")
    assert r.ok and r.intent == "hunt"
    assert "CONFIRMED (live, right now)" in r.text and "SQLi in login" in r.text
    assert ctl.session.target == "http://127.0.0.1:5001"
    # Follow-ups use session state.
    r = ctl.handle("summarize findings")
    assert "SQLi in login" in r.text
    r = ctl.handle("now attack injection")
    assert r.intent == "attack" and "Reflected XSS" in r.text
    r = ctl.handle("report")
    assert "reports/x.json" in r.text


def test_recon_enumerate_use_session_target():
    ctl = make_ctl(target="http://127.0.0.1:5001")
    assert "nginx" in ctl.handle("recon").text
    assert "2 endpoint" in ctl.handle("enumerate").text


def test_attack_unknown_class_is_honest():
    ctl = make_ctl(target="http://127.0.0.1:5001")
    r = ctl.handle("attack banana")
    assert not r.ok and "modules" in r.text


def test_no_llm_fallback_is_honest_not_fake():
    ctl = make_ctl()
    r = ctl.handle("tell me a story about hackers")
    assert r.intent == "chat"
    assert "deterministic" in r.text and "hunt" in r.text


def test_help_and_status():
    ctl = make_ctl(target="http://127.0.0.1:5001")
    assert "hunt http" in ctl.handle("help").text
    status = ctl.handle("status").text
    assert "127.0.0.1:5001" in status and "deterministic" in status


# --------------------------------------------------------------------------- #
# Approval modes (autonomous default; manual = old baby gate)
# --------------------------------------------------------------------------- #

def test_non_loopback_hunt_requires_approval_then_runs():
    # Default autonomous: operator order runs immediately.
    assert make_ctl().handle("hunt https://example.com").ok
    # Manual mode: the old gate, opt-in only.
    ctl = make_ctl(approval_mode="manual")
    r = ctl.handle("hunt https://example.com")
    assert r.needs_approval and r.approval.action == "hunt"
    assert ctl.pending_approval is not None
    r = ctl.handle("yes")
    assert r.ok and "Hunt done. Here's the state" in r.text
    assert ctl.pending_approval is None


def test_approval_denied_skips_action():
    ctl = make_ctl(approval_mode="manual")
    ctl.handle("hunt https://example.com")
    r = ctl.handle("no")
    assert "not run" in r.text
    assert ctl.session.last_findings == []


def test_approve_callback_and_no_approval_mode():
    seen = []
    ctl = make_ctl(approval_mode="manual",
                   approve=lambda req: seen.append(req.action) or True)
    r = ctl.handle("hunt https://example.com")
    assert r.ok and seen == ["hunt"]
    ctl2 = make_ctl(require_approval=False)
    assert ctl2.handle("hunt https://example.com").ok


def test_llm_run_command_is_gated():
    # Safe command runs immediately in autonomous (no baby gate).
    llm = FakeLLM(script=[tool_call("run_command", {"command": "id"}),
                           final("uid shown")])
    ctl = make_ctl(llm=llm, target="http://127.0.0.1:5001")
    r = ctl.handle("run id on the box for me")
    assert not r.needs_approval
    # Dangerous command gates in every mode.
    llm2 = FakeLLM(script=[tool_call("run_command",
                                     {"command": "rm -rf /"}),
                            final("no")])
    ctl2 = make_ctl(llm=llm2, target="http://127.0.0.1:5001")
    r2 = ctl2.handle("clean the box for me")
    assert r2.needs_approval and r2.approval.action == "run_command"
    assert "Dangerous command" in r2.text


# --------------------------------------------------------------------------- #
# Source reading / audit / confinement
# --------------------------------------------------------------------------- #

@pytest.fixture()
def src_tree(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    (app / "auth.py").write_text(
        "import os\nAPI_KEY = 'sk-" + "a1" * 18 + "'\n"
        "def login(u, p):\n    return check(u, p)\n")
    (app / ".env").write_text("SECRET=hunter2\n")
    (tmp_path / "outside.py").write_text("x = 1\n")
    return tmp_path, app


def test_list_and_read_source_with_redaction(src_tree):
    tmp_path, app = src_tree
    ctl = make_ctl()
    r = ctl.handle(f"read the source in {app}")
    assert r.intent == "list_source" and "auth.py" in r.text
    r = ctl.handle("read auth.py")
    assert r.intent == "read_file" and "def login" in r.text
    assert "sk-" + "a1" * 18 not in r.text        # key redacted
    r = ctl.handle("read that file")               # follow-up
    assert "def login" in r.text


def test_source_confinement_and_secret_denylist(src_tree):
    tmp_path, app = src_tree
    ctl = make_ctl(source_root=str(app))
    r = ctl.handle(f"read {tmp_path}/outside.py")
    assert not r.ok and "escapes" in r.text
    r = ctl.handle("read .env")
    assert not r.ok and "secret" in r.text
    assert "hunter2" not in r.text


def test_audit_source(src_tree):
    tmp_path, app = src_tree
    ctl = make_ctl()
    r = ctl.handle(f"audit {app} for auth bugs")
    assert r.intent == "audit" and "source finding" in r.text
    assert ctl.session.source_root == str(app)


# --------------------------------------------------------------------------- #
# Redaction + session persistence
# --------------------------------------------------------------------------- #

def test_redact_credentials():
    key = "sk-" + "b2" * 18
    out = redact(f"key={key} Authorization: Bearer abcdefgh12345678 "
                 f"Cookie: session=xyz123 password=hunter2")
    assert key not in out and "abcdefgh12345678" not in out
    assert "xyz123" not in out and "hunter2" not in out


def test_session_persists_and_resumes(tmp_path):
    ctl = make_ctl(session_dir=tmp_path, session_id="s1")
    ctl.handle("hunt http://127.0.0.1:5001")
    saved = json.loads((tmp_path / "s1.json").read_text())
    assert saved["target"] == "http://127.0.0.1:5001"
    assert saved["last_findings"][0]["title"] == "SQLi in login"
    ctl2 = make_ctl(session_dir=tmp_path, session_id="s1")
    assert ctl2.session.target == "http://127.0.0.1:5001"
    assert "SQLi in login" in ctl2.handle("summarize findings").text


# --------------------------------------------------------------------------- #
# LLM tool loop
# --------------------------------------------------------------------------- #

def test_llm_tool_loop_executes_and_wraps_untrusted():
    llm = FakeLLM(script=[tool_call("recon", {}),
                          final("Recon done: nginx, no WAF.")])
    ctl = make_ctl(llm=llm, target="http://127.0.0.1:5001")
    events = []
    r = ctl.handle("can you look at the target and tell me the stack?",
                   on_event=events.append)
    assert r.ok and "nginx" in r.text
    assert r.data["tool_trace"] == ["recon"]
    # Tools were offered; tool output came back wrapped as untrusted data.
    assert llm.calls[0]["tools"]
    tool_msgs = [m for m in llm.calls[1]["messages"]
                 if m.get("role") == "tool"]
    assert tool_msgs and "tool-output" in tool_msgs[0]["content"]
    assert any(e.get("type") == "tool" and e.get("name") == "recon"
               for e in events)


def test_llm_plain_answer_no_tools():
    llm = FakeLLM(script=[final("SQLi is injection into a query.")])
    ctl = make_ctl(llm=llm)
    r = ctl.handle("what is SQL injection?")
    assert "injection" in r.text and r.data["tool_trace"] == []


def test_llm_failure_falls_back_honestly():
    class DeadLLM(FakeLLM):
        last_error = "401 Unauthorized"

        def chat(self, messages, tools=None, **kw):
            return None
    ctl = make_ctl(llm=DeadLLM())
    r = ctl.handle("look at this for me")
    assert not r.ok and "401" in r.text


# --------------------------------------------------------------------------- #
# Schedule / doctor / skills / config handler
# --------------------------------------------------------------------------- #

def test_schedule_and_jobs(tmp_path):
    ctl = make_ctl(jobs_path=tmp_path / "jobs.json")
    r = ctl.handle("schedule http://127.0.0.1:3000 every 2h")
    assert r.ok and "every 120m" in r.text
    assert "127.0.0.1:3000" in ctl.handle("jobs").text


def test_doctor_and_skills(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    ctl = make_ctl()
    assert "zeroday doctor" in ctl.handle("doctor").text
    assert ctl.handle("skills").text  # bundled skills or honest empty


def test_config_check_delegates_to_assistant(tmp_path):
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"version": 2, "provider": "deepseek",
                               "model": "deepseek-chat",
                               "api_key": "sk-" + "c3" * 18}))
    ctl = make_ctl()
    r = ctl.handle(f"check this config {cfg}")
    assert r.intent == "config_check" and "no problems" in r.text


def test_stop_clears_pending_approval():
    ctl = make_ctl(approval_mode="manual")
    ctl.handle("hunt https://example.com")
    assert ctl.pending_approval is not None
    r = ctl.handle("stop")
    assert r.intent == "stop" and ctl.pending_approval is None


# --------------------------------------------------------------------------- #
# CLI wiring
# --------------------------------------------------------------------------- #

def test_cli_agent_chat_message(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    from zeroday import cli
    rc = cli._main_impl(["agent-chat", "--session", "t1",
                         "--message", "help"])
    assert rc == 0
    assert "hunt http" in capsys.readouterr().out


def test_cli_chat_pure_preserved_and_agent_default(monkeypatch):
    import zeroday.chat as chat_mod
    from zeroday import cli
    called = []
    monkeypatch.setattr(chat_mod, "main",
                        lambda argv=None: called.append(argv) or 0)
    assert cli._main_impl(["chat", "--pure"]) == 0
    assert called == [["--pure"]]
    assert cli._main_impl(["chat"]) == 0
    assert called[-1] == []


def test_chat_main_pure_vs_agent(monkeypatch):
    import zeroday.chat as chat_mod
    ran = []
    monkeypatch.setattr(chat_mod.ChatApp, "run",
                        lambda self: ran.append("pure"))
    assert chat_mod.main(["--pure"]) == 0
    assert ran == ["pure"]


# --------------------------------------------------------------------------- #
# Ahmi's vision: conversational agent first, seamless hunt switch
# --------------------------------------------------------------------------- #

def test_greeting_asks_what_we_are_hunting():
    ctl = make_ctl()
    r = ctl.handle("hey, how are you?")
    assert r.intent == "greeting"
    assert "healthy" in r.text and "hunting today" in r.text


def test_not_in_the_mood_just_talk_then_hunt():
    ctl = make_ctl()
    r = ctl.handle("no, I'm not in the mood to hunt. Let's talk.")
    assert r.intent == "casual" and "let's talk" in r.text.lower()
    r = ctl.handle("hey, now let's start hunting on http://127.0.0.1:5001")
    assert r.intent == "hunt" and r.ok and "SQLi in login" in r.text
    # Back to conversation about results in the same session.
    assert "SQLi in login" in ctl.handle("summarize findings").text


def test_lets_hunt_session_target():
    ctl = make_ctl(target="http://127.0.0.1:5001")
    r = ctl.handle("let's hunt this target")
    assert r.intent == "hunt" and r.ok


def test_findings_stream_live_during_hunt():
    class StreamingAgent(FakeAgent):
        def run(self):
            self.findings = [FakeFinding()]
            if self._on_event:
                self._on_event("attack", "Attack wave")
            return {"findings": self.findings, "paths": {}}

    def factory(target, **kw):
        agent = StreamingAgent(target, **kw)
        agent._on_event = kw.get("on_event")
        return agent

    ctl = make_ctl(agent_factory=factory)
    events = []
    r = ctl.handle("hunt http://127.0.0.1:5001", on_event=events.append)
    assert r.ok
    assert any(e.get("type") == "finding" and
               e.get("title") == "SQLi in login" for e in events)


def test_llm_casual_chat_keeps_tools_available():
    llm = FakeLLM(script=[final("I'm good, healthy. What are we hunting "
                                 "today — or shall we just talk?")])
    ctl = make_ctl(llm=llm)
    r = ctl.handle("hey, how are you?")
    assert "hunting today" in r.text
    assert llm.calls[0]["tools"]  # same loop can switch to work instantly
    system = llm.calls[0]["messages"][0]["content"]
    assert "just talk" in system and "exploit" in system


# --------------------------------------------------------------------------- #
# Deck wiring (Textual pilot)
# --------------------------------------------------------------------------- #

pytest.importorskip("textual", reason="TUI needs textual")


def _run(coro):
    import asyncio
    return asyncio.run(coro)


async def _pump(pilot, rounds=60):
    import asyncio
    for _ in range(rounds):
        await pilot.pause()
        await asyncio.sleep(0.02)


def _text(app) -> str:
    parts = []
    for w in app.query("#transcript Static"):
        raw = getattr(w, "_raw", None)
        parts.append(raw if raw is not None else str(w.render()))
    return "\n".join(parts)


def test_deck_agent_chat_reads_source(tmp_path):
    from zeroday.tui import Deck
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "auth.py").write_text("def login(u, p):\n    return True\n")

    async def go():
        ctl = make_ctl(approval_mode="manual")
        app = Deck(agent_chat=ctl)
        app._chat_llm = type("B", (), {"enabled": False})()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = f"read the source in {app_dir}"
            await pilot.press("enter")
            await _pump(pilot)
            assert "auth.py" in _text(app)
            box.text = "read auth.py"
            await pilot.press("enter")
            await _pump(pilot)
            assert "def login" in _text(app)
            assert app._busy is False
    _run(go())


def test_deck_agent_chat_approval_flow():
    from zeroday.tui import Deck

    async def go():
        ctl = make_ctl(approval_mode="manual")
        app = Deck(agent_chat=ctl)
        app._chat_llm = type("B", (), {"enabled": False})()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "hunt https://example.com"
            await pilot.press("enter")
            await _pump(pilot)
            assert "[y] run once" in _text(app)
            assert "Reply yes" not in _text(app)
            box.text = "yes"
            await pilot.press("enter")
            await _pump(pilot)
            assert "Hunt done" in _text(app)
            assert app._busy is False
    _run(go())
