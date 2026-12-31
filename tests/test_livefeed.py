"""Live step feed: every hunt step visible as it happens."""
from types import SimpleNamespace

from zeroday.livefeed import format_markup, format_plain, tally_text


def test_phase_banner():
    line = format_plain({"type": "phase", "key": "attack",
                         "label": "Attack: wave 1"})
    assert "ATTACK" in line and "wave 1" in line


def test_module_running_and_done_with_progress_and_duration():
    run = format_plain({"type": "module", "name": "sqli", "state": "running",
                        "index": 12, "total": 46, "detail": "attack vs http://x"})
    assert "Running sqli [12/46]" in run
    done = format_plain({"type": "module", "name": "sqli", "state": "completed",
                         "index": 12, "total": 46, "duration_s": 1.25,
                         "detail": "2 finding(s)"})
    assert "✓ sqli [12/46] done (1.2s)" in done or "1.3s" in done
    fail = format_plain({"type": "module", "name": "xss", "state": "failed",
                         "detail": "TimeoutError"})
    assert "✗ xss" in fail and "FAILED" in fail


def test_finding_severity_lines():
    crit = format_plain({"type": "finding", "severity": "critical",
                         "title": "RCE", "endpoint": "/run",
                         "confidence": "confirmed"})
    assert crit.startswith("🔴 CRITICAL FOUND: RCE")
    # No classification/confidence = unverified lead, never FOUND.
    lead = format_plain({"type": "finding", "severity": "high",
                         "title": "IDOR", "endpoint": "/u/1"})
    assert "LEAD (unverified)" in lead and "FOUND" not in lead
    hard = format_plain({"type": "finding", "severity": "info",
                         "title": "CSP missing", "endpoint": "/x",
                         "classification": "hardening",
                         "confidence": "hardening"})
    assert "HARDENING" in hard and "FOUND" not in hard


def test_thinking_decision_approval_tool():
    assert "💭 Thinking…" in format_plain({"type": "thinking", "text": "modeling"})
    assert "🧭 Decision:" in format_plain({"type": "decision", "text": "pivot"})
    assert format_plain({"type": "approval", "text": "hunt x"}) == \
        "⚠ Dangerous: hunt x — [y] run once · [n] skip"
    tool = format_plain({"type": "tool", "name": "recon", "state": "running",
                         "detail": "target=http://127.0.0.1"})
    assert "Running recon" in tool and "127.0.0.1" in tool


def test_markup_escapes_and_colors():
    m = format_markup({"type": "finding", "severity": "critical",
                       "title": "x [bold]y", "endpoint": "/a"})
    assert "#ff3b30" in m and "\\[bold]" in m


def test_tally():
    rows = [SimpleNamespace(severity="critical", confidence="confirmed"),
            SimpleNamespace(severity="high", confidence="suspected")]
    t = tally_text(rows)
    assert "1 confirmed vuln(s) so far" in t
    assert "1 lead(s) unverified" in t
    assert "🔴 1 critical" in t and "🟠 1 high" not in t


def test_agent_emits_module_and_finding_events_live():
    """Real PentestAgent._run_modules streams start/done/finding per module."""
    from zeroday.agent import PentestAgent
    agent = PentestAgent.__new__(PentestAgent)
    agent.target = "http://127.0.0.1:5001"
    agent.enable_race = True
    agent._module_ledger = {}
    agent.findings = []
    agent.client = SimpleNamespace(get=lambda url: object())
    events = []
    agent.on_event = events.append
    # monkeypatch engine via a fake module run: use real engine with a
    # nonexistent module name -> run_module returns [] quickly, still events.
    agent._run_modules(["__nope__"], ctx=None, label="attack")
    kinds = [(e.get("type"), e.get("state")) for e in events]
    assert ("module", "running") in kinds
    assert ("module", "completed") in kinds
    done = [e for e in events if e.get("state") == "completed"][0]
    assert done["index"] == 1 and done["total"] == 1
    assert "duration_s" in done


def test_mouse_sequences_never_type_into_composer():
    """Ahmi's bug: mouse movement typed '[<35;112;31M...' into the input."""
    import asyncio
    import inspect
    from zeroday.chat import strip_mouse_sequences
    from zeroday.tui import Deck
    leak = "[<35;112;31M129;27M44;21M[<35;129;18M"
    assert strip_mouse_sequences(leak) == ""
    assert strip_mouse_sequences(leak + "hunt x") == "hunt x"
    assert strip_mouse_sequences("hunt http://127.0.0.1:5001") == \
        "hunt http://127.0.0.1:5001"
    # Root cause fix: mouse capture ON (wheel = real scroll events;
    # capture OFF made alternate-scroll type '[A[A[B' into the composer).
    assert inspect.signature(Deck.run).parameters["mouse"].default is True

    async def go():
        app = Deck()
        app._chat_llm = type("B", (), {"enabled": False})()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.insert(leak)
            await pilot.pause()
            assert box.text == ""
            box.insert("hello")
            assert box.text == "hello"
    asyncio.run(go())
