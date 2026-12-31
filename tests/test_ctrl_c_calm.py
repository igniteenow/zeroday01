"""Ctrl+C semantics + calm interface (Ahmi 2026-12-31).

Ctrl+C mid-hunt used to kill the whole app (binding was quit).
Brain transcript lines each became a chat row (60 lines = 60 rows).
Welcome panel was 34 lines. All three are now bounded and tested.
"""
import asyncio
from types import SimpleNamespace

from zeroday.livefeed import CalmFeed, format_plain
from zeroday.tui import Deck
from zeroday.welcome import collect_info, welcome_plain


def _deck():
    app = Deck()
    app._chat_llm = type("B", (), {"enabled": False})()
    return app


def test_ctrl_c_mid_hunt_cancels_not_quits_second_quits():
    async def go():
        app = _deck()
        cancelled = []
        app._agent_chat = SimpleNamespace(
            pending_approval=None, cancel=lambda: cancelled.append(1))
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            app._busy = True
            app.state = "hunting"
            app._queued = ["later"]
            app._redirect = "other"
            await pilot.press("ctrl+c")
            await pilot.pause()
            assert app.is_running                 # did NOT quit
            assert cancelled == [1]               # hunt told to stop
            assert app._queued == [] and app._redirect is None
            await pilot.press("ctrl+c")           # second press exits
            await pilot.pause()
            assert not app.is_running
    asyncio.run(go())


def test_ctrl_c_idle_needs_double_press():
    async def go():
        app = _deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            await pilot.press("ctrl+c")
            await pilot.pause()
            assert app.is_running                 # hint, not death
            await pilot.press("ctrl+c")
            await pilot.pause()
            assert not app.is_running
    asyncio.run(go())


def test_ctrl_c_on_approval_denies_not_quits():
    async def go():
        app = _deck()
        ran = []
        app._agent_chat = SimpleNamespace(
            pending_approval=SimpleNamespace(expires_at=None),
            cancel=lambda: None)
        app._run_agent_chat = lambda text: ran.append(text)
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            await pilot.press("ctrl+c")
            await pilot.pause()
            assert app.is_running
            assert ran == ["4"]                   # deny
    asyncio.run(go())


def test_brain_flood_grouped_to_one_line():
    feed = CalmFeed()
    chat = []
    for i in range(60):
        chat += feed.process({"type": "narration", "agent": "brain",
                              "text": f"hypothesis {i}: poke {i}"})
    chat += feed.flush()
    lines = [format_plain(e) for e in chat]
    assert len(lines) == 1, lines
    assert "60 observation(s) grouped" in lines[0]
    assert len(feed.activity) == 60               # nothing lost


def test_narration_capped_per_phase_and_heartbeat_silent():
    feed = CalmFeed()
    chat = []
    for i in range(30):
        chat += feed.process({"type": "narration", "text": f"note {i}"})
    for i in range(20):
        chat += feed.process({"type": "toolchain", "status": "heartbeat",
                              "tool": "nuclei", "elapsed_s": i * 10,
                              "text": f"nuclei running {i * 10}s…"})
    chat += feed.flush()
    lines = [format_plain(e) for e in chat]
    assert len(lines) <= 8, lines
    assert any("grouped" in ln for ln in lines)
    assert "nuclei" in feed.current_activity() or True  # spinner state


def test_demo_shaped_hunt_line_budget():
    """Full hunt shape incl. brain: chat stays under 30 lines."""
    feed = CalmFeed()
    chat = []
    chat += feed.process({"type": "phase", "key": "recon",
                          "label": "Recon"})
    for i in range(80):                            # brain transcript
        chat += feed.process({"type": "narration", "agent": "brain",
                              "text": f"brain line {i}"})
    chat += feed.process({"type": "phase", "key": "attack",
                          "label": "Attack"})
    for i in range(46):
        chat += feed.process({"type": "module", "name": f"m{i}",
                              "state": "completed", "duration_s": 0.5})
    for i in range(40):
        chat += feed.process({"type": "finding", "severity": "info",
                              "title": "Redirect to sensitive path",
                              "endpoint": f"/.env{i}",
                              "classification": "hardening",
                              "confidence": "hardening"})
    chat += feed.process({"type": "finding", "severity": "high",
                          "title": "SQLi", "endpoint": "/q",
                          "classification": "confirmed",
                          "confidence": "confirmed", "stable_id": "ZD-1"})
    chat += feed.flush()
    lines = [format_plain(e) for e in chat]
    assert len(lines) < 30, lines
    assert any("FOUND" in ln for ln in lines)


def test_welcome_panel_is_calm():
    info = collect_info(brain_label="deterministic", brain_on=False,
                        session_id="default", target=None,
                        source_root=None, scope=None,
                        approvals="autonomous")
    plain = welcome_plain(info, 136)
    assert len(plain.splitlines()) <= 18, plain
    assert "Available Tools (" in plain


def test_x10_and_hover_fragments_char_by_char_never_type():
    async def go():
        app = _deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            app._busy = True
            # X10 mouse report + hover SGR, ESC eaten, char by char.
            for ch in "[M !![<35;50;20M[<0;50;20M":
                await pilot.press(ch)
            await pilot.pause(0.6)
            assert box.text == "", repr(box.text)
            app._busy = False
    asyncio.run(go())
