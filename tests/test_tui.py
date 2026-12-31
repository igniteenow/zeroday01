"""Deck UI proofs: three areas (Chat / Activity / composer), streaming chat,
activity-tree state semantics, failure handling, narrow-terminal Tab toggle.

Headless (Textual Pilot), no network: brains are fakes streaming canned
chunks; hunts are never started here.
"""

from __future__ import annotations

import pytest

from zeroday import tui

pytest.importorskip("textual", reason="TUI needs textual")


class FakeBrain:
    def __init__(self, chunks=None, enabled=True, last_error=None,
                 delay: float = 0.0):
        self.provider = "deepseek"
        self.model = "deepseek-chat"
        self.enabled = enabled
        self.config_warnings: list[str] = []
        self._chunks = list(chunks or [])
        self.last_error = last_error
        self.calls = 0
        self._delay = delay

    def stream_chat(self, messages, **kw):
        self.calls += 1
        if self._delay:
            import time as _t
            _t.sleep(self._delay)
        yield from self._chunks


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


def _tree_text(app) -> str:
    from textual.widgets import Tree
    tree = app.query_one("#activity", Tree)
    labels = []

    def rec(node):
        labels.append(str(node.label))
        for c in node.children:
            rec(c)
    rec(tree.root)
    return "\n".join(labels)


def _turn_nodes(app):
    from textual.widgets import Tree
    tree = app.query_one("#activity", Tree)
    return [n for n in tree.root.children if (n.data or {}).get("_turn")]


# ---------------------------------------------------------------------------
# 1. Boot: three areas visible, composer focused
# ---------------------------------------------------------------------------

def test_deck_boots_three_areas_focused():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            header = str(app.query_one("#header").render())
            assert "zeroday" in header and "READY" in header
            # Robo/Hermes pattern (Ahmi, 2026-12-30): giant wordmark +
            # info grid + Tools/Skills sections, information at a glance.
            assert "██████" in _text(app)
            assert "autonomous pentest agent" in _text(app)
            assert "Available Tools" in _text(app)
            assert "Available Skills" in _text(app)
            assert "approvals" in _text(app)
            assert "What are we hunting today?" in _text(app)
            activity = app.query_one("#activity")
            # Hermes: NO Activity side pane by default; F2 toggles.
            assert not activity.display
            await pilot.press("f2")
            await pilot.pause()
            assert activity.display
            assert app.focused is app.query_one("#composer")
            footer = str(app.query_one("#footer").render())
            assert "enter send" in footer and "tab queue" in footer
            assert "F2 activity" in footer and "ctrl+c" in footer
            assert "approvals" in footer and "ctrl+c stop" in footer
    _run(go())


# ---------------------------------------------------------------------------
# 2. Chat: message shown immediately, reply streams, tree tracks real states
# ---------------------------------------------------------------------------

def test_chat_streams_and_activity_completes():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        monkey_brain = FakeBrain(chunks=["Hey", "!"])
        app._chat_llm = monkey_brain
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "Hey!"
            await pilot.press("enter")
            # The user's message is visible BEFORE the reply finishes.
            await pilot.pause()
            assert "Hey!" in _text(app)
            await _pump(pilot)
            text = _text(app)
            assert "You" in text and "Assistant" in text
            assert "Hey!" in text
            tree = _tree_text(app)
            assert "Chat: Hey!" in tree
            assert "Message received — completed" in tree
            assert "Waiting for model — completed" in tree
            assert "Receiving reply — completed" in tree
            assert "Reply complete — completed" in tree
            assert monkey_brain.calls == 1
            assert app._busy is False
    _run(go())


def test_chat_401_failure_states_and_draft():
    from zeroday.tui import Deck

    key = "sk-" + "a1" * 18
    brain = FakeBrain(chunks=[], last_error=(
        f"HTTPError: 401 Client Error: Unauthorized key={key}"))

    async def go():
        app = Deck()
        app._chat_llm = brain
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "Hey!"
            await pilot.press("enter")
            await _pump(pilot)
            text = _text(app)
            tree = _tree_text(app)
            # Chat: brief, readable, actionable — and no key material.
            assert "401" in text and "API key" in text
            assert key not in text and key not in tree
            # Activity: the pending step failed; later steps are NOT complete.
            assert "Waiting for model — failed" in tree
            assert "Reply complete — skipped" in tree
            assert "Receiving reply — completed" not in tree
            assert box.text == "Hey!"          # the draft survives
            assert brain.calls == 1            # no automatic retry on 401
            assert app._busy is False
    _run(go())


def test_no_brain_marks_model_steps_skipped():
    """Skipped is shown only for a real decision: no key configured."""
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        app._chat_llm = FakeBrain(enabled=False)
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "hey"
            await pilot.press("enter")
            await _pump(pilot)
            tree = _tree_text(app)
            assert "Waiting for model — skipped" in tree
            assert "no API key configured" in tree
            assert "I'm here" in _text(app)
    _run(go())


# ---------------------------------------------------------------------------
# 3. Local demo task: multiple steps updating independently + failure
# ---------------------------------------------------------------------------

def test_demo_task_steps_complete_in_order():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "/demo"
            await pilot.press("enter")
            await _pump(pilot, rounds=120)   # demo sleeps ~1.4s total
            tree = _tree_text(app)
            assert "Demo task" in tree
            assert "Task received — completed" in tree
            assert "Planning — completed" in tree
            assert "Working — completed" in tree
            assert "Verifying — completed" in tree
            assert "✓ demo complete" in _text(app)
    _run(go())


def test_demo_failure_marks_failed_step_and_skips_rest():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "/demo-fail"
            await pilot.press("enter")
            await _pump(pilot, rounds=120)
            tree = _tree_text(app)
            assert "Working — failed" in tree
            assert "simulated failure" in tree
            assert "Verifying — skipped" in tree
            assert "Verifying — completed" not in tree
            text = _text(app)
            assert "✖ demo failed at Working" in text
    _run(go())


# ---------------------------------------------------------------------------
# 4. Narrow terminal: activity hidden, status in footer, Tab opens the tree
# ---------------------------------------------------------------------------

def test_narrow_terminal_hides_activity_tab_toggles():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            activity = app.query_one("#activity")
            assert not activity.display
            app.action_toggle_activity()
            await pilot.pause()
            assert activity.display
            app.action_toggle_activity()
            await pilot.pause()
            assert not activity.display
    _run(go())


def test_draft_survives_while_busy():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        app._chat_llm = FakeBrain(chunks=["slow answer"], delay=0.4)
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "first"
            await pilot.press("enter")
            await pilot.pause()
            assert app._busy is True
            # Hermes: Tab queues mid-turn (draft preserved in queue),
            # Enter redirects. Queue first, then let it run after.
            box.text = "second draft"
            await pilot.press("tab")
            await pilot.pause()
            assert app._queued == ["second draft"]
            assert box.text == ""
            await _pump(pilot, rounds=120)
            assert app._busy is False
            assert "slow answer" in _text(app)
    _run(go())


def test_tree_entry_links_to_chat_turn():
    from types import SimpleNamespace

    from zeroday.tui import Deck

    async def go():
        app = Deck()
        app._chat_llm = FakeBrain(chunks=["hi"])
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "hello"
            await pilot.press("enter")
            await _pump(pilot)
            turns = _turn_nodes(app)
            assert len(turns) == 1
            anchor = turns[0].data.get("anchor")
            assert anchor is not None
            # Selecting the entry jumps to the chat turn without error.
            app.on_tree_node_selected(SimpleNamespace(node=turns[0]))
            # Step nodes inherit the same anchor.
            child = turns[0].children[0]
            assert (child.data or {}).get("anchor") is anchor
    _run(go())


def test_ctrl_c_is_the_quit_binding():
    keys = {b.key: b.action for b in tui.Deck.BINDINGS}
    # Interrupt first, quit second (Ahmi): never kill mid-hunt.
    assert keys.get("ctrl+c") == "interrupt_or_quit"
    assert "ctrl+q" not in keys
    assert keys.get("tab") == "tab_key"        # queue mid-turn
    assert keys.get("f2") == "toggle_activity"  # Activity hidden default


# --------------------------------------------------------------------------- #
# Welcome block (Robo/Hermes pattern)
# --------------------------------------------------------------------------- #

def _info(**kw):
    base = dict(version="1.0.0", provider="deepseek", model="deepseek-chat",
                brain_on=True, session="default", target=None,
                source_root=None, workspace="~/zeroday01",
                tools=["recon", "attack", "report"], skills=["idor-hunting"],
                jobs=2, daemon="off")
    base.update(kw)
    return base


def test_welcome_wide_has_wordmark_info_and_sections():
    from zeroday.welcome import welcome_plain
    txt = welcome_plain(_info(), width=120)
    assert "██████" in txt and "autonomous pentest agent" in txt
    for needle in ("deepseek-chat", "deepseek", "session", "3 tools",
                   "1 skills", "46 attack modules", "scheduler",
                   "daemon off", "2 job(s)", "Available Tools",
                   "Available Skills", "approvals", "/help",
                   "What are we hunting today?", "authorized only"):
        assert needle in txt, needle


def test_welcome_narrow_single_column_no_crash():
    from zeroday.welcome import welcome_plain
    txt = welcome_plain(_info(target="http://127.0.0.1:5001"), width=50)
    assert "ZERODAY" in txt and "127.0.0.1:5001" in txt
    assert "What are we hunting today?" in txt


def test_welcome_no_color_strips_markup(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    from zeroday.welcome import welcome_markup
    out = welcome_markup(_info(), width=120)
    assert "[bold" not in out and "[#" not in out
    assert "What are we hunting today?" in out


def test_activity_seeded_not_empty():
    from textual.widgets import Tree
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        app._chat_llm = type("B", (), {"enabled": False})()
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause()
            tree = app.query_one("#activity", Tree)
            labels = [str(c.label) for c in tree.root.children]
            assert any("reasoning engine" in x for x in labels)
            assert any("tools loaded" in x for x in labels)
            assert any("scope gate" in x for x in labels)
    _run(go())
