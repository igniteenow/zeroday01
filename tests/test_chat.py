"""Tests for `zeroday chat` — the standalone, tool-free conversation surface.

Headless (Textual Pilot), no network: the brain is a fake that streams fixed
chunks; LLM streaming is tested against a canned SSE payload. Live-provider
verification is a Kali-side check (see the task report).
"""

from __future__ import annotations

import pytest

pytest.importorskip("textual", reason="chat UI needs textual")


class FakeBrain:
    """Stand-in for llm.LLM: streams canned chunks, records call count."""

    def __init__(self, chunks=None, enabled=True, last_error=None):
        self.provider = "deepseek"
        self.model = "deepseek-chat"
        self.enabled = enabled
        self.config_warnings: list[str] = []
        self._chunks = list(chunks or [])
        self.last_error = last_error
        self.calls = 0

    def stream_chat(self, messages, **kw):
        self.calls += 1
        yield from self._chunks


def _run(coro):
    import asyncio
    return asyncio.run(coro)


async def _pump(pilot, rounds=40):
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


# ---------------------------------------------------------------------------
# Resolved-settings validation (the /anthropic bug)
# ---------------------------------------------------------------------------

def test_anthropic_suffix_stripped_from_base_url():
    """DeepSeek's Anthropic-SDK base must never reach the OpenAI path."""
    from zeroday.llm import LLM

    llm = LLM(api_key="k", base_url="https://api.deepseek.com/anthropic",
              provider="deepseek", model="deepseek-chat")
    assert llm.base_url == "https://api.deepseek.com"
    assert any("/anthropic" in w for w in llm.config_warnings)


def test_validate_brain_flags_bad_deepseek_model_and_missing_key():
    from zeroday.chat import validate_brain

    brain = FakeBrain()
    brain.model = "gpt-4o"
    warnings = validate_brain(brain)
    assert brain.model == "deepseek-chat"
    assert any("not a known DeepSeek model" in w for w in warnings)

    brain2 = FakeBrain(enabled=False)
    warnings2 = validate_brain(brain2)
    assert any("no API key" in w for w in warnings2)


def test_stream_chat_parses_sse(monkeypatch):
    import zeroday.llm as llm_mod
    from zeroday.llm import LLM

    lines = [
        'data: {"choices": [{"delta": {"content": "Hello"}}]}',
        "",
        'data: {"choices": [{"delta": {"content": " there"}}]}',
        "data: [DONE]",
    ]

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def raise_for_status(self):
            pass

        def iter_lines(self, decode_unicode=False):
            yield from lines

    monkeypatch.setattr(llm_mod.requests, "post", lambda *a, **k: _Resp())
    llm = LLM(api_key="k", base_url="https://api.deepseek.com",
              model="deepseek-chat", provider="deepseek")
    assert list(llm.stream_chat([{"role": "user", "content": "hi"}])) == \
        ["Hello", " there"]
    assert llm.last_error is None


# ---------------------------------------------------------------------------
# The chat surface
# ---------------------------------------------------------------------------

def test_chat_boots_focused_with_header_and_hint():
    from zeroday.chat import ChatApp

    async def go():
        app = ChatApp(brain=FakeBrain())
        async with app.run_test(size=(90, 28)) as pilot:
            await pilot.pause()
            header = str(app.query_one("#header").render())
            assert "zeroday chat" in header
            assert "deepseek" in header and "deepseek-chat" in header
            assert "███████" not in _text(app)          # no oversized banner
            assert "▾ Tools" not in _text(app)            # no startup listings
            assert app.focused is app.query_one("#composer")  # cursor in the box
            hint = str(app.query_one("#hintline").render())
            assert "Enter send" in hint and "Ctrl+J" in hint
    _run(go())


def test_send_streams_reply_into_one_message():
    from zeroday.chat import ChatApp

    async def go():
        app = ChatApp(brain=FakeBrain(chunks=["Hi", " there"]))
        async with app.run_test(size=(90, 28)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "Hey!"
            await pilot.press("enter")
            await _pump(pilot)
            text = _text(app)
            assert "You" in text and "Hey!" in text
            assert "Hi there" in text
            assert app._busy is False
    _run(go())


def test_ctrl_j_inserts_newline_and_enter_sends():
    from zeroday.chat import ChatApp

    async def go():
        app = ChatApp(brain=FakeBrain(chunks=["got it"]))
        async with app.run_test(size=(90, 28)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "line one"
            await pilot.press("ctrl+j")
            await pilot.pause()
            assert "\n" in box.text
            box.text = box.text + "line two"  # cursor-safe append for the test
            await pilot.press("enter")
            await _pump(pilot)
            text = _text(app)
            assert "line one" in text and "line two" in text
            assert "got it" in text
    _run(go())


def test_401_error_is_actionable_and_draft_survives():
    from zeroday.chat import ChatApp

    key = "sk-" + "a1" * 18
    brain = FakeBrain(
        chunks=[],
        last_error=f"HTTPError: 401 Client Error: Unauthorized key={key}")

    async def go():
        app = ChatApp(brain=brain)
        async with app.run_test(size=(90, 28)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            box.text = "Hey!"
            await pilot.press("enter")
            await _pump(pilot)
            text = _text(app)
            assert "401" in text
            assert "API key" in text and "zeroday setup" in text
            assert key not in text              # credential never printed
            assert box.text == "Hey!"           # the draft survives
            assert brain.calls == 1             # no automatic retry on 401
            assert app._busy is False
    _run(go())


class _FakeDriver:
    """Minimal stand-in for the Textual Linux driver."""

    def __init__(self):
        self.writes: list[str] = []
        self.enabled = 0

    def write(self, data: str) -> None:
        self.writes.append(data)

    def flush(self) -> None:
        pass

    def _enable_mouse_support(self) -> None:
        self.enabled += 1
        self.writes.append("ENABLE")


class _FakeApp:
    pass


def test_disable_hover_tracking_writes_1003_off_and_1002_on():
    from zeroday.chat import disable_hover_tracking
    app = _FakeApp()
    app._driver = _FakeDriver()
    assert disable_hover_tracking(app) is True
    writes = app._driver.writes
    assert "\x1b[?1003l" in writes      # any-event tracking OFF
    assert "\x1b[?1002h" in writes      # button-event tracking ON
    assert writes.index("\x1b[?1003l") < writes.index("\x1b[?1002h")


def test_disable_hover_tracking_survives_resume_reenable():
    from zeroday.chat import disable_hover_tracking
    app = _FakeApp()
    app._driver = _FakeDriver()
    disable_hover_tracking(app)
    before = len(app._driver.writes)
    app._driver._enable_mouse_support()  # Textual resume re-enables
    new = app._driver.writes[before:]
    assert "ENABLE" in new               # original enable ran
    assert "\x1b[?1003l" in new          # hover re-disabled right after
    assert "\x1b[?1002h" in new


def test_disable_hover_tracking_noop_without_driver():
    from zeroday.chat import disable_hover_tracking
    assert disable_hover_tracking(_FakeApp()) is False


def test_layout_holds_at_small_terminal_size():
    from zeroday.chat import ChatApp

    async def go():
        app = ChatApp(brain=FakeBrain())
        async with app.run_test(size=(50, 16)) as pilot:
            await pilot.pause()
            composer = app.query_one("#composer")
            assert composer.visible
            assert app.focused is composer
    _run(go())


def test_cli_chat_alias(monkeypatch):
    import zeroday.chat as chat_mod
    from zeroday import cli

    called = []
    monkeypatch.setattr(chat_mod, "main", lambda argv=None: called.append(argv) or 0)
    assert cli._main_impl(["chat"]) == 0
    assert called == [[]]
