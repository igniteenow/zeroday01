"""Mouse/scroll regression tests (Ahmi, Kali in Windows Terminal).

Bugs: (1) wheel typed '[A[A[B[B...' into the composer (alternate-scroll
arrow fragments after mouse capture was disabled); (2) PgUp/PgDn and
wheel didn't scroll the chat (TextArea bindings swallowed the keys);
(3) feed force-scrolled while reading history.
"""
import asyncio
import inspect

from zeroday.chat import ChatApp, strip_mouse_sequences
from zeroday.tui import Deck


def _deck():
    app = Deck()
    app._chat_llm = type("B", (), {"enabled": False})()
    return app


def _fill(app, n=60):
    for i in range(n):
        app._feed({"type": "step", "text": f"step {i}"})


def test_strip_all_escape_fragments_but_keep_pasted_code():
    assert strip_mouse_sequences("[A[A[A[A[B[B[B[B[A") == ""
    assert strip_mouse_sequences("[<35;112;31M129;27M") == ""
    assert strip_mouse_sequences("\x1b[200~hello\x1b[201~") == "hello"
    assert strip_mouse_sequences("x = a[0]  # arr[A]") == "x = a[0]  # arr[A]"
    assert strip_mouse_sequences("hunt http://127.0.0.1:5001") == \
        "hunt http://127.0.0.1:5001"
    assert inspect.signature(Deck.run).parameters["mouse"].default is True
    assert inspect.signature(ChatApp.run).parameters["mouse"].default is True


def test_wheel_and_keys_scroll_chat_composer_stays_empty():
    async def go():
        app = _deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            _fill(app)
            await pilot.pause()
            t = app._transcript()
            box = app.query_one("#composer")
            assert t.max_scroll_y > 0
            bottom = t.scroll_target_y
            assert bottom >= t.max_scroll_y - 2  # following tail

            # PgUp (composer focused) scrolls chat up, types nothing.
            await pilot.press("pageup")
            await pilot.pause()
            assert t.scroll_target_y < bottom
            assert box.text == ""
            assert app._follow_tail is False

            # Wheel over the composer routes to the chat.
            from textual import events
            before = t.scroll_target_y
            app.post_message(events.MouseScrollUp(
                box, 5, 5, 0, -1, 64, False, False, False,
                screen_x=5, screen_y=30))
            await pilot.pause()
            assert t.scroll_target_y < before
            assert box.text == ""

            # Wheel down + PgDn back to bottom resumes following.
            app.post_message(events.MouseScrollDown(
                box, 5, 5, 0, 1, 65, False, False, False,
                screen_x=5, screen_y=30))
            await pilot.pause()
            for _ in range(10):
                await pilot.press("pagedown")
            await pilot.pause()
            assert t.scroll_target_y >= t.max_scroll_y - 2
            assert app._follow_tail is True
            assert box.text == ""

            # Up/Down with empty composer scroll; Home/End jump.
            await pilot.press("up", "up")
            await pilot.pause()
            assert t.scroll_target_y < t.max_scroll_y - 2
            await pilot.press("home")
            await pilot.pause()
            assert t.scroll_target_y == 0
            await pilot.press("end")
            await pilot.pause()
            assert t.scroll_target_y >= t.max_scroll_y - 2
            assert box.text == ""
    asyncio.run(go())


def test_arrow_fragment_leak_scrolls_instead_of_typing():
    async def go():
        app = _deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            _fill(app)
            await pilot.pause()
            t = app._transcript()
            box = app.query_one("#composer")
            bottom = t.scroll_target_y
            # Alternate-scroll leak as key chars: '[A[A[A' (wheel up).
            for ch in "[A[A[A":
                await pilot.press(ch)
            await pilot.pause()
            assert box.text == ""
            assert t.scroll_target_y < bottom  # it scrolled instead
            # '[B' wheel-down fragments too.
            before = t.scroll_target_y
            for ch in "[B[B":
                await pilot.press(ch)
            await pilot.pause()
            assert box.text == ""
            assert t.scroll_target_y > before
            # SGR leak inserted/pasted is stripped whole.
            box.insert("[<35;112;31M129;27M[<35;129;18M")
            await pilot.pause()
            assert box.text == ""
            # Normal typing still works.
            for ch in "hunt x":
                await pilot.press(ch)
            await pilot.pause()
            assert box.text == "hunt x"
    asyncio.run(go())


def test_feed_pauses_while_reading_history_and_resumes():
    async def go():
        app = _deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            _fill(app)
            await pilot.pause()
            t = app._transcript()
            await pilot.press("pageup", "pageup")
            await pilot.pause()
            reading_at = t.scroll_target_y
            assert app._follow_tail is False
            # New hunt steps arrive: view must NOT yank to bottom.
            _fill(app, 10)
            await pilot.pause()
            assert t.scroll_target_y == reading_at
            assert app._new_steps >= 10
            # Back to bottom: following resumes, counter clears.
            await pilot.press("end")
            await pilot.pause()
            assert app._follow_tail is True
            assert app._new_steps == 0
            _fill(app, 5)
            await pilot.pause()
            assert t.scroll_target_y >= t.max_scroll_y - 2
    asyncio.run(go())
