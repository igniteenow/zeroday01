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


# Ahmi's exact leaked sequence (photo 2026-12-31 09:19 EST, during a
# hunt): SGR wheel button 64, ESC eaten, fragments interleaved, doubled
# 'MM', truncated tail. Root cause was per-character sanitizing in
# _on_key: each char passed alone and the sequence assembled in the
# composer. These tests feed it CHAR BY CHAR as key events — inserting
# the whole string at once (the old test) never reproduced the bug.
AHMI_LEAK = ("[<64;92;19M[<64;92;19M[<64;107;21M[<64;107;20M7;20M"
             "[<64;107;20M[<64;107;21M[<64;107;21MM[<64;95;17M"
             "[<64;95;17M[<64;95;17M[<64;95")


def test_strip_exact_ahmi_leak_and_variants():
    assert strip_mouse_sequences(AHMI_LEAK) == ""
    assert strip_mouse_sequences("[<65;10;5m") == ""      # wheel down, release
    assert strip_mouse_sequences("[<0;10;5M[<35;11;5M") == ""  # click+move
    assert strip_mouse_sequences("[<64;95") == ""          # truncated tail
    assert strip_mouse_sequences("64;92;19M") == ""        # bare report
    assert strip_mouse_sequences("hello [<64;1;2M world") == "hello  world"
    assert strip_mouse_sequences("[<div>") == "[<div>"     # not mouse-shaped


def test_exact_leak_char_by_char_during_hunt_never_types():
    async def go():
        app = _deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            _fill(app)
            await pilot.pause()
            t = app._transcript()
            box = app.query_one("#composer")
            bottom = t.scroll_target_y
            # Simulate hunt-running state: busy, composer focused.
            app._busy = True
            app.state = "hunting"
            box.focus()
            for ch in AHMI_LEAK:
                await pilot.press(ch)
            await pilot.pause()
            assert box.text == "", repr(box.text)
            # Wheel-up fragments scrolled the chat instead of typing.
            assert t.scroll_target_y < bottom
            # Truncated tail '[<64;95' is buffered, then dropped on
            # timeout — it must never flush into the composer.
            await pilot.pause(0.6)
            assert box.text == "", repr(box.text)
            app._busy = False
    asyncio.run(go())


def test_wheel_click_move_during_hunt_scroll_not_type():
    async def go():
        app = _deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            _fill(app)
            await pilot.pause()
            t = app._transcript()
            box = app.query_one("#composer")
            app._busy = True
            app.state = "hunting"
            from textual import events
            bottom = t.scroll_target_y
            # Real mouse events over the composer: wheel up/down,
            # click, move — none may type; wheel scrolls chat.
            app.post_message(events.MouseScrollUp(
                box, 5, 5, 0, -1, 64, False, False, False,
                screen_x=5, screen_y=30))
            await pilot.pause()
            assert t.scroll_target_y < bottom
            before = t.scroll_target_y
            app.post_message(events.MouseScrollDown(
                box, 5, 5, 0, 1, 65, False, False, False,
                screen_x=5, screen_y=30))
            app.post_message(events.MouseMove(
                box, 6, 5, 1, 0, 35, False, False, False,
                screen_x=6, screen_y=30))
            await pilot.click("#composer")
            await pilot.pause()
            assert t.scroll_target_y > before
            assert box.text == ""
            # Leaked SGR click/move/wheel-down as key chars too.
            for ch in "[<0;10;5M[<35;11;5M[<65;10;5m":
                await pilot.press(ch)
            await pilot.pause()
            assert box.text == "", repr(box.text)
            app._busy = False
    asyncio.run(go())


def test_self_heal_clears_prefilled_fragments_and_typing_survives():
    async def go():
        app = _deck()
        async with app.run_test(size=(120, 32)) as pilot:
            await pilot.pause()
            box = app.query_one("#composer")
            # Fragments already in the composer auto-clear (interval heal).
            box.text = AHMI_LEAK
            await pilot.pause(0.7)
            assert box.text == "", repr(box.text)
            # Legit typing that merely resembles fragments survives:
            # brackets, code, numbers, semicolons.
            for ch in "arr[0] = [1;2]":
                await pilot.press(ch)
            await pilot.pause(0.6)
            assert box.text == "arr[0] = [1;2]", repr(box.text)
            box.text = ""
            for ch in "hunt 127.0.0.1:5001":
                await pilot.press(ch)
            await pilot.pause(0.6)
            assert box.text == "hunt 127.0.0.1:5001", repr(box.text)
    asyncio.run(go())
