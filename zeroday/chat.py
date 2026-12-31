"""zeroday chat — pure conversation. No tools, no shell, no agent runtime.

The only capability this surface has is talking to the configured LLM over
the OpenAI-compatible chat API (DeepSeek by default). By construction it
cannot run commands, read files, or touch the engagement engine: no
ToolExecutor, no PentestAgent, no subprocess is imported or referenced here.

Layout (Hermes-pattern, chat-only):

* compact one-line header — ``zeroday chat · provider · model``
* center: scrollable transcript, labeled You / zeroday turns, wrapped text,
  code blocks rendered legibly (Rich markdown)
* bottom: a bordered multiline composer, focused on launch — Enter sends,
  Ctrl+J inserts a newline, and the shortcuts are always visible
* replies stream into ONE assistant message; the composer stays pinned
  through streaming, scrolling and resizes; a failed request shows a short
  actionable error in place of the reply and restores the user's draft.
"""

from __future__ import annotations

import re
import time

from rich.markdown import Markdown as RichMarkdown
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, VerticalScroll
from textual.message import Message
from textual.widgets import Static, TextArea

from .tui_theme import ACCENT, MUTED, PRIMARY, TEXT

CSS = """
Screen { background: #101014; color: #FFF8DC; }
#header { height: 1; background: #1a1a2e; padding: 0 1; }
#transcript { padding: 1 2 0 2; }
.turn-label { height: 1; }
.turn { height: auto; padding: 0 0 1 0; }
.sys-row { height: auto; padding: 0 0 0 0; }
#composer-wrap { height: 6; padding: 0 1; }
#composer { height: 5; border: solid #CD7F32; background: #101014; }
#hintline { height: 1; background: #1a1a2e; padding: 0 1; }
"""

_DEEPSEEK_MODELS = ("deepseek-chat", "deepseek-reasoner")

_KEY_RE = re.compile(r"(?:sk|pk|ghp|xox[baprs])[-_][A-Za-z0-9_\-]{4,}")

_SYSTEM = (
    "You are zeroday chat — a concise, helpful assistant. Plain answers; "
    "use fenced code blocks for code. You have no tools and no shell access."
)


def _actionable(err: str | None) -> str:
    """Map a raw failure to a short, actionable, credential-free message."""
    e = _KEY_RE.sub("sk-…", str(err or "no response"))
    low = e.lower()
    if "401" in e or "unauthorized" in low or "authentication" in low:
        return ("the provider rejected the API key (401 Unauthorized). Check "
                "the DeepSeek API key and provider settings — run "
                "`zeroday setup` or edit ~/.zeroday/config.json.")
    if "404" in e:
        return ("endpoint or model not found (404). Check the base URL "
                "(https://api.deepseek.com) and model (deepseek-chat) — "
                "run `zeroday setup`.")
    if "timed out" in low or "timeout" in low:
        return "the request timed out — check the network and try again."
    if "connection" in low or "resolve" in low or "unreachable" in low:
        return "can't reach the provider — check the network and base URL."
    return f"something failed ({e[:100]}). Try again, or run `zeroday doctor`."


def validate_brain(brain) -> list[str]:
    """Validate the resolved chat settings before any request is sent.

    Returns human-readable warnings; corrects what is safely correctable
    (unsupported DeepSeek model falls back to deepseek-chat). Key material is
    never included in warnings.
    """
    warnings = list(getattr(brain, "config_warnings", []) or [])
    if getattr(brain, "provider", "") == "deepseek":
        if getattr(brain, "model", "") not in _DEEPSEEK_MODELS:
            warnings.append(
                f"model {getattr(brain, 'model', '')!r} is not a known DeepSeek "
                f"model ({', '.join(_DEEPSEEK_MODELS)}) — using deepseek-chat")
            brain.model = "deepseek-chat"
    if not getattr(brain, "enabled", False):
        warnings.append("no API key configured — run `zeroday setup` to add "
                        "the provider and key")
    return warnings


# EVERY SGR variant: any button (0 click, 35 move, 64/65 wheel, ...),
# any coordinates, press M / release m, doubled terminators ('...21MM'
# when a fragment interleaves), bare reports whose '[<' was eaten
# ('64;92;19M'), partial fragments ('7;20M'), and truncated tails
# ('[<64;95' at end of text — the rest never arrived).
_MOUSE_SEQ = re.compile(
    r"(?:\x1b)?\[<\d{1,4};\d{1,5};\d{1,5}[Mm]+"
    r"|(?:\x1b)?\[M.{3}"          # legacy X10 mouse report
    r"|(?:\x1b)?\[\d{1,4};\d{1,5};\d{1,5}[Mm]+"  # SGR w/o '<'
    r"|\d{1,4};\d{1,5};\d{1,5}[Mm]+"   # bare '64;92;19M'
    r"|\d{1,4};\d{1,5}[Mm]+"            # leaked fragment '7;20M'
    r"|(?:\x1b)?\[<\d*(?:;\d*){0,2}$")  # truncated tail '[<64;95'

# Other terminal escape fragments that must never type into the composer:
# bracketed-paste markers, and *runs* of arrow-key fragments. With mouse
# capture off, Windows Terminal alternate-scroll turns wheel turns into
# ESC[A / ESC[B; when the ESC is eaten the composer sees '[A[A[B[B...'.
# A single '[A' inside pasted code is legitimate text and is preserved;
# only runs of 2+ fragments (or a string that is nothing but fragments)
# are stripped here. Key-event leaks are handled in ChatBox._on_key.
_TERM_SEQ = re.compile(
    r"\x1b\[[0-9;:<=>?]*[ -/]*[@-~]"            # any real CSI (ESC present)
    r"|(?:\x1b)?\[20[01]~"                       # bracketed paste on/off
    r"|(?:\x1b\[[ABCD]|\x1bO[ABCD])+"           # real CSI/SS3 arrows
    # Kitty keyboard protocol + general CSI with ESC eaten (Ahmi photo
    # 2026-12-31: '[107;;107u[100;;100u' typed into the composer).
    # Param-CSI shape only: a ';'/':' separator or a private marker
    # (<=>?) must be present, and the final is a letter/@/~ — never
    # ']', so pasted code 'arr[0]' / '[1;2]' / '[A]' survives.
    r"|\[[<=>?][0-9][0-9;:]*[ -/]*[@A-Za-z~]"   # [?25l [>4;1m [?1u
    r"|\[\d+(?:[:;][0-9:;]*)+[ -/]*[@A-Za-z~]"  # [107;;107u [1;5A
    r"|\[\d+u"                                  # kitty plain [97u
    r"|(?:\[[ABCD]){2,}"                       # leaked '[A[A[B' runs
    r"|(?:O[ABCD]){3,}")                       # leaked SS3 runs


def strip_mouse_sequences(text: str) -> str:
    """Remove terminal mouse/escape sequences that some terminals (Kali in
    Windows Terminal) leak into input as literal text like
    '[<35;112;31M' or '[A[A[B'. Mouse/scroll must never type into the
    composer. A lone '[A' in pasted code survives (see _TERM_SEQ)."""
    text = _TERM_SEQ.sub("", text or "")
    text = _MOUSE_SEQ.sub("", text)
    if re.fullmatch(r"(?:\[[ABCD]|O[ABCD])+", text.strip()):
        return ""
    return text


def disable_hover_tracking(app) -> bool:
    """Stop any-event mouse tracking (mode 1003) at the source.

    Textual's driver enables ``\\x1b[?1003h`` (ANY-event tracking), so the
    terminal emits an SGR mouse report for every pointer MOVE, not just
    clicks/wheel. On setups where those reports leak as input (Kali in
    Windows Terminal), merely moving the pointer over the chat types
    numbers ('35;79;24M[<35;80;24M...') into the composer — the
    cross-key recognizer in ChatBox is only a net; this turns the flood
    off at the tap. Hover is unneeded: clicks, wheel and scrollbar drags
    only require modes 1000 (clicks) + 1002 (button-event tracking), so
    1003 goes OFF and 1002 goes ON. The driver's own enable method is
    instance-wrapped so a suspend/resume re-enable re-applies the fix.
    Safe no-op on drivers without escape-sequence mouse setup (win32).
    """
    driver = getattr(app, "_driver", None)
    enable = getattr(driver, "_enable_mouse_support", None)
    write = getattr(driver, "write", None)
    flush = getattr(driver, "flush", None)
    if driver is None or not callable(enable) or not callable(write):
        return False

    def _apply() -> None:
        try:
            write("\x1b[?1003l")   # any-event OFF: hover reports nothing
            write("\x1b[?1002h")   # button-event ON: drags still tracked
            if callable(flush):
                flush()
        except Exception:
            pass

    def _enable_without_hover():
        enable()
        _apply()

    try:
        driver._enable_mouse_support = _enable_without_hover
    except Exception:
        pass
    _apply()
    return True


class ScrollFollow:
    """Auto-follow-tail for a VerticalScroll transcript.

    Follows new rows while the user is at the bottom; when the user has
    scrolled up to read history, new rows do NOT yank the view down —
    they are counted ('▼ N new steps') until the user returns to the
    bottom, which resumes following.
    """

    _follow_tail = True
    _new_steps = 0

    @staticmethod
    def _at_bottom(t) -> bool:
        try:
            # Destination, not the animated offset (which lags behind).
            pos = float(t.scroll_target_y)
            return t.max_scroll_y <= 0 or pos >= t.max_scroll_y - 2
        except Exception:
            return True

    def _maybe_follow(self, t, force: bool = False) -> None:
        """Call AFTER mounting/updating a row."""
        if t is None:
            return
        if force or self._follow_tail:
            self._follow_tail = True
            self._new_steps = 0
            t.scroll_end(animate=False)
        else:
            self._new_steps += 1

    def _before_row(self, t) -> None:
        """Call BEFORE mounting a row: if the user is not at the bottom,
        they are reading history — pause following."""
        if t is not None and not self._at_bottom(t):
            self._follow_tail = False

    def _user_scroll(self, t, action: str) -> None:
        """Apply a user scroll action and update follow state."""
        if t is None:
            return
        if action == "page_up":
            t.scroll_page_up(animate=False)
        elif action == "page_down":
            t.scroll_page_down(animate=False)
        elif action == "line_up":
            t.scroll_relative(y=-3, animate=False)
        elif action == "line_down":
            t.scroll_relative(y=3, animate=False)
        elif action == "top":
            t.scroll_home(animate=False)
        elif action == "bottom":
            t.scroll_end(animate=False)
        # scroll_* applies on refresh, so decide by action now and
        # re-check the real position after refresh.
        if action in ("page_up", "line_up", "top"):
            if t.max_scroll_y > 0:
                self._follow_tail = False
        elif action == "bottom":
            self._follow_tail = True
            self._new_steps = 0
        else:  # page_down / line_down: resume only if bottom reached
            self._follow_tail = False
            refresh = getattr(self, "call_after_refresh", None)
            if refresh is not None:
                refresh(lambda: self._sync_follow(t))

    def _after_native_scroll(self, t) -> None:
        if self._at_bottom(t):
            self._follow_tail = True
            self._new_steps = 0
        elif t.max_scroll_y > 0:
            self._follow_tail = False

    def _sync_follow(self, t) -> None:
        """Resume following if the user scrolled back to the bottom by
        any route (native wheel over the transcript, scrollbar drag)."""
        if t is not None and not self._follow_tail and self._at_bottom(t):
            self._follow_tail = True
            self._new_steps = 0


class ChatBox(TextArea):
    """Bordered multiline composer: Enter sends, Ctrl+J inserts a newline.

    Scroll keys are intercepted HERE, in the focused widget — TextArea's
    own bindings (pageup = cursor_page_up, up/down/home/end = cursor)
    otherwise swallow them before app bindings ever see them, which is
    why PgUp/PgDn didn't scroll the chat. PgUp/PgDn always scroll the
    transcript; Up/Down/Home/End scroll it when the composer is empty
    (multiline editing untouched otherwise); Ctrl+Up/Down/Home/End
    always scroll.

    Mouse-leak defence (Ahmi, Kali in Windows Terminal, 2026-12-31):
    during a hunt the wheel arrived as literal key characters —
    '[<64;92;19M[<64;107;20M7;20M...' typed into the composer. Root
    cause: the old _on_key sanitized ONE character at a time, and
    '[', '<', '6', '4', ';' each pass strip_mouse_sequences unchanged,
    so the sequence assembled itself in the composer even though the
    whole-string regex covered it (insert()/paste were fine). The fix
    is a STATEFUL cross-key recognizer: characters that could start an
    SGR/CSI/SS3/fragment sequence are buffered (never inserted) until
    the terminator proves it is a mouse report (swallowed; wheel
    buttons 64/65 scroll the chat) or a mismatch/timeout proves it is
    typing (flushed literally, so '[hello' and 'arr[0]' still work).
    A post-insert self-heal re-strips the full composer text as a
    second layer, so fragments already sitting in the box auto-clear.
    """

    class Submitted(Message):
        def __init__(self, box: "ChatBox") -> None:
            self.box = box
            super().__init__()

    class ScrollChat(Message):
        def __init__(self, action: str) -> None:
            self.action = action
            super().__init__()

    # A '[' (or SS3 'O') immediately followed (<60ms) by A/B/C/D is a
    # leaked arrow-key fragment from alternate-scroll, not typing.
    _FRAG_WINDOW_S = 0.06
    # Buffered potential-sequence chars resolve after this long with no
    # next key: mouse-shaped buffers drop, plain typing flushes.
    _SEQ_TIMEOUT_S = 0.4
    # A stray 'M'/'m' this soon after a swallowed mouse report is the
    # doubled terminator ('...21MM[<...'), not typing.
    _STRAY_M_WINDOW_S = 0.3

    # Complete leaked sequences (ESC eaten) and their prefixes.
    _SEQ_COMPLETE = re.compile(
        r"\[<\d{1,4};\d{1,5};\d{1,5}[Mm]"      # SGR mouse, any button
        r"|\[\d{1,4};\d{1,5};\d{1,5}[Mm]"      # SGR w/o '<'
        r"|\[M.{3}"                            # X10 mouse
        r"|\[20[01]~"                          # bracketed paste
        r"|\[\d{1,3}(?:;\d{1,3})*[ABCDHF~]"    # CSI keys [1;5A [5~ [H
        # Kitty keyboard CSI-u + general CSI finals (ESC eaten):
        # '[107;;107u' (key release), '[?25l', '[>4;1m', '[1;2P'.
        # Requires a ';'/':' separator or private marker, final is a
        # letter/@/~ (never ']'), so typed '[1;2]' and '[hello'
        # still flush as literal code/text.
        r"|\[[<=>?][0-9][0-9;:]*[ -/]*[@A-Za-z~]"
        r"|\[\d+(?:[:;][0-9:;]*)+[ -/]*[@A-Za-z~]"
        r"|\[\d+u"                            # kitty plain [97u
        r"|\[[ABCDHFZ]"                        # bare CSI arrow/home/end/tab
        r"|\d{1,4};\d{1,5}[Mm]")               # bare fragment '7;20M'
    _SEQ_PREFIX = re.compile(
        r"\[<(\d*(;\d*){0,2})?"
        r"|\[[<=>?][0-9;:]*[ -/]?"
        r"|\[\d*(?:[:;][0-9:;]*)?[ -/]?"
        r"|\[M.{0,2}"
        r"|\["
        r"|\d+(;\d*)?")
    _SGR_BUTTON = re.compile(r"\[<?(\d{1,4});")

    def __init__(self) -> None:
        super().__init__(id="composer", show_line_numbers=False, soft_wrap=True)
        self._frag_char = ""
        self._frag_at = 0.0
        self._seq_buf = ""
        self._seq_timer = None
        self._last_mouse_at = 0.0
        self._seq_empty = True
        self._seq_started_at = 0.0

    # ------------------------------------------------------ self-heal

    def on_mount(self) -> None:
        # Second layer: fragments that somehow landed in the composer
        # (assembled before this fix, IME, driver quirks) auto-clear.
        self.set_interval(0.5, self._heal)

    def _heal(self) -> None:
        try:
            text = self.text
        except Exception:
            return
        cleaned = strip_mouse_sequences(text)
        if cleaned != text:
            self.text = cleaned
            try:
                lines = cleaned.split("\n")
                self.cursor_location = (len(lines) - 1, len(lines[-1]))
            except Exception:
                pass

    def insert(self, text, *args, **kwargs):
        return super().insert(strip_mouse_sequences(str(text)), *args, **kwargs)

    async def _on_paste(self, event) -> None:
        text = strip_mouse_sequences(getattr(event, "text", "") or "")
        if text != getattr(event, "text", ""):
            event.prevent_default()
            event.stop()
            if text:
                self.insert(text)
            return
        await super()._on_paste(event)

    # ------------------------------------------- cross-key recognizer

    def _seq_is_prefix(self, buf: str) -> bool:
        return bool(self._SEQ_PREFIX.fullmatch(buf))

    def _seq_complete(self, buf: str) -> bool:
        return bool(self._SEQ_COMPLETE.fullmatch(buf))

    def _arm_seq_timer(self) -> None:
        if self._seq_timer is not None:
            try:
                self._seq_timer.stop()
            except Exception:
                pass
        try:
            self._seq_timer = self.set_timer(
                self._SEQ_TIMEOUT_S, self._seq_timeout)
        except Exception:
            self._seq_timer = None

    def _seq_timeout(self) -> None:
        self._seq_timer = None
        self._resolve_seq_buf()

    def _resolve_seq_buf(self) -> None:
        """Timeout/mismatch: mouse-shaped buffers drop ('[<64;95'
        truncated tail); plain typing flushes literally ('[', '2026')."""
        buf, self._seq_buf = self._seq_buf, ""
        if not buf:
            return
        if re.fullmatch(r"\[<\d.*|\[\d+(?:[:;][0-9:;]*)+|\d+;\d+",
                        buf, re.DOTALL) and (
                re.match(r"\[<\d", buf)
                # '[107;;107' — empty-param kitty shape is never code.
                or re.fullmatch(r"\[\d+;;[0-9;]*", buf)
                or time.monotonic() - self._last_mouse_at
                <= self._STRAY_M_WINDOW_S + self._SEQ_TIMEOUT_S):
            return  # truncated mouse/kitty report — never type it
        # Bypass insert()'s strip: this is proven-literal typing.
        TextArea.insert(self, buf)

    def _swallow_seq(self, buf: str) -> None:
        self._seq_buf = ""
        self._last_mouse_at = time.monotonic()
        m = self._SGR_BUTTON.match(buf)
        button = int(m.group(1)) if m else None
        if button == 64 or buf in ("[A", "[1;5A"):
            self.post_message(self.ScrollChat("line_up"))
        elif button == 65 or buf in ("[B", "[1;5B"):
            self.post_message(self.ScrollChat("line_down"))
        elif buf == "[A":
            self.post_message(self.ScrollChat("line_up"))
        elif buf == "[B":
            self.post_message(self.ScrollChat("line_down"))

    def _feed_seq_char(self, ch: str) -> bool:
        """Feed one printable char to the recognizer. True = consumed
        (buffered or swallowed); False = not sequence-shaped, type it."""
        now = time.monotonic()
        if self._seq_buf:
            candidate = self._seq_buf + ch
            if re.fullmatch(r"\[[ABCDHFZ]", candidate) and not (
                    self._seq_empty or now - self._seq_started_at
                    <= self._FRAG_WINDOW_S * 2):
                # Slow-typed '[A' after real text is code, not a leak.
                self._resolve_seq_buf()
                return self._feed_seq_char(ch)
            if self._seq_complete(candidate):
                self._swallow_seq(candidate)
                return True
            if self._seq_is_prefix(candidate):
                self._seq_buf = candidate
                self._arm_seq_timer()
                return True
            # Mismatch: resolve what we held, then judge ch afresh.
            self._resolve_seq_buf()
            return self._feed_seq_char(ch)
        # Stray doubled terminator right after a mouse report.
        if ch in "Mm" and now - self._last_mouse_at <= \
                self._STRAY_M_WINDOW_S and self._last_mouse_at:
            self._last_mouse_at = now
            return True
        if ch == "[":
            self._seq_buf = ch
            self._seq_empty = not self.text.strip()
            self._seq_started_at = now
            self._arm_seq_timer()
            return True
        # Bare fragment '7;20M': only start buffering digits when the
        # composer is empty or a mouse report just landed — mid-text
        # numbers type normally (self-heal covers assembled fragments).
        if ch.isdigit() and (not self.text.strip()
                             or now - self._last_mouse_at
                             <= self._STRAY_M_WINDOW_S + 0.2):
            self._seq_buf = ch
            self._seq_empty = not self.text.strip()
            self._seq_started_at = now
            self._arm_seq_timer()
            return True
        return False

    def _scroll(self, event, action: str) -> None:
        event.prevent_default()
        event.stop()
        self.post_message(self.ScrollChat(action))

    async def _on_key(self, event) -> None:
        key = event.key
        ch = getattr(event, "character", None) or ""
        now = time.monotonic()
        # Printable chars go through the cross-key recognizer FIRST —
        # before the composer can insert them one by one. (Escape-key
        # named keys have no printable character and fall through.)
        if ch and len(ch) == 1 and ch.isprintable() and \
                key not in ("enter", "tab"):
            # SS3 leak 'OA'/'OB': 'O' was inserted as a letter; the
            # A/B right after it (burst, or lone 'O' in empty box)
            # proves the pair was an arrow fragment.
            lone_o = (self._frag_char == "O"
                      and self.text.strip() == "O")
            if ch in "ABCD" and self._frag_char == "O" and (
                    now - self._frag_at <= self._FRAG_WINDOW_S or lone_o):
                self._frag_char = ""
                event.prevent_default()
                event.stop()
                self.action_delete_left()
                if ch == "A":
                    self.post_message(self.ScrollChat("line_up"))
                elif ch == "B":
                    self.post_message(self.ScrollChat("line_down"))
                return
            if self._feed_seq_char(ch):
                event.prevent_default()
                event.stop()
                self._frag_char = ""
                return
            self._frag_char = "O" if ch == "O" else ""
            self._frag_at = now
            await super()._on_key(event)
            self._heal()
            return
        # Non-printable key: resolve any buffered prefix first so
        # Enter submits literal typing, not a held-back '['.
        if self._seq_buf:
            self._resolve_seq_buf()
        if key == "escape":
            event.prevent_default()
            event.stop()
            return
        if key == "enter":
            event.prevent_default()
            event.stop()
            self._heal()
            self.post_message(self.Submitted(self))
            return
        if key == "ctrl+j":
            event.prevent_default()
            event.stop()
            self.insert("\n")
            return
        # --- transcript scrolling (see class docstring) ---
        if key == "pageup":
            return self._scroll(event, "page_up")
        if key == "pagedown":
            return self._scroll(event, "page_down")
        if key == "ctrl+up":
            return self._scroll(event, "line_up")
        if key == "ctrl+down":
            return self._scroll(event, "line_down")
        if key == "ctrl+home":
            return self._scroll(event, "top")
        if key == "ctrl+end":
            return self._scroll(event, "bottom")
        if not self.text.strip():
            if key == "up":
                return self._scroll(event, "line_up")
            if key == "down":
                return self._scroll(event, "line_down")
            if key == "home":
                return self._scroll(event, "top")
            if key == "end":
                return self._scroll(event, "bottom")
        await super()._on_key(event)
        self._heal()


class ChatApp(ScrollFollow, App):
    """The zeroday chat surface.

    Mouse capture is ON: the wheel then arrives as proper mouse-scroll
    events and scrolls the transcript (Robo/Hermes behaviour). Capture
    OFF was worse — Windows Terminal alternate-scroll turned wheel
    turns into arrow-key fragments ('[A[A[B') typed into the composer.
    Any escape fragment that still leaks is stripped in ChatBox.
    """

    def run(self, *args, mouse: bool = True, **kwargs):
        return super().run(*args, mouse=mouse, **kwargs)

    CSS = CSS
    TITLE = "zeroday chat"
    BINDINGS = [Binding("ctrl+c", "interrupt_or_quit", "stop/quit",
                        show=False)]

    def __init__(self, brain=None) -> None:
        super().__init__()
        self._brain = brain       # injected in tests; built from config otherwise
        self._busy = False
        self._ctrl_c_at = 0.0
        self._stream_cancel = False
        self._turn_n = 0

    def action_interrupt_or_quit(self) -> None:
        """Ctrl+C: stop the stream first; idle double-press quits."""
        import time as _time
        if self._busy:
            if self._stream_cancel:
                self.exit()
                return
            self._stream_cancel = True
            self._system_row("⊘ stopping… (Ctrl+C again to quit)")
            return
        now = _time.monotonic()
        if now - self._ctrl_c_at <= 2.5:
            self.exit()
            return
        self._ctrl_c_at = now
        self._system_row("Press Ctrl+C again to quit.")

    # ------------------------------------------------------------ layout

    def compose(self) -> ComposeResult:
        yield Static(id="header", markup=True)
        with VerticalScroll(id="transcript"):
            pass
        with Container(id="composer-wrap"):
            yield ChatBox()
        yield Static("Enter send · Ctrl+J newline · wheel/PgUp/PgDn scroll"
                     " · Ctrl+C stop · Ctrl+C×2 quit", id="hintline")

    def on_mount(self) -> None:
        disable_hover_tracking(self)  # hover must never type numbers
        brain = self._get_brain()
        warnings = validate_brain(brain)
        self._paint_header(brain)
        for w in warnings:
            self._system_row(f"⚠ {w}")
        self._add_turn("assistant", "How can I help you?")
        self.query_one("#composer", ChatBox).focus()

    def _paint_header(self, brain) -> None:
        provider = getattr(brain, "provider", "") or "none"
        model = getattr(brain, "model", "") or "deterministic"
        self.query_one("#header", Static).update(
            f"[bold {PRIMARY}]zeroday chat[/] [{MUTED}]·[/] "
            f"[{TEXT}]{provider}[/] [{MUTED}]·[/] [{TEXT}]{model}[/]")

    # ------------------------------------------------------------ transcript

    def _transcript(self) -> VerticalScroll:
        return self.query_one("#transcript", VerticalScroll)

    def on_chat_box_scroll_chat(self, event: ChatBox.ScrollChat) -> None:
        self._user_scroll(self._transcript(), event.action)

    def on_key(self, event) -> None:
        # Bubble-phase belt: whatever reached the composer, heal it.
        try:
            self.query_one("#composer", ChatBox)._heal()
        except Exception:
            pass

    def on_mouse_scroll_up(self, event) -> None:
        self._wheel(event, "line_up")

    def on_mouse_scroll_down(self, event) -> None:
        self._wheel(event, "line_down")

    def _wheel(self, event, action: str) -> None:
        # Over the transcript, VerticalScroll already scrolled natively;
        # anywhere else (composer/header) route the wheel to the chat.
        t = self._transcript()
        x = getattr(event, "screen_x", None)
        y = getattr(event, "screen_y", None)
        if x is None or not t.region.contains(int(x), int(y)):
            self._user_scroll(t, action)
        else:
            # Native scroll applied on refresh; then pause/resume follow.
            self.call_after_refresh(lambda: self._after_native_scroll(t))

    def _system_row(self, text: str) -> None:
        row = Static(f"[{MUTED}]{text}[/]", classes="sys-row", markup=True)
        t = self._transcript()
        self._before_row(t)
        t.mount(row)
        self._maybe_follow(t)

    def _add_turn(self, role: str, text: str = "") -> Static:
        """Mount a labeled turn; returns the body widget for updates.

        The body's ``_raw`` attribute always holds the plain text — tests and
        copy-support read it without unparsing the rendered markdown.
        """
        self._turn_n += 1
        if role == "user":
            label = Static(f"[bold {PRIMARY}]You[/]", classes="turn-label",
                           markup=True)
            body = Static(Text(text), classes="turn")
        else:
            label = Static(f"[bold {ACCENT}]zeroday[/]", classes="turn-label",
                           markup=True)
            body = Static(RichMarkdown(text or "…"), classes="turn")
        body._raw = text  # type: ignore[attr-defined]
        t = self._transcript()
        self._before_row(t)
        t.mount(label, body)
        self._maybe_follow(t, force=(role == "user"))
        return body

    def _update_turn(self, body: Static, text: str) -> None:
        body._raw = text  # type: ignore[attr-defined]
        t = self._transcript()
        self._before_row(t)
        body.update(RichMarkdown(text or "…"))
        self._maybe_follow(t)

    def _fail_turn(self, body: Static, draft: str, msg: str) -> None:
        """Show the actionable error where the reply would appear, then give
        the user their draft back — a failure never costs the message."""
        body._raw = f"⚠ {msg}"  # type: ignore[attr-defined]
        body.update(Text(f"⚠ {msg}", style="#FF6B6B"))
        box = self.query_one("#composer", ChatBox)
        box.text = draft
        box.focus()
        self._maybe_follow(self._transcript())

    # ------------------------------------------------------------ input

    def on_chat_box_submitted(self, event: ChatBox.Submitted) -> None:
        if self._busy:
            return
        text = event.box.text.strip()
        if not text:
            return
        event.box.text = ""
        self._add_turn("user", text)
        body = self._add_turn("assistant")
        self._busy = True
        self._reply(text, body)

    # ------------------------------------------------------------ reply

    def _get_brain(self):
        if self._brain is None:
            from .config import apply_llm_config, load_config
            from .llm import LLM
            apply_llm_config(load_config())
            # Single engine, single attempt — no router, so a 401 is never
            # retried behind the user's back.
            self._brain = LLM(timeout=30.0)
        return self._brain

    @work(thread=True)
    def _reply(self, text: str, body: Static) -> None:
        brain = self._get_brain()
        try:
            if not getattr(brain, "enabled", False):
                self.call_from_thread(
                    self._fail_turn, body, text,
                    "no API key configured — run `zeroday setup` to add the "
                    "provider and key")
                return
            messages = [{"role": "system", "content": _SYSTEM},
                        {"role": "user", "content": text}]
            parts: list[str] = []
            self._stream_cancel = False
            for delta in brain.stream_chat(messages, temperature=0.3,
                                           max_tokens=800):
                if self._stream_cancel:
                    parts.append("\n⊘ stopped (Ctrl+C)")
                    break
                parts.append(delta)
                self.call_from_thread(self._update_turn, body, "".join(parts))
            final = "".join(parts).strip()
            if final:
                self.call_from_thread(self._update_turn, body, final)
            else:
                reason = getattr(brain, "last_error", None)
                self.call_from_thread(self._fail_turn, body, text,
                                      _actionable(reason))
        except Exception as e:  # defensive: a chat failure never kills the app
            self.call_from_thread(self._fail_turn, body, text,
                                  _actionable(f"{type(e).__name__}: {e}"))
        finally:
            self.call_from_thread(self._set_idle)

    def _set_idle(self) -> None:
        self._busy = False
        self._stream_cancel = False
        self.query_one("#composer", ChatBox).focus()


def main(argv: list[str] | None = None) -> int:
    """`zeroday chat` — agent chat by default, pure conversation with --pure.

    Agent mode opens the operations deck wired to the unified AgentChat
    controller (every module reachable in plain words; autonomous approvals by default — dangerous only).
    ``--pure`` preserves the original tool-less conversation surface above.
    Optional positional target / ``--source DIR`` pin the session context.
    """
    argv = list(argv or [])
    if argv and argv[0] in ("-h", "--help", "help"):
        print("usage: zeroday chat [target] [--source DIR] "
              "[--session ID] [--approval-mode "
              "autonomous|smart|manual] [--yolo] [--pure]")
        return 0
    if "--pure" in argv:
        ChatApp().run()  # pragma: no cover - interactive entry point
        return 0
    target = None
    source = None
    session_id = "default"
    approval_mode = None
    rest: list[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--agent":
            i += 1
        elif a == "--source" and i + 1 < len(argv):
            source = argv[i + 1]
            i += 2
        elif a == "--session" and i + 1 < len(argv):
            session_id = argv[i + 1]
            i += 2
        elif a.startswith("--source="):
            source = a.split("=", 1)[1]
            i += 1
        elif a.startswith("--session="):
            session_id = a.split("=", 1)[1]
            i += 1
        elif a in ("--yolo", "--no-approval"):
            approval_mode = "autonomous"
            i += 1
        elif a == "--approval-mode" and i + 1 < len(argv):
            approval_mode = argv[i + 1]
            i += 2
        elif a.startswith("--approval-mode="):
            approval_mode = a.split("=", 1)[1]
            i += 1
        else:
            rest.append(a)
            i += 1
    if rest:
        target = rest[0]
        if "://" not in target:
            target = "http://" + target
    from .config import apply_llm_config, load_config
    apply_llm_config(load_config())
    from .tui import Deck
    Deck(target=target, source_root=source, session_id=session_id,
         approval_mode=approval_mode).run()  # pragma: no cover
    return 0
