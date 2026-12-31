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


_MOUSE_SEQ = re.compile(
    r"(?:\x1b)?\[<\d{1,3};\d{1,4};\d{1,4}[Mm]"
    r"|(?:\x1b)?\[M.{3}"          # legacy X10 mouse report
    r"|(?:\x1b)?\[\d{1,3};\d{1,4};\d{1,4}[Mm]"  # SGR w/o '<'
    r"|\d{1,3};\d{1,4}M")  # leaked fragment '129;27M'


def strip_mouse_sequences(text: str) -> str:
    """Remove terminal mouse-report escape sequences (SGR/X10) that some
    terminals (Kali in Windows Terminal) leak into input as literal text
    like '[<35;112;31M'. Mouse must never type into the composer."""
    return _MOUSE_SEQ.sub("", text or "")


class ChatBox(TextArea):
    """Bordered multiline composer: Enter sends, Ctrl+J inserts a newline."""

    class Submitted(Message):
        def __init__(self, box: "ChatBox") -> None:
            self.box = box
            super().__init__()

    def __init__(self) -> None:
        super().__init__(id="composer", show_line_numbers=False, soft_wrap=True)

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

    async def _on_key(self, event) -> None:
        # Swallow leaked mouse-report fragments whole; never type them.
        ch = getattr(event, "character", None) or ""
        if ch and strip_mouse_sequences(ch) != ch:
            event.prevent_default()
            event.stop()
            return
        if event.key == "enter":
            event.prevent_default()
            event.stop()
            self.post_message(self.Submitted(self))
            return
        if event.key == "ctrl+j":
            event.prevent_default()
            event.stop()
            self.insert("\n")
            return
        await super()._on_key(event)


class ChatApp(App):
    """The zeroday chat surface.

    Mouse capture is OFF by default: in Kali/Windows Terminal, SGR mouse
    reports leaked into the composer as typed numbers. Keyboard scrolls.
    """

    def run(self, *args, mouse: bool = False, **kwargs):
        return super().run(*args, mouse=mouse, **kwargs)

    CSS = CSS
    TITLE = "zeroday chat"
    BINDINGS = [Binding("ctrl+c", "quit", "quit", show=False)]

    def __init__(self, brain=None) -> None:
        super().__init__()
        self._brain = brain       # injected in tests; built from config otherwise
        self._busy = False
        self._turn_n = 0

    # ------------------------------------------------------------ layout

    def compose(self) -> ComposeResult:
        yield Static(id="header", markup=True)
        with VerticalScroll(id="transcript"):
            pass
        with Container(id="composer-wrap"):
            yield ChatBox()
        yield Static(f"Enter send · Ctrl+J newline · Ctrl+C quit",
                     id="hintline")

    def on_mount(self) -> None:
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

    def _system_row(self, text: str) -> None:
        row = Static(f"[{MUTED}]{text}[/]", classes="sys-row", markup=True)
        t = self.query_one("#transcript", VerticalScroll)
        t.mount(row)
        t.scroll_end(animate=False)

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
        t = self.query_one("#transcript", VerticalScroll)
        t.mount(label, body)
        t.scroll_end(animate=False)
        return body

    def _update_turn(self, body: Static, text: str) -> None:
        body._raw = text  # type: ignore[attr-defined]
        body.update(RichMarkdown(text or "…"))
        self.query_one("#transcript", VerticalScroll).scroll_end(animate=False)

    def _fail_turn(self, body: Static, draft: str, msg: str) -> None:
        """Show the actionable error where the reply would appear, then give
        the user their draft back — a failure never costs the message."""
        body._raw = f"⚠ {msg}"  # type: ignore[attr-defined]
        body.update(Text(f"⚠ {msg}", style="#FF6B6B"))
        box = self.query_one("#composer", ChatBox)
        box.text = draft
        box.focus()
        self.query_one("#transcript", VerticalScroll).scroll_end(animate=False)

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
            for delta in brain.stream_chat(messages, temperature=0.3,
                                           max_tokens=800):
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
        self.query_one("#composer", ChatBox).focus()


def main(argv: list[str] | None = None) -> int:
    """`zeroday chat` — agent chat by default, pure conversation with --pure.

    Agent mode opens the operations deck wired to the unified AgentChat
    controller (every module reachable in plain words, approval-gated).
    ``--pure`` preserves the original tool-less conversation surface above.
    Optional positional target / ``--source DIR`` pin the session context.
    """
    argv = list(argv or [])
    if "--pure" in argv:
        ChatApp().run()  # pragma: no cover - interactive entry point
        return 0
    target = None
    source = None
    session_id = "default"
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
    Deck(target=target, source_root=source,
         session_id=session_id).run()  # pragma: no cover - interactive
    return 0
