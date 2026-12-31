"""zeroday deck — Chat · Activity · composer. The screen `zeroday` opens.

Layout (Hermes-pattern palette, three visible areas):

* **Header** — one line: ``zeroday · provider · model · state``.
* **Chat** — the scrollable transcript (center). Turns are labeled
  ``You`` / ``Assistant``; the user's message appears immediately and the
  reply streams into a single assistant turn. Hunt findings arrive as
  severity-dotted rows.
* **Activity** — a tree (Textual ``Tree``) beside Chat on wide terminals,
  toggled with Tab on narrow ones. One expandable entry per submitted
  message; each child row is an observable step with a state (Queued,
  Running, Waiting, Completed, Failed, Skipped, Cancelled), elapsed time,
  and a short result. Driven by REAL events: chat steps track the actual
  request lifecycle; hunt steps are emitted by ``PentestAgent._phase`` via
  the ``on_event`` hook. Reasoning text, keys and payloads are never shown.
* **Composer** — bordered multiline box pinned to the bottom, focused on
  launch. Enter sends, Ctrl+J inserts a newline; the footer shows the
  shortcuts plus the current activity. A failed request restores the draft.

Hunts run in worker threads with stdout captured into the transcript (no
screen bleed); the 24/7 scheduler lives in a daemon thread. Ctrl+C quits,
Ctrl+L clears the chat, Tab toggles the Activity tree.
"""

from __future__ import annotations

import re
import threading
import time
from urllib.parse import urlsplit

from rich.markdown import Markdown as RichMarkdown
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, VerticalScroll
from textual.widgets import Static, Tree

from .assistant import ChatController, HandlerResult
from .chat import ChatBox, ScrollFollow, _actionable
from .scheduler import Scheduler, add_job, load_jobs
from .tui_theme import (ACCENT, MUTED, PRIMARY, SEV, STATUS_CRIT,
                        STATUS_GOOD, STATUS_WARN, TEXT)

THEME_CSS = """
Screen { background: #101014; color: #FFF8DC; }
#header { height: 1; background: #1a1a2e; padding: 0 1; }
#main { height: 1fr; }
#transcript { padding: 1 2 0 2; width: 1fr; }
#activity { width: 44; border-left: solid #3a3a55; padding: 0 1; }
.turn-label { height: 1; }
.turn { height: auto; padding: 0 0 1 0; }
.sys-row { height: auto; }
#welcome { text-align: left; }
#composer-wrap { height: 6; padding: 0 1; }
#composer { height: 5; border: solid #CD7F32; background: #101014; }
#footer { height: 1; background: #1a1a2e; padding: 0 1; }
"""

# Step-state presentation: icon + color, one accent family, loud colors only
# for failed/critical (color discipline).
_STEP_STYLE = {
    "queued": ("○", MUTED),
    "running": ("▸", ACCENT),
    "waiting": ("⏳", PRIMARY),
    "completed": ("✓", STATUS_GOOD),
    "failed": ("✗", STATUS_CRIT),
    "skipped": ("↷", MUTED),
    "cancelled": ("⊘", MUTED),
}

WELCOME = ("Hey — I'm zeroday, healthy and ready. "
           "What are we hunting today?")  # greeting line; full block: welcome.py

# --------------------------------------------------------------------------- #
# Target extraction (chat messages must never auto-hunt)
# --------------------------------------------------------------------------- #

_TARGET_RE = re.compile(r"https?://[^\s'\"`<>]+", re.IGNORECASE)
_HOST_RE = re.compile(r"^[a-z0-9.-]+(?::\d+)?(?:/\S*)?$", re.IGNORECASE)
_HUNT_VERBS = ("hunt", "scan", "start", "attack")
_STRIP = "`\"' \t"
_TRAIL = ".,;:!?)]}"


def _plausible_host(bare: str) -> bool:
    """A bare token is a host only with a dot, a port, or the name localhost.

    Without this, any lowercase word ("hey", "hello") matches _HOST_RE and
    the deck launches a hunt on http://hey instead of answering the chat.
    """
    host = bare.split("/", 1)[0].lower()
    return host == "localhost" or ":" in host or "." in host


def _extract_target(text: str) -> str | None:
    """Pull a hunt target out of a deck message, or ``None``.

    A target is only taken from (a) a hunt/scan/start/attack command or
    (b) a message that is *nothing but* a bare URL or plausible host —
    pasted wrappers like ``@url:`https://target``` and plain chatter like
    "hey" never start a hunt. Backticks, quotes and trailing punctuation are
    stripped, and the result must survive urlsplit with a scheme and netloc.
    """
    text = text.strip()
    if not text:
        return None
    first = text.split(None, 1)[0].lower().lstrip("/")
    candidate = None
    if first in _HUNT_VERBS:
        m = _TARGET_RE.search(text)
        if m:
            candidate = m.group(0)
    else:
        bare = text.strip(_STRIP)
        if _TARGET_RE.fullmatch(bare):
            candidate = bare
        elif _HOST_RE.fullmatch(bare) and _plausible_host(bare):
            candidate = bare
    if not candidate:
        return None
    candidate = candidate.rstrip(_TRAIL)
    if "://" not in candidate:
        candidate = "http://" + candidate
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return None
    if not parts.netloc:
        return None
    return candidate


class _StepReporter:
    """Handler-facing activity reporter: begin() opens a running step,
    end() closes it with a state and a short result."""

    def __init__(self, deck: "Deck", turn) -> None:
        self._deck = deck
        self._turn = turn

    def begin(self, name: str):
        node = self._deck._a_step(self._turn, name)
        self._deck._a_set(node, "running")
        return node

    def end(self, node, state: str, result: str | None = None) -> None:
        self._deck._a_set(node, state, result)


class Deck(ScrollFollow, App):
    """The zeroday operations deck: Chat + Activity + composer."""

    CSS = THEME_CSS
    TITLE = "zeroday"
    BINDINGS = [
        Binding("ctrl+c", "quit", "quit", show=False),
        Binding("ctrl+l", "clear_chat", "clear", show=False),
        Binding("tab", "toggle_activity", "activity", show=False),
        Binding("pageup", "scroll_up", "scroll up", show=False),
        Binding("pagedown", "scroll_down", "scroll down", show=False),
        Binding("ctrl+home", "scroll_top", "scroll top", show=False),
        Binding("ctrl+end", "scroll_bottom", "scroll bottom", show=False),
    ]

    def run(self, *args, mouse: bool = True, **kwargs):
        # Mouse capture ON (Robo/Hermes): wheel = real mouse-scroll
        # events that scroll the chat; clicks never type. Capture OFF
        # made Windows Terminal alternate-scroll send arrow-key
        # fragments ('[A[A[B[B') into the composer. Leaked escape
        # fragments are additionally stripped in ChatBox.
        return super().run(*args, mouse=mouse, **kwargs)

    def action_scroll_up(self) -> None:
        self._user_scroll(self._transcript(), "page_up")

    def action_scroll_down(self) -> None:
        self._user_scroll(self._transcript(), "page_down")

    def action_scroll_top(self) -> None:
        self._user_scroll(self._transcript(), "top")

    def action_scroll_bottom(self) -> None:
        self._user_scroll(self._transcript(), "bottom")

    def on_chat_box_scroll_chat(self, event: ChatBox.ScrollChat) -> None:
        self._user_scroll(self._transcript(), event.action)
        self._paint_footer()

    def on_key(self, event) -> None:
        # Bubble-phase belt: heal any mouse fragment that reached the
        # composer (the stateful recognizer in ChatBox is layer one;
        # this catches assembly by any other route, hunt running or not).
        try:
            self.query_one("#composer", ChatBox)._heal()
        except Exception:
            pass

    def on_mouse_scroll_up(self, event) -> None:
        self._wheel(event, "line_up")

    def on_mouse_scroll_down(self, event) -> None:
        self._wheel(event, "line_down")

    def _wheel(self, event, action: str) -> None:
        """Wheel anywhere scrolls the chat. Over the transcript,
        VerticalScroll already handled it natively (no double scroll);
        over composer/activity/header we route it there ourselves."""
        t = self._transcript()
        if t is None:
            return
        x = getattr(event, "screen_x", None)
        y = getattr(event, "screen_y", None)
        if x is None or not t.region.contains(int(x), int(y)):
            self._user_scroll(t, action)
        else:
            # Native scroll applied on refresh; then pause/resume follow.
            self.call_after_refresh(lambda: self._after_native_scroll(t))
        self._paint_footer()

    def __init__(self, target: str | None = None,
                 source_root: str | None = None, agent_chat=None,
                 session_id: str = "default"):
        super().__init__()
        self.target: str | None = target
        self.source_root = source_root
        self._agent_chat = agent_chat  # unified AgentChat (lazy if None)
        self._session_id = session_id
        self.state = "idle"
        self.hunts_done = 0
        self._scheduler = Scheduler(on_event=self._sched_event)
        self._sched_thread: threading.Thread | None = None
        self._chat_llm = None          # fast chat brain (20s); hunts build 60s
        self._ctl = ChatController()   # the one chat entry point
        self._pending_turn = None      # tree refs for a paused ask-file request
        self._pre_routed = None        # handler route decided in _handle
        self._busy = False
        self._turn_n = 0
        self._activity_open = False    # Tab override on narrow terminals
        self._wide = True
        self._last_footer = ""
        self._hunt_steps: dict[int, object] = {}  # turn node id -> live step node
        self._live = None        # live-feed status row (spinner + tally)
        self._live_since = None  # monotonic start of current work
        self._live_phase = ""
        self._live_findings: list[dict] = []
        from .livefeed import CalmFeed as _CalmFeed
        self._calm = _CalmFeed()
        self._spin_i = 0

    # ------------------------------------------------------------ layout

    def compose(self) -> ComposeResult:
        yield Static(id="header", markup=True)
        with Horizontal(id="main"):
            with VerticalScroll(id="transcript"):
                pass
            yield Tree("Activity", id="activity")
        with Container(id="composer-wrap"):
            yield ChatBox()
        yield Static(id="footer", markup=True)

    def on_mount(self) -> None:
        tree = self.query_one("#activity", Tree)
        tree.show_root = True
        tree.root.expand()
        self._paint_header()
        self._paint_footer()
        self._seed_activity()
        self._mount_welcome()
        self._apply_activity_visibility()
        self._sched_thread = threading.Thread(target=self._scheduler.serve_forever,
                                              daemon=True)
        self._sched_thread.start()
        self.set_interval(1.0, self._tick)
        self.query_one("#composer", ChatBox).focus()

    # ------------------------------------------------------------ header/footer

    def _brain_label(self) -> str:
        try:
            llm = self._llm()
            if getattr(llm, "enabled", False):
                model = getattr(llm, "model", None) or "llm"
                from .config import looks_like_secret
                if looks_like_secret(model):
                    model = "misconfigured — run zeroday setup"
                provider = getattr(llm, "provider", "") or ""
                return f"{provider} · {model}".strip(" ·")
        except Exception:
            pass
        return "deterministic"

    def _paint_header(self) -> None:
        hunting = self.state == "hunting"
        state = f"[{STATUS_WARN}]● HUNTING[/]" if hunting \
            else f"[{STATUS_GOOD}]● READY[/]"
        left = (f"[bold {TEXT}]zeroday[/]  [{MUTED}]New hunt mission · "
                f"{self._brain_label()} · session {self._session_id}[/]")
        try:
            width = self.size.width
        except Exception:
            width = 120
        import re as _re
        vis = len(_re.sub(r"\[/?[^\]]*\]", "", left + state))
        pad = " " * max(2, width - vis - 2)
        self.query_one("#header", Static).update(left + pad + state)

    def _welcome_info(self) -> dict:
        from .welcome import collect_info
        brain_on = False
        try:
            brain_on = bool(getattr(self._llm(), "enabled", False))
        except Exception:
            pass
        scope = None
        if self._agent_chat is not None:
            try:
                scope = self._agent_chat._scope_text().replace("**", "")
            except Exception:
                scope = None
        return collect_info(brain_label=self._brain_label(), brain_on=brain_on,
                            session_id=self._session_id, target=self.target,
                            source_root=self.source_root, scope=scope)

    def _mount_welcome(self) -> None:
        """Robo/Hermes startup block: wordmark + info grid + sections."""
        t = self._transcript()
        if t is None:
            return
        from .welcome import welcome_markup, welcome_plain
        try:
            width = max(40, self.size.width - (48 if self._wide else 4))
        except Exception:
            width = 110
        info = self._welcome_info()
        self._welcome_info_cache = info
        body = Static(Text.from_markup(welcome_markup(info, width), justify="left"),
                      id="welcome", classes="sys-row")
        body._raw = welcome_plain(info, width)  # type: ignore[attr-defined]
        t.mount(body)
        self._maybe_follow(t, force=True)

    def _seed_activity(self) -> None:
        """Activity opens populated (engines/tools/scope), never empty."""
        try:
            tree = self.query_one("#activity", Tree)
        except Exception:
            return
        info = self._welcome_info()
        self._welcome_info_cache = info
        tree.root.set_label(Text("Activity — engines & status",
                                 style=f"bold {ACCENT}"))
        rows = [
            ("✓ reasoning engine — ready", STATUS_GOOD),
            ("✓ decision engine — ready", STATUS_GOOD),
            ("✓ attack engine — 46 modules", STATUS_GOOD),
            (f"▸ {len(info['tools'])} tools loaded", TEXT),
            (f"▸ {len(info['skills'])} skills loaded", TEXT),
            ("◆ scope gate — authorized only", PRIMARY),
            ("◆ approval gate — on (yes/no in chat)", PRIMARY),
            (f"◆ scheduler — daemon {info['daemon']} · {info['jobs']} job(s)",
             MUTED),
            (f"◎ target — {info['target'] or 'none yet'}", MUTED),
        ]
        for label, colour in rows:
            tree.root.add_leaf(Text(label, style=colour),
                               data={"_seed": True})

    def _current_activity(self) -> str:
        """The newest live step, e.g. '▸ Waiting for model · 3s'."""
        latest = None
        for node in self._walk_steps():
            d = node.data or {}
            if d.get("state") in ("running", "waiting"):
                latest = (d, node)
        if not latest:
            return ""
        d = latest[0]
        icon, _color = _STEP_STYLE.get(d["state"], ("", MUTED))
        elapsed = ""
        if d.get("started") is not None:
            elapsed = f" · {(d.get('ended') or time.monotonic()) - d['started']:.0f}s"
        return f"{icon} {d.get('name', '?')}{elapsed}"

    def _paint_footer(self) -> None:
        activity = self._current_activity()
        if self._live_since is not None:
            from .livefeed import SPINNER, tally_text
            self._spin_i += 1
            spin = SPINNER[self._spin_i % len(SPINNER)]
            elapsed = time.monotonic() - self._live_since
            tally = tally_text(self._live_findings) if self._live_findings else ""
            activity = (f"{spin} {self._live_phase or 'working'} · "
                        f"{elapsed:.0f}s" + (f" · {tally}" if tally else "")
                        + (f" · {activity}" if activity else ""))
        info = getattr(self, "_welcome_info_cache", {}) or {}
        state = "hunting" if self.state == "hunting" else "ready"
        if self._live_since is not None and activity:
            # Live hunt: spinner/phase/elapsed/tally FIRST, never truncated.
            from rich.markup import escape as _esc
            text = (f"[{ACCENT}]{_esc(activity)}[/] [{MUTED}]| target "
                    f"{self.target or 'none'} · wheel/PgUp/PgDn scroll · "
                    f"stop = cancel · ^C quit[/]")
        else:
            text = (f"[{STATUS_GOOD}]● {state}[/] [{MUTED}]· {self._brain_label()} "
                    f"· target {self.target or 'none'} · jobs {info.get('jobs', 0)} "
                    f"· daemon {info.get('daemon', 'off')}  |  Enter send · "
                    f"Ctrl+J newline · Tab activity · ^C quit · ^L clear · /help[/]")
            if activity:
                text += f"  [{ACCENT}]{activity}[/]"
        if not self._follow_tail and self._new_steps:
            text += (f"  [{STATUS_WARN}]▼ {self._new_steps} new step(s) "
                     f"below — PgDn/End to follow[/]")
        if text != self._last_footer:
            self._last_footer = text
            self.query_one("#footer", Static).update(text)

    def _tick(self) -> None:
        self._sync_follow(self._transcript())
        if self._live is not None and self._live_since is not None:
            from .livefeed import SPINNER, tally_text
            spin = SPINNER[int(time.monotonic() * 8) % len(SPINNER)]
            elapsed = time.monotonic() - self._live_since
            tally = tally_text(self._live_findings)
            self._live.update(Text(
                f"{spin} working — {self._live_phase or 'thinking'} · "
                f"{elapsed:.0f}s elapsed · {tally}", style=ACCENT))
        # Keep elapsed timers moving on live steps even when no event arrives.
        for node in self._walk_steps():
            d = node.data or {}
            if d.get("state") in ("running", "waiting"):
                self._render_step(node)
        self._paint_footer()

    # ------------------------------------------------------------ activity tree

    def _walk_steps(self):
        try:
            tree = self.query_one("#activity", Tree)
        except Exception:
            return
        def rec(node):
            for child in node.children:
                yield child
                yield from rec(child)
        yield from rec(tree.root)

    def _render_step(self, node) -> None:
        d = node.data or {}
        icon, color = _STEP_STYLE.get(d.get("state", "queued"), ("○", MUTED))
        elapsed = ""
        if d.get("started") is not None:
            end = d.get("ended") or time.monotonic()
            elapsed = f" · {end - d['started']:.0f}s"
        result = f" · {d['result']}" if d.get("result") else ""
        node.set_label(Text(f"{icon} {d.get('name', '?')} — {d.get('state', 'queued')}"
                            f"{elapsed}{result}", style=color))

    # -- marshaled API (safe from worker threads and unmounted unit tests) -- #

    def _a_begin(self, title: str, anchor=None):
        """One expandable tree entry per submitted message; newest opens,
        earlier turns stay available (collapsed) for review."""
        def impl():
            try:
                tree = self.query_one("#activity", Tree)
            except Exception:
                return None
            for child in tree.root.children:
                child.collapse()
            node = tree.root.add(title, data={"_turn": True, "anchor": anchor},
                                 expand=True)
            return node
        if threading.current_thread() is threading.main_thread():
            return impl()
        return self.call_from_thread(impl)

    def _a_step(self, parent, name: str):
        if parent is None:
            return None

        def impl():
            anchor = (parent.data or {}).get("anchor")
            node = parent.add_leaf(
                name, data={"name": name, "state": "queued", "started": None,
                            "ended": None, "result": "", "anchor": anchor})
            self._render_step(node)
            return node
        if threading.current_thread() is threading.main_thread():
            return impl()
        return self.call_from_thread(impl)

    def _a_set(self, node, state: str, result: str | None = None) -> None:
        if node is None:
            return

        def impl():
            d = node.data
            now = time.monotonic()
            if state in ("running", "waiting") and d.get("started") is None:
                d["started"] = now
            if state in ("completed", "failed", "skipped", "cancelled"):
                d["ended"] = now
            d["state"] = state
            if result is not None:
                d["result"] = result
            self._render_step(node)
            self._paint_footer()
        if threading.current_thread() is threading.main_thread():
            impl()
        else:
            self.call_from_thread(impl)

    def on_tree_node_selected(self, event: Tree.NodeSelected) -> None:
        """Selecting a completed/failed entry jumps to its chat turn."""
        anchor = (event.node.data or {}).get("anchor")
        if anchor is not None:
            try:
                anchor.scroll_visible(animate=False)
                self._follow_tail = False
                self._sync_follow(self._transcript())
            except Exception:
                pass

    def _apply_activity_visibility(self) -> None:
        try:
            panel = self.query_one("#activity", Tree)
        except Exception:
            return
        panel.display = self._wide or self._activity_open

    def on_resize(self, event) -> None:
        self._wide = event.size.width >= 100
        self._apply_activity_visibility()

    def action_toggle_activity(self) -> None:
        self._activity_open = not self._activity_open
        self._apply_activity_visibility()

    # ------------------------------------------------------------ transcript

    def _transcript(self) -> VerticalScroll | None:
        try:
            return self.query_one("#transcript", VerticalScroll)
        except Exception:
            return None

    def _say(self, text: str) -> None:
        """Muted system row (hunt start/finish, scheduler events, errors)."""
        t = self._transcript()
        if t is None:
            return
        self._before_row(t)
        t.mount(Static(Text.from_markup(text), classes="sys-row"))
        self._maybe_follow(t)

    def _feed(self, event: dict) -> None:
        """Raw event in -> calm chat lines out (phase 4).

        Leads/hardening aggregate, module/tool calls collapse to the
        spinner + summaries, skill/decision internals stay in Activity
        (the caller adds every raw event there). Confirmed findings and
        plain-English narration are what chat shows.
        """
        if event.get("type") == "phase":
            self._live_phase = event.get("label", "")
        if event.get("type") == "finding":
            self._live_findings.append(event)
        for chat_event in self._calm.process(event):
            self._feed_chat(chat_event)
        # Spinner line reflects the collapsed in-flight call.
        current = self._calm.current_activity()
        if current:
            self._live_phase = current

    def _feed_chat(self, event: dict) -> None:
        """Mount one already-calmed chat line."""
        from .livefeed import format_markup, format_plain, no_color
        t = self._transcript()
        if t is None:
            return
        if no_color():
            row = Static(Text(format_plain(event)), classes="sys-row feed-row")
        else:
            row = Static(Text.from_markup(format_markup(event)),
                         classes="sys-row feed-row")
        row._raw = format_plain(event)  # type: ignore[attr-defined]
        self._before_row(t)
        # Keep feed above the live spinner row when present.
        if self._live is not None:
            t.mount(row, before=self._live)
        else:
            t.mount(row)
        self._maybe_follow(t)

    def _flush_calm(self) -> None:
        for chat_event in self._calm.flush():
            self._feed_chat(chat_event)

    def _add_turn(self, role: str, text: str = "") -> Static | None:
        """Mount a labeled You/Assistant turn; returns the body widget.

        The body's ``_raw`` attribute always holds the plain text (tests and
        copy support never unparse rendered markdown). Returns None when the
        DOM isn't mounted (unit tests drive _handle directly).
        """
        t = self._transcript()
        if t is None:
            return None
        self._turn_n += 1
        if role == "user":
            label = Static(f"[bold {PRIMARY}]You[/]", classes="turn-label",
                           markup=True)
            body = Static(Text(text), classes="turn")
        else:
            label = Static(f"[bold {ACCENT}]Assistant[/]", classes="turn-label",
                           markup=True)
            body = Static(RichMarkdown(text or "…"), classes="turn")
        body._raw = text  # type: ignore[attr-defined]
        self._before_row(t)
        t.mount(label, body)
        self._maybe_follow(t, force=(role == "user"))
        return body

    def _update_turn(self, body, text: str) -> None:
        if body is None:  # unmounted unit-test path
            self._say(text)
            return
        body._raw = text
        t = self._transcript()
        if t is not None:
            self._before_row(t)
        body.update(RichMarkdown(text or "…"))
        if t is not None:
            self._maybe_follow(t)

    def _fail_turn(self, body, draft: str, msg: str) -> None:
        """Brief explanation in Chat; the draft goes back into the composer."""
        if body is None:
            self._say(f"[{STATUS_CRIT}]⚠ {msg}[/]")
            return
        body._raw = f"⚠ {msg}"
        body.update(Text(f"⚠ {msg}", style=STATUS_CRIT))
        box = self.query_one("#composer", ChatBox)
        box.text = draft
        box.focus()
        t = self._transcript()
        if t is not None:
            self._maybe_follow(t)

    def action_clear_chat(self) -> None:
        t = self._transcript()
        if t is None:
            return
        for cls in (".turn", ".turn-label", ".sys-row"):
            for row in t.query(cls):
                row.remove()
        for row in t.query("#welcome"):
            row.remove()
        self._mount_welcome()

    # ------------------------------------------------------------ evidence

    def add_finding_rows(self, findings) -> None:
        for f in findings:
            sev = getattr(f, "severity", "info")
            color = SEV.get(sev, MUTED)
            self._say(f"  [{color}]●[/] [{color}]{sev}[/] "
                      f"[{TEXT}]{getattr(f, 'title', '?')}[/] "
                      f"[{MUTED}]{getattr(f, 'endpoint', '')}[/]")

    # ------------------------------------------------------------ input

    def on_chat_box_submitted(self, event: ChatBox.Submitted) -> None:
        text = event.box.text.strip()
        if not text:
            return
        if self._busy:
            # The one message allowed mid-task: stop/cancel the agent.
            if text.lower() in ("stop", "cancel", "/stop", "/cancel"):
                event.box.text = ""
                self._add_turn("user", text)
                if self._agent_chat is not None:
                    self._agent_chat.cancel()
                self._say(f"[{STATUS_WARN}]⊘ cancelling…[/]")
            return  # other drafts stay in the box; current turn finishes first
        self._add_turn("user", text)       # the user sees it immediately
        event.box.text = ""
        self._handle(text)

    # ------------------------------------------------------------ agent chat

    def _get_agent_chat(self):
        """The unified AgentChat controller (all modules, one conversation)."""
        if self._agent_chat is None:
            from .agent_chat import AgentChat
            self._agent_chat = AgentChat(
                llm=self._try_brain(), target=self.target,
                source_root=self.source_root, session_id=self._session_id,
                out_dir="./reports/deck")
        else:
            # Keep the controller's brain in sync with the deck's.
            brain = self._try_brain()
            if brain is not None:
                self._agent_chat.llm = brain
            if self.target and not self._agent_chat.session.target:
                self._agent_chat.session.target = self.target
        return self._agent_chat

    def _run_agent_chat(self, text: str) -> None:
        body = self._add_turn("assistant")
        turn = self._a_begin(f"Agent: {text[:38]}", anchor=body)
        s1 = self._a_step(turn, "Message received")
        self._a_set(s1, "completed", "shown in Chat")
        self._busy = True
        self._agent_worker(text, body, turn)

    @work(thread=True)
    def _agent_worker(self, text: str, body, turn) -> None:
        import contextlib
        import io
        steps: dict[str, object] = {}
        streamed: list[str] = []

        def _begin_live():
            from .livefeed import CalmFeed as _CF
            self._calm = _CF()
            self._live_findings = []
            self._live_phase = "thinking"
            self._live_since = time.monotonic()
            t = self._transcript()
            if t is not None:
                self._live = Static(Text("⠋ working…", style=ACCENT),
                                    classes="sys-row")
                self._live._raw = "working…"  # type: ignore[attr-defined]
                self._before_row(t)
                t.mount(self._live)
                self._maybe_follow(t)
        self.call_from_thread(_begin_live)

        def on_event(event: dict) -> None:
            kind = event.get("type")
            if kind == "stream":
                streamed.append(event.get("text", ""))
                self.call_from_thread(self._update_turn, body,
                                      "".join(streamed))
                return
            # Calm narration in Chat; EVERY raw step in Activity.
            self.call_from_thread(self._feed, event)
            if kind not in ("stream",):
                from .livefeed import format_plain
                name = format_plain(event)[:72]
                node = self._a_step(turn, name)
                state = event.get("state") or (
                    "completed" if kind in ("finding", "decision",
                                            "tally", "phase") else "running")
                if kind == "approval":
                    state = "waiting"
                self._a_set(node, state,
                            event.get("detail") or event.get("result") or None)

        buf = io.StringIO()
        try:
            ctl = self._get_agent_chat()
            with contextlib.redirect_stdout(buf):
                result = ctl.handle(text, on_event=on_event)
            if ctl.session.target:
                self.target = ctl.session.target
            self.call_from_thread(self._flush_calm)
            done = self._a_step(turn, "Reply complete")
            self._a_set(done, "waiting" if result.needs_approval else
                        "completed" if result.ok else "failed",
                        "approval needed — reply yes/no"
                        if result.needs_approval else result.intent)
            self.call_from_thread(self._update_turn, body, result.text)
            findings = (result.data or {}).get("findings") or []
            if findings and result.intent == "hunt":
                self.hunts_done += 1
                # Findings were already shown live, as found — no end dump.
        except Exception as e:  # a failed task restores the draft, never dies
            done = self._a_step(turn, "Reply complete")
            self._a_set(done, "failed", type(e).__name__)
            self.call_from_thread(self._fail_turn, body, text,
                                  _actionable(f"{type(e).__name__}: {e}"))
        finally:
            self.state = "idle"
            def _end_live():
                self._live_since = None
                if self._live is not None:
                    self._live.remove()
                    self._live = None
                self._paint_footer()
            self.call_from_thread(_end_live)
            self.call_from_thread(self._set_idle)

    def _handle(self, text: str) -> None:
        low = text.lower()
        if low in ("/quit", "quit", "exit"):
            self.exit()
            return
        if low in ("/help", "help"):
            self._say(
                f"[{ACCENT}](^_^)? Commands[/]\n"
                f"[{MUTED}]hunt <url>                  full engagement, now[/]\n"
                f"[{MUTED}]read the source in ./app    inventory a source tree[/]\n"
                f"[{MUTED}]audit ./app · attack xss    SAST / one bug class[/]\n"
                f"[{MUTED}]findings · report · doctor  results / reports / env[/]\n"
                f"[{MUTED}]check this config ...       local config rules check[/]\n"
                f"[{MUTED}]summarize this report ...   findings recap from a report[/]\n"
                f"[{MUTED}]/demo /demo-fail           local activity demo (no network)[/]\n"
                f"[{MUTED}]/schedule <url> every 2h   24/7 recurring watch[/]\n"
                f"[{MUTED}]/jobs /status /clear /quit[/]")
            return
        if low in ("/status", "status"):
            jobs = load_jobs()
            self._say(f"[{STATUS_GOOD}]— {self.state}[/] [{MUTED}]| target "
                      f"{self.target or '—'} | hunts {self.hunts_done} · "
                      f"jobs {len(jobs)}[/]")
            return
        if low == "/jobs":
            jobs = load_jobs()
            if not jobs:
                self._say(f"[{MUTED}]nothing scheduled.[/]")
            for j in jobs:
                self._say(f"  [{TEXT}]{j['target']}[/] [{MUTED}]· every "
                          f"{j['every_seconds'] // 60}m · last: "
                          f"{j.get('last_status', 'never')}[/]")
            return
        m = re.match(r"/schedule\s+(\S+)\s+(every\s+\S+.*)", low)
        if m:
            job = add_job(m.group(1), m.group(2))
            if job is None:
                self._say(f"[{SEV['high']}]bad interval — try 'every 30m'[/]")
            else:
                self._say(f"[{STATUS_GOOD}]scheduled[/] [{TEXT}]{job['target']}[/] "
                          f"[{MUTED}]· every {job['every_seconds'] // 60}m[/]")
            return
        if low == "/demo":
            self._run_demo(fail=False)
            return
        if low == "/demo-fail":
            self._run_demo(fail=True)
            return
        # A pending agent approval (yes/no) outranks everything else.
        if self._agent_chat is not None and \
                self._agent_chat.pending_approval is not None:
            self._run_agent_chat(text)
            return
        # Scope statements, multi-part plans, hands actions and status
        # questions go to AgentChat FIRST — the hunt shortcut below
        # would otherwise start a hunt that ignores "only X" scope,
        # the download step, and the approval presentation.
        from .agent_chat import parse_intent as _parse_intent_early
        _early_session = self._agent_chat.session \
            if self._agent_chat else None
        _early = _parse_intent_early(text, _early_session)
        if _early.name in ("task_plan", "set_scope", "download",
                           "visit", "fuzz_dirs", "install_tool",
                           "tool_status", "write_file", "run_code",
                           "status") or _early.args.get("scope"):
            self._run_agent_chat(text)
            return
        target = _extract_target(text)
        if target:
            self._start_hunt(target)
            return
        # Registered local handlers (config check / report summary) keep
        # their exact Activity semantics; everything actionable goes to
        # the unified AgentChat; plain conversation streams as before.
        routed = self._ctl.route(text)
        if routed.kind != "chat":
            # route() consumed pending state; hand it to _assistant via a
            # one-shot stash so it does not route twice.
            self._pre_routed = routed
            self._assistant(text)
            return
        from .agent_chat import _ACTION_WORDS, parse_intent
        session = self._agent_chat.session if self._agent_chat else None
        intent = parse_intent(text, session)
        brain = self._try_brain()
        llm_action = bool(
            brain is not None and getattr(brain, "enabled", False)
            and hasattr(brain, "chat") and _ACTION_WORDS.search(text)
            and (self.target or self.source_root or session is not None
                 and (session.target or session.source_root)))
        if intent.name not in ("chat", "greeting", "casual") or llm_action:
            self._run_agent_chat(text)
            return
        self._assistant(text)

    # ------------------------------------------------------------ assistant

    def _assistant(self, text: str) -> None:
        """The single chat entry point: registered local handlers first,
        ordinary conversation to the model. A pending ask-file request
        resumes here when the user supplies the file in a later turn."""
        routed = self._pre_routed or self._ctl.route(text)
        self._pre_routed = None
        if routed.kind == "chat":
            if self._pending_turn is not None:
                self._a_set(self._pending_turn["wait_step"], "cancelled",
                            "user moved on")
                self._pending_turn = None
            self._chat(text)
            return
        body = self._add_turn("assistant")
        if routed.kind == "ask_file":
            if self._pending_turn is None:
                turn = self._a_begin(
                    f"{routed.handler.label} — waiting for file", anchor=body)
                s1 = self._a_step(turn, "Message received")
                self._a_set(s1, "completed", "shown in Chat")
                wait = self._a_step(turn, "Waiting for file")
                self._a_set(wait, "waiting", "asked in Chat")
                self._pending_turn = {"turn": turn, "wait_step": wait}
            self._update_turn(body, routed.message)
            return
        # routed.kind == "handler"
        turn = None
        if routed.resumed and self._pending_turn is not None:
            turn = self._pending_turn["turn"]
            self._a_set(self._pending_turn["wait_step"], "completed",
                        "file supplied")
            if turn is not None and isinstance(turn.data, dict):
                turn.data["anchor"] = body
            self._pending_turn = None
        self._run_handler(routed, turn, body)

    def _run_handler(self, routed, turn, body) -> None:
        """Run a registered local handler, mirroring its real steps into the
        Activity tree and its real result into Chat."""
        handler = routed.handler
        if turn is None:
            turn = self._a_begin(handler.label, anchor=body)
            s1 = self._a_step(turn, "Message received")
            self._a_set(s1, "completed", "shown in Chat")
        rep = _StepReporter(self, turn)
        try:
            result = handler.run(routed.args, rep)
        except Exception as e:  # a checker crash surfaces; it never kills the deck
            result = HandlerResult(
                False, f"⚠ The check crashed: {type(e).__name__}: {e}",
                "crashed")
        done = self._a_step(turn, "Result ready")
        self._a_set(done, "completed" if result.ok else "failed",
                    result.result or None)
        self._update_turn(body, result.chat)
        self._ctl.note_result(handler, routed.args)

    # ------------------------------------------------------------ chat

    def _llm(self):
        """The deck's CHAT brain (20s timeout: chat fails fast). Hunts build
        their own 60s brain in _run_hunt. Disabled LLM → deterministic path."""
        if self._chat_llm is None:
            from .llm import LLM, configured_router
            llm = LLM(timeout=20.0)
            router = configured_router(llm, timeout=20.0)
            self._chat_llm = router if len(router.engines) > 1 else llm
        return self._chat_llm

    def _try_brain(self):
        try:
            return self._llm()
        except Exception:
            return None

    def _chat(self, text: str) -> None:
        body = self._add_turn("assistant")
        turn = self._a_begin(f"Chat: {text[:38]}", anchor=body)
        s1 = self._a_step(turn, "Message received")
        self._a_set(s1, "completed", "shown in Chat")
        brain = self._try_brain()
        if brain is None or not getattr(brain, "enabled", False):
            # A real decision was made to skip the model: say so, don't fake it.
            s2 = self._a_step(turn, "Waiting for model")
            self._a_set(s2, "skipped", "no API key configured")
            s3 = self._a_step(turn, "Receiving reply")
            self._a_set(s3, "skipped", "no brain")
            s4 = self._a_step(turn, "Reply complete")
            self._a_set(s4, "completed", "deterministic answer")
            self._update_turn(
                body,
                "Hey — I'm here, healthy and ready. **What are we hunting "
                "today?** No model key is configured, so I'm in deterministic "
                "mode — say **hunt http://host** and I'll work, run "
                "`zeroday setup` to give me a brain for normal conversation, "
                "or /help for commands.")
            return
        s2 = self._a_step(turn, "Waiting for model")
        self._a_set(s2, "waiting")
        self._busy = True
        self._reply(text, body, turn, s2)

    @work(thread=True)
    def _reply(self, text: str, body, turn, waiting_step) -> None:
        brain = self._try_brain()
        try:
            messages = [
                {"role": "system", "content":
                 "You are zeroday, a real autonomous pentest agent and a "
                 "normal conversational partner. Talk like a person: warm, "
                 "plain, brief; fenced code blocks for code. If the operator "
                 "is not in the mood to hunt, just talk. When it fits, ask "
                 "what we're hunting today. Hunting itself is handled by "
                 "your tools in this same chat — never tell the operator to "
                 "go run a command elsewhere."},
                {"role": "user", "content": text},
            ]
            parts: list[str] = []
            recv_step = None
            for delta in brain.stream_chat(messages, temperature=0.3,
                                           max_tokens=800):
                if recv_step is None:
                    # First text actually arrived — not before.
                    self._a_set(waiting_step, "completed")
                    recv_step = self._a_step(turn, "Receiving reply")
                    self._a_set(recv_step, "running")
                parts.append(delta)
                self.call_from_thread(self._update_turn, body, "".join(parts))
            final = "".join(parts).strip()
            if final:
                if recv_step is not None:
                    self._a_set(recv_step, "completed", f"{len(final)} chars")
                done = self._a_step(turn, "Reply complete")
                self._a_set(done, "completed")
                self.call_from_thread(self._update_turn, body, final)
            else:
                reason = _actionable(getattr(brain, "last_error", None))
                # The step that was actually pending when it failed.
                if recv_step is not None:
                    self._a_set(recv_step, "failed", _short_reason(brain))
                else:
                    self._a_set(waiting_step, "failed", _short_reason(brain))
                skipped = self._a_step(turn, "Reply complete")
                self._a_set(skipped, "skipped", "aborted after failure")
                self.call_from_thread(self._fail_turn, body, text, reason)
        except Exception as e:  # defensive: a chat failure never kills the deck
            self._a_set(waiting_step, "failed", f"{type(e).__name__}")
            self.call_from_thread(self._fail_turn, body, text,
                                  _actionable(f"{type(e).__name__}: {e}"))
        finally:
            self.call_from_thread(self._set_idle)

    def _set_idle(self) -> None:
        self._busy = False
        self._paint_header()
        try:
            self.query_one("#composer", ChatBox).focus()
        except Exception:
            pass

    # ------------------------------------------------------------ demo task

    def _run_demo(self, fail: bool) -> None:
        """Local multi-step demo (no network, no tools) so the activity tree
        can be watched working. /demo-fail fails at Working on purpose."""
        self._say(f"[{MUTED}]▸ demo task (local, no network)[/]")
        turn = self._a_begin("Demo task", anchor=None)
        self._busy = True
        self._demo_worker(turn, fail)

    @work(thread=True)
    def _demo_worker(self, turn, fail: bool) -> None:
        steps = [("Task received", 0.1, "accepted"),
                 ("Planning", 0.4, "3 sub-steps"),
                 ("Working", 0.6, ""),
                 ("Verifying", 0.3, "checks green")]
        remaining: list[str] = []
        for i, (name, dur, res) in enumerate(steps):
            node = self._a_step(turn, name)
            self._a_set(node, "running")
            time.sleep(dur)
            if fail and name == "Working":
                self._a_set(node, "failed", "simulated failure (demo)")
                remaining = [s for s, _d, _r in steps[i + 1:]]
                for name2 in remaining:
                    node2 = self._a_step(turn, name2)
                    self._a_set(node2, "skipped", "aborted after failure")
                self.call_from_thread(
                    self._say,
                    f"[{STATUS_CRIT}]✖ demo failed at Working[/] "
                    f"[{MUTED}]— simulated failure; detail in Activity[/]")
                self.call_from_thread(self._set_idle)
                return
            self._a_set(node, "completed", res or None)
        self.call_from_thread(
            self._say, f"[{STATUS_GOOD}]✓ demo complete[/]")
        self.call_from_thread(self._set_idle)

    # ------------------------------------------------------------ hunting

    def _start_hunt(self, target: str) -> None:
        if self.state != "idle":
            self._say(f"[{SEV['high']}]a hunt is already running[/]")
            return
        self.target = target
        self.state = "hunting"
        self._paint_header()
        self._say(f"[{MUTED}]▸ hunt ·[/] [{TEXT}]{target}[/]")
        # Hunts run through the unified AgentChat: approval gate for
        # non-loopback targets, phase events into Activity, findings and
        # session state shared with every other chat command.
        ctl = self._get_agent_chat()
        ctl.session.target = target
        self._run_agent_chat(f"hunt {target}")

    def _hunt_event(self, turn, key: str, label: str) -> None:
        """Main-thread handler for real engine phase events."""
        if turn is None:
            return
        current = self._hunt_steps.get(id(turn))
        if current is not None and (current.data or {}).get("phase_key") == key:
            return  # same phase continuing (e.g. pivot waves)
        if current is not None:
            self._step_finish(current, "completed")
        node = self._a_step(turn, label)
        if node is not None:
            node.data["phase_key"] = key
            self._hunt_steps[id(turn)] = node
            self._a_set(node, "running")

    def _step_finish(self, node, state, result=None) -> None:
        self._a_set(node, state, result)

    @work(thread=True)
    def _run_hunt(self, target: str, turn) -> None:
        import contextlib
        import io

        from .agent import PentestAgent
        started = time.time()
        # The engine prints phase progress to stdout; inside the deck that
        # corrupts the Textual screen. Capture it and post it as transcript
        # rows instead — same information, no display bleed.
        buf = io.StringIO()
        try:
            from .llm import LLM, configured_router
            llm = LLM()
            router = configured_router(llm)
            if len(router.engines) > 1:
                llm = router

            def _on_event(key, label):
                self.call_from_thread(self._hunt_event, turn, key, label)

            with contextlib.redirect_stdout(buf):
                agent = PentestAgent(target, out_dir="./reports/deck", llm=llm,
                                     on_event=_on_event)
                result = agent.run()
            findings = result.get("findings", [])
            n = len(findings)
            conf = sum(1 for f in findings
                       if getattr(f, "confidence", "") == "confirmed")
            dur = time.time() - started
            current = self._hunt_steps.pop(id(turn), None)
            if current is not None:
                self._a_set(current, "completed")
            done = self._a_step(turn, "Hunt complete")
            self._a_set(done, "completed",
                        f"{n} findings · {conf} confirmed · {dur:.0f}s")
            progress = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
            if progress:
                self.call_from_thread(
                    self._say,
                    "\n".join(f"[{MUTED}]{ln}[/]" for ln in progress[-12:]))
            self.call_from_thread(self.add_finding_rows, findings)
            self.call_from_thread(
                self._say,
                f"[{STATUS_GOOD}]— done[/] [{MUTED}]| {n} findings, "
                f"{conf} confirmed, {dur:.0f}s | reports in ./reports/deck/[/]")
        except Exception as e:
            current = self._hunt_steps.pop(id(turn), None)
            if current is not None:
                self._a_set(current, "failed", type(e).__name__)
            self.call_from_thread(
                self._say,
                f"[{STATUS_CRIT}]✖ hunt failed[/] "
                f"[{MUTED}]{type(e).__name__}: {e}[/]")
        finally:
            self.hunts_done += 1
            self.state = "idle"
            self.call_from_thread(self._set_idle)

    # ------------------------------------------------------------ scheduler

    def _sched_event(self, msg: str) -> None:
        self.call_from_thread(self._say, f"[{ACCENT}]⏰[/] [{MUTED}]{msg}[/]")


def _short_reason(brain) -> str:
    reason = getattr(brain, "last_error", None) or "no response"
    reason = re.sub(r"(?:sk|pk|ghp|xox[baprs])[-_][A-Za-z0-9_\-]{4,}",
                    "sk-…", str(reason))
    m = re.search(r"(\d{3})", reason)
    return m.group(1) if m else reason[:40]


def main() -> None:  # pragma: no cover - entry point
    Deck().run()
