"""Live step feed — calm chat, complete Activity.

Phase 4 (Ahmi's flood photo): the raw event stream is NOT the chat.
Every event still exists (Activity tree / transcript / report), but
chat gets a colleague's narration: what I'm doing, what I found, why
next. Leads/hardening are aggregated by class+pattern at feed ingress
("38 sensitive-path redirects grouped — none exposed"), module/tool
calls collapse to one spinner line + a per-phase summary, and
skill/planner/decision internals go to Activity only.

``CalmFeed.process(event) -> list[chat_event]`` is the ingress gate;
``format_plain``/``format_markup`` render any single event (chat or
Activity detail) exactly as before.
"""
from __future__ import annotations

import os
import re
import time
from collections import OrderedDict
from rich.markup import escape

SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡",
            "low": "🔵", "info": "⚪"}
SEV_COLOR = {"critical": "#ff3b30", "high": "#ff9500", "medium": "#ffd60a",
             "low": "#64d2ff", "info": "#a8a8b8"}

# phase key -> (banner, icon)
PHASES = {
    "recon": ("RECON", "🔍"), "waf": ("RECON", "🔍"),
    "toolchain": ("RECON", "🔍"), "osint": ("RECON", "🔍"),
    "research": ("RESEARCH", "📚"),
    "enum": ("ENUMERATE", "🗺"), "whitebox": ("ENUMERATE", "🗺"),
    "auth": ("ENUMERATE", "🗺"),
    "reason": ("THINKING", "💭"), "decide": ("DECISION", "🧭"),
    "attack": ("ATTACK", "⚔"), "pivot": ("PIVOT", "↪"),
    "chain": ("EXPLOIT / VERIFY", "⛓"), "exploit": ("EXPLOIT / VERIFY", "💥"),
    "planner": ("PLANNER", "🧭"), "frontier": ("FRONTIER", "🧭"),
    "report": ("REPORT", "📄"), "finalize": ("REPORT", "📄"),
}


def no_color() -> bool:
    return bool(os.environ.get("NO_COLOR"))


def _dur(event) -> str:
    d = event.get("duration_s")
    return f" ({d:.1f}s)" if isinstance(d, (int, float)) else ""


def format_plain(event: dict) -> str:
    """One live-feed line, plain text (headless/NO_COLOR/daemon logs)."""
    kind = event.get("type", "step")
    if kind == "phase":
        banner, icon = PHASES.get(event.get("key", ""), ("STEP", "▸"))
        return f"━━ {icon} {banner} — {event.get('label', '')} ━━"
    if kind in ("narration", "grouped", "summary"):
        return str(event.get("text") or "")
    if kind in ("coordinator", "worker", "validator", "toolchain"):
        return str(event.get("text") or kind)
    if kind == "thinking":
        return f"💭 Thinking… {event.get('text', '')}".rstrip()
    if kind == "decision":
        return f"🧭 Decision: {event.get('text', '')}"
    if kind == "finding":
        sev = str(event.get("severity", "info")).lower()
        cls = str(event.get("classification") or "").lower()
        conf = str(event.get("confidence", "suspected")).lower()
        if not cls:
            cls = ("confirmed" if conf == "confirmed"
                   else "hardening" if conf == "hardening" else "lead")
        # FOUND is reserved for demonstrated impact. Leads and hardening
        # observations say what they are.
        label = {"confirmed": f"{sev.upper()} FOUND",
                 "lead": "LEAD (unverified)",
                 "hardening": "HARDENING"}.get(cls, "LEAD (unverified)")
        icon = SEV_ICON.get(sev, "⚪") if cls == "confirmed" else (
            "🟡" if cls == "lead" else "⚪")
        sid = f" [{event['stable_id']}]" if event.get("stable_id") else ""
        return (f"{icon} {label}: "
                f"{event.get('title', '?')} — {event.get('endpoint', '')} "
                f"({conf}){sid}")
    if kind == "approval":
        text = str(event.get("text") or "")
        if "╭" in text or "[y]" in text:
            return text          # box / single line already rendered
        return f"⚠ Dangerous: {text} — [y] run once · [n] skip"
    if kind == "agent":
        return str(event.get("text") or
                   f"Agent {event.get('agent', '?')}: "
                   f"{event.get('state', '')}")
    if kind == "skill":
        d = event.get("duration_s")
        dur = f" {float(d):.1f}s" if isinstance(d, (int, float)) else ""
        return f"Skill {event.get('name') or 'skill'}{dur}"
    if kind in ("tool", "module", "step"):
        name = event.get("name", kind)
        state = event.get("state", "running")
        detail = event.get("detail") or event.get("result") or ""
        prog = ""
        if event.get("index") and event.get("total"):
            prog = f" [{event['index']}/{event['total']}]"
        if state == "running":
            icon = "⚙" if kind != "step" else "▸"
            return f"{icon} Running {name}{prog}" + (f" — {detail}" if detail else "") + "…"
        if state == "completed":
            return f"✓ {name}{prog} done{_dur(event)}" + (f" — {detail}" if detail else "")
        if state == "failed":
            return f"✗ {name}{prog} FAILED{_dur(event)}" + (f" — {detail}" if detail else "")
        if state == "skipped":
            return f"⊘ {name}{prog} skipped" + (f" — {detail}" if detail else "")
        if state == "waiting":
            return f"💭 {name}…"
        return f"▸ {name} — {state}" + (f" · {detail}" if detail else "")
    if kind == "planner":
        # Event-driven replanning, visible as it happens: every queued /
        # dispatched / steered / killed intent is one transcript line.
        if event.get("text"):
            return str(event["text"])
        intent = event.get("intent") or {}
        return (f"🧭 planner replan: {intent.get('kind', 'intent')}"
                f" #{intent.get('id', '?')} →"
                f" {intent.get('endpoint', '')}"
                f" ({intent.get('state', 'pending')})").rstrip()
    if kind in ("replay", "retest", "canary", "oast", "identity", "authz",
                "coverage", "graph", "budget", "governor", "frontier",
                "trace"):
        return str(event.get("text") or kind)
    if kind == "tally":
        return f"📊 {event.get('text', '')}"
    return str(event.get("text") or event.get("name") or kind)


def format_markup(event: dict) -> str:
    """Rich-markup version for the TUI chat (severity/phase colored)."""
    kind = event.get("type", "step")
    plain = escape(format_plain(event))
    if kind == "phase":
        return f"[bold #ff9500]{plain}[/]"
    if kind == "finding":
        sev = str(event.get("severity", "info")).lower()
        return f"[bold {SEV_COLOR.get(sev, '#a8a8b8')}]{plain}[/]"
    # Narration/coordinator/toolchain text is PLAIN text (it contains
    # [HIGH], [parallel discovery], URLs...) — always escaped. The
    # old raw return crashed Rich markup parsing on bracketed labels
    # (found by the 160x45 Hermes screenshot, 2026-12-31).
    if kind == "narration":
        return f"[#e8e8f0]{plain}[/]"
    if kind in ("grouped", "summary"):
        return f"[#a8a8b8]{plain}[/]"
    if kind == "validator":
        return f"[bold #30d158]{plain}[/]"
    if kind in ("coordinator", "worker", "toolchain"):
        return f"[#a8a8b8]{plain}[/]"
    if kind == "thinking":
        return f"[italic #c792ea]{plain}[/]"
    if kind in ("decision", "planner"):
        return f"[#64d2ff]{plain}[/]"
    if kind == "approval":
        return f"[bold #ffd60a]{plain}[/]"
    state = event.get("state")
    if state == "completed":
        return f"[#30d158]{plain}[/]"
    if state == "failed":
        return f"[bold #ff3b30]{plain}[/]"
    if state == "running":
        return f"[#e8e8f0]{plain}[/]"
    return f"[#a8a8b8]{plain}[/]"


def tally_text(findings) -> str:
    """Running tally: confirmed vulns vs leads vs hardening, never merged."""
    rows = list(findings or [])
    def cls_of(f):
        cls = getattr(f, "classification", None) or (
            f.get("classification") if isinstance(f, dict) else None)
        if cls:
            return str(cls).lower()
        conf = getattr(f, "confidence", None) or (
            f.get("confidence") if isinstance(f, dict) else "")
        return ("confirmed" if conf == "confirmed"
                else "hardening" if conf == "hardening" else "lead")
    conf = sum(1 for f in rows if cls_of(f) == "confirmed")
    leads = sum(1 for f in rows if cls_of(f) == "lead")
    hard = sum(1 for f in rows if cls_of(f) == "hardening")
    from collections import Counter
    sev_counts = Counter(str(getattr(f, "severity", None) or
                             (f.get("severity") if isinstance(f, dict) else "info")
                             ).lower() for f in rows if cls_of(f) == "confirmed")
    parts = [f"{SEV_ICON[s]} {sev_counts[s]} {s}" for s in
             ("critical", "high", "medium", "low", "info") if sev_counts.get(s)]
    head = f"{conf} confirmed vuln(s) so far"
    if leads:
        head += f" · {leads} lead(s) unverified"
    if hard:
        head += f" · {hard} hardening"
    return head + (" · " + " · ".join(parts) if parts else "")


_PRINT_FEED: CalmFeed | None = None
_PRINT_TALLIED = False


def reset_print_feed(narrator=None) -> CalmFeed:
    global _PRINT_FEED, _PRINT_TALLIED
    _PRINT_FEED = CalmFeed(narrator=narrator)
    _PRINT_TALLIED = False
    return _PRINT_FEED


def print_event(event: dict) -> None:
    """Headless live feed: calm chat lines only, flushed immediately.

    Raw module/skill/lead spam never reaches the terminal; grouped
    summaries flush at phase boundaries and the final tally.
    """
    global _PRINT_FEED, _PRINT_TALLIED
    if not isinstance(event, dict) or event.get("type") == "stream":
        return
    if _PRINT_FEED is None or (_PRINT_TALLIED
                               and event.get("type") == "phase"):
        reset_print_feed()
    for chat_event in _PRINT_FEED.process(event):
        print(format_plain(chat_event), flush=True)
    if event.get("type") == "tally":
        _PRINT_TALLIED = True


# --------------------------------------------------------------------------- #
# Calm feed: raw events in, colleague-readable chat out
# --------------------------------------------------------------------------- #

# Phase key -> plain-English narration (what a colleague would say).
_PHASE_NARRATION = {
    "recon": "🔍 Looking around first — fingerprinting the stack and checking for a WAF.",
    "waf": "🔍 Checking what sits in front of the app (WAF/CDN) before I touch it.",
    "toolchain": "🔍 Running the external recon tools alongside my own probes.",
    "osint": "🔍 Checking the wider domain surface (subdomains, historical URLs, ports).",
    "research": "📚 Checking what this stack is already known to suffer from, before probing.",
    "enum": "🗺 Mapping the attack surface — pages, API routes from the JS bundles, forms and parameters I can actually send input to.",
    "whitebox": "🗺 Reading the target's own source for routes the crawl can't see.",
    "auth": "🔑 Trying to get an authenticated session (self-register first) — half the real bugs hide behind login.",
    "reason": "💭 Building hypotheses from what recon actually proved, not guessing.",
    "decide": "🧭 Prioritising the attack plan — highest-signal checks first.",
    "attack": "⚔ Attacking now — focused workers per bug class, each with its own budget. Confirmed findings will appear here as they're proven.",
    "pivot": "↪ Pivoting on what the last wave proved — targeted follow-ups, not a re-scan.",
    "chain": "⛓ Chaining confirmed bugs one authorised step further to prove impact.",
    "exploit": "💥 Escalating confirmed findings to demonstrated impact.",
    "planner": "🧭 Working the follow-up queue the findings themselves created.",
    "frontier": "🧭 Closing coverage gaps — surface no module has tested yet.",
    "report": "📄 Wrapping up — deduping, attaching evidence, writing the report.",
    "finalize": "📄 Wrapping up — deduping, attaching evidence, writing the report.",
}

# Lead/hardening pattern -> (group label, verdict suffix). First match wins.
_GROUP_LABELS = [
    (r"redirect to sensitive path",
     "sensitive-path redirects", "none exposed — they redirect away, detail in Activity"),
    (r"content-security-policy.*missing|\(csp\) missing",
     "missing Content-Security-Policy", "hardening only"),
    (r"strict-transport-security.*missing|\(hsts\) missing",
     "missing HSTS", "hardening only"),
    (r"x-frame-options missing|x-content-type-options missing|referrer-policy missing|permissions-policy missing|x-xss-protection missing|security-headers",
     "missing security headers", "hardening only"),
    (r"cookie.*misconfigured|cookie-flags",
     "cookie flag observations", "hardening only"),
    (r"fingerprint",
     "version fingerprints", "hardening only"),
    (r"openapi/swagger specification exposed",
     "exposed API documentation", "leads — the routes inside are now attack surface"),
    (r"directory listing",
     "directory listings", "leads, unverified"),
    (r"reflected input|reflected into dom",
     "reflected-input signals", "leads — reflection is not execution yet"),
    (r"administrative interface accessible",
     "reachable admin surfaces", "leads — reachability is not access"),
]

_INTERNAL_TYPES = {
    "planner", "trace", "coverage", "frontier", "budget",
    "governor", "graph", "replay", "retest", "oast", "stream",
}
# Decisions a colleague would say out loud; the rest are Activity detail.
_DECISION_SAY = re.compile(
    r"pivot|retrying|no authenticated session|converged|budget|"
    r"target down|stopped|skipping|unknown", re.I)


def finding_group(event: dict) -> tuple[str, str, str]:
    """(key, label, suffix) grouping a lead/hardening finding event.

    Dedupe is by class + title pattern with paths/URLs/numbers stripped,
    so 38 redirects to 38 different sensitive paths are ONE group.
    """
    cls = str(event.get("classification") or "").lower()
    if not cls:
        conf = str(event.get("confidence", "suspected")).lower()
        cls = ("confirmed" if conf == "confirmed"
               else "hardening" if conf == "hardening" else "lead")
    title = str(event.get("title") or "?")
    low = title.lower()
    for pat, label, suffix in _GROUP_LABELS:
        if re.search(pat, low):
            return (f"{cls}:{label}", label, suffix)
    pattern = re.sub(r"`[^`]*`", "`…`", title)
    pattern = re.sub(r"https?://\S+", "…", pattern)
    pattern = re.sub(r"/[A-Za-z0-9_.\-/]*", "/…", pattern)
    pattern = re.sub(r"\d+", "#", pattern).strip().lower()
    label = re.sub(r"\s+", " ", pattern)[:80] or "unverified signals"
    suffix = ("hardening only" if cls == "hardening"
              else "leads, unverified — not proof")
    return (f"{cls}:{pattern}", label, suffix)


def _clip(text: str, limit: int = 220) -> str:
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


class CalmFeed:
    """Stateful ingress gate: raw hunt events -> bounded chat lines.

    Invariants (tested): lead/hardening findings NEVER produce an
    individual chat line; module/tool calls collapse to spinner state
    plus one summary per phase; skill/planner/decision internals are
    Activity-only with a one-line summary; confirmed findings are
    immediate and deduped. ``activity`` keeps every raw event for the
    Activity tree / transcript.
    """

    def __init__(self, narrator=None):
        # narrator(state: dict) -> str | None, optional LLM one-liner at
        # phase boundaries; deterministic templates are the default and
        # the fallback. Called only from the hunt thread, never the UI.
        self.narrator = narrator
        self.activity: list[dict] = []
        self.chat_count = 0
        self.raw_count = 0
        self._groups: "OrderedDict[str, dict]" = OrderedDict()
        self._seen_confirmed: set[str] = set()
        self._seen_lines: set[str] = set()
        self._phase_key = ""
        self._thinking_in_phase = 0
        self._modules_done = 0
        self._modules_failed: list[str] = []
        self._modules_skipped = 0
        self._module_seconds = 0.0
        self._tools_done = 0
        self._skills = 0
        self._decisions = 0
        self._last_decision = ""
        self._current: tuple[str, float] | None = None  # spinner line
        self._confirmed = 0
        self._validator = {"proposed":0,"confirmed":0,"downgraded":0}
        self._leads = 0
        self._hardening = 0
        self._compact: list[dict] = []   # buffered one-line actions
        self._brain_notes = 0            # grouped brain transcript lines
        self._brain_last = ""
        self._narr_in_phase = 0          # narration cap per phase
        self._narr_suppressed = 0

    # -- spinner ---------------------------------------------------------- #
    def current_activity(self) -> str:
        """The one collapsed in-flight line: name + elapsed."""
        if not self._current:
            return ""
        name, since = self._current
        return f"⚙ {name} · {time.monotonic() - since:.0f}s"

    def counts(self) -> dict:
        return {"raw": self.raw_count, "chat": self.chat_count,
                "confirmed": self._confirmed, "leads": self._leads,
                "hardening": self._hardening,
                "groups_pending": len(self._groups)}

    # -- helpers ---------------------------------------------------------- #
    def _emit(self, out: list[dict], event: dict) -> None:
        out.append(event)
        self.chat_count += 1

    def _say(self, out: list[dict], text: str, kind: str = "narration",
             dedupe: bool = True) -> None:
        text = _clip(text, 300)
        if not text:
            return
        if dedupe and text in self._seen_lines:
            return
        self._seen_lines.add(text)
        self._emit(out, {"type": kind, "text": text})

    def _flush_groups(self, out: list[dict]) -> None:
        for g in self._groups.values():
            n, label, suffix = g["count"], g["label"], g["suffix"]
            sample = f" (e.g. {g['sample']})" if g.get("sample") and n > 1 else ""
            icon = "⚪" if g["cls"] == "hardening" else "🟡"
            self._say(out, f"{icon} {n} {label} grouped{sample} — {suffix}.",
                      kind="grouped", dedupe=False)
        self._groups.clear()

    def _flush_work_summary(self, out: list[dict]) -> None:
        parts = []
        if self._modules_done or self._modules_failed or self._modules_skipped:
            bits = [f"{self._modules_done} check(s) ran"]
            if self._module_seconds:
                bits.append(f"{self._module_seconds:.1f}s of module time")
            if self._modules_failed:
                bits.append(f"{len(self._modules_failed)} errored "
                            f"({', '.join(self._modules_failed[:3])}) — "
                            "marked UNKNOWN, not safe")
            if self._modules_skipped:
                bits.append(f"{self._modules_skipped} skipped as already covered")
            parts.append("⚙ " + ", ".join(bits) + " — detail in Activity.")
        # Tool actions already shown as compact lines; no summary dup.
        # Skills already shown as "Skill <name> Xs" compact lines.
        if self._validator["proposed"]:
            v = self._validator
            parts.append(
                f"✓ Validator checked {v['proposed']} proposed finding(s): "
                f"{v['confirmed']} confirmed by proof, "
                f"{v['downgraded']} downgraded — discovery never "
                "validates itself.")
            self._validator = {"proposed": 0, "confirmed": 0, "downgraded": 0}
        if self._decisions >= 3:
            nxt = f" Latest: {_clip(self._last_decision, 120)}" \
                if self._last_decision else ""
            parts.append(f"🧭 {self._decisions} planning decision(s) made "
                         f"(detail in Activity).{nxt}")
        for p in parts:
            self._say(out, p, kind="summary", dedupe=False)
        self._modules_done = self._modules_skipped = self._tools_done = 0
        self._modules_failed = []
        self._module_seconds = 0.0
        self._skills = self._decisions = 0
        self._last_decision = ""

    def _flush_brain(self, out: list[dict]) -> None:
        if self._brain_notes:
            latest = f" Latest: {_clip(self._brain_last, 140)}" \
                if self._brain_last else ""
            self._say(out, f"🧠 Brain: {self._brain_notes} observation(s) "
                           f"grouped (full notebook in Activity/report)."
                           f"{latest}", kind="summary", dedupe=False)
            self._brain_notes = 0
            self._brain_last = ""
        if self._narr_suppressed:
            self._say(out, f"💭 +{self._narr_suppressed} more narration "
                           f"line(s) grouped — detail in Activity.",
                      kind="summary", dedupe=False)
            self._narr_suppressed = 0

    def flush(self) -> list[dict]:
        """End-of-turn / end-of-hunt: grouped noise + work summary."""
        out: list[dict] = []
        self._flush_brain(out)
        self._flush_compact(out)
        self._flush_groups(out)
        self._flush_work_summary(out)
        return out

    # -- compact action lines (Hermes parity) ------------------------ #
    def _compact_line(self, event: dict) -> dict | None:
        """One compact line per action: Skill X 0.1s / $ ls … /
        Read file 1.0s / Search q 1.0s / tool Xs."""
        kind = str(event.get("type") or "")
        d = event.get("duration_s")
        dur = float(d) if isinstance(d, (int, float)) else 0.0
        if kind == "skill":
            return {"shell": False, "skill": True, "dur": dur,
                    "text": f"Skill {event.get('name') or 'skill'}"
                            + (f" {dur:.1f}s" if dur else "")}
        if kind != "tool":
            return None
        name = str(event.get("name") or "tool")
        detail = _clip(event.get("detail") or "", 60)
        # detail for shell is the program name only (never full shell)
        if name in ("run_command", "create_tool"):
            prog = detail.split()[0] if detail else name
            return {"shell": True, "dur": dur, "prog": prog,
                    "text": f"$ {prog} …"}
        if name in ("read_code", "list_source", "audit_source"):
            what = detail.split("=", 1)[-1] if "=" in detail else detail
            return {"shell": False, "dur": dur,
                    "text": f"Read {what or name}"
                            + (f" {dur:.1f}s" if dur else "")}
        if "search" in name or name in ("web_research", "research"):
            what = detail.split("=", 1)[-1] if "=" in detail else detail
            return {"shell": False, "dur": dur,
                    "text": f"Search {what or name}"
                            + (f" {dur:.1f}s" if dur else "")}
        return {"shell": False, "dur": dur,
                "text": f"{name}" + (f" {dur:.1f}s" if dur else "")}

    def _flush_compact(self, out: list[dict]) -> None:
        """Emit buffered compact lines, collapsing consecutive shell
        commands into '$ prog … + N commands Xs'."""
        rows, self._compact = self._compact, []
        i = 0
        while i < len(rows):
            row = rows[i]
            if row.get("shell"):
                j = i
                total = 0.0
                while j < len(rows) and rows[j].get("shell"):
                    total += rows[j].get("dur") or 0.0
                    j += 1
                n = j - i
                text = row["text"]
                if n > 1:
                    text += f" + {n - 1} commands"
                if total:
                    text += f" {total:.1f}s"
                self._say(out, text, kind="compact", dedupe=False)
                i = j
            elif row.get("skill"):
                j = i
                while j < len(rows) and rows[j].get("skill"):
                    j += 1
                n = j - i
                if n <= 3:
                    for r in rows[i:j]:
                        self._say(out, r["text"], kind="compact",
                                  dedupe=False)
                else:
                    for r in rows[i:i + 2]:
                        self._say(out, r["text"], kind="compact",
                                  dedupe=False)
                    self._say(out, f"Skill +{n - 2} more loaded",
                              kind="compact", dedupe=False)
                i = j
            else:
                self._say(out, row["text"], kind="compact",
                          dedupe=False)
                i += 1

    # -- main ingress ----------------------------------------------------- #
    def process(self, event: dict) -> list[dict]:
        if not isinstance(event, dict):
            event = {"type": "narration", "text": str(event)}
        self.raw_count += 1
        self.activity.append(event)
        kind = str(event.get("type") or "step")
        out: list[dict] = []

        if kind == "stream":
            return out
        if kind == "phase":
            self._flush_brain(out)
            self._narr_in_phase = 0
            self._flush_compact(out)
            self._flush_groups(out)
            self._flush_work_summary(out)
            key = str(event.get("key") or "")
            self._thinking_in_phase = 0
            if key != self._phase_key:
                self._phase_key = key
                text = _PHASE_NARRATION.get(key)
                if self.narrator is not None:
                    try:
                        said = self.narrator({
                            "phase": key, "label": event.get("label", ""),
                            "confirmed": self._confirmed,
                            "leads": self._leads,
                            "hardening": self._hardening})
                    except Exception:
                        said = None
                    if said:
                        text = _clip(said, 300)
                if text:
                    self._say(out, text)
                elif event.get("label"):
                    self._say(out, f"▸ {_clip(event['label'])}")
            return out
        if kind == "finding":
            self._flush_compact(out)
            cls = str(event.get("classification") or "").lower()
            if not cls:
                conf = str(event.get("confidence", "suspected")).lower()
                cls = ("confirmed" if conf == "confirmed"
                       else "hardening" if conf == "hardening" else "lead")
            if cls == "confirmed":
                self._confirmed += 1
                dedupe = str(event.get("stable_id") or
                             f"{event.get('title')}|{event.get('endpoint')}")
                if dedupe not in self._seen_confirmed:
                    self._seen_confirmed.add(dedupe)
                    self._emit(out, event)  # prominent, immediate
            else:
                if cls == "hardening":
                    self._hardening += 1
                else:
                    self._leads += 1
                key, label, suffix = finding_group(event)
                g = self._groups.setdefault(key, {
                    "count": 0, "label": label, "suffix": suffix,
                    "cls": cls, "sample": ""})
                g["count"] += 1
                if not g["sample"]:
                    g["sample"] = _clip(event.get("endpoint") or
                                        event.get("title") or "", 60)
            return out
        if kind in ("module", "tool"):
            state = str(event.get("state") or "running")
            name = str(event.get("name") or kind)
            if state == "running":
                self._current = (name, time.monotonic())
            else:
                if self._current and self._current[0] == name:
                    self._current = None
                if kind == "module":
                    if state == "completed":
                        self._modules_done += 1
                    elif state == "failed":
                        self._modules_failed.append(name)
                    elif state == "skipped":
                        self._modules_skipped += 1
                    d = event.get("duration_s")
                    if isinstance(d, (int, float)):
                        self._module_seconds += float(d)
                elif state in ("completed", "failed", "skipped"):
                    self._tools_done += 1
                    if state == "completed":
                        line = self._compact_line(event)
                        if line:
                            self._compact.append(line)
            return out
        if kind == "step":
            # Legacy text steps and named milestones are chat; a running
            # named step is spinner state only.
            if event.get("text") and not event.get("name"):
                self._say(out, str(event["text"]), dedupe=False)
            elif str(event.get("state") or "") == "running":
                self._current = (str(event.get("name") or "step"),
                                 time.monotonic())
            elif str(event.get("state") or "") in ("completed", "failed"):
                name = str(event.get("name") or "step")
                detail = _clip(event.get("detail") or event.get("result") or "")
                icon = "✓" if event.get("state") == "completed" else "✗"
                self._say(out, f"{icon} {name}" + (f" — {detail}" if detail else ""))
            return out
        if kind == "thinking":
            if self._thinking_in_phase < 3:
                self._thinking_in_phase += 1
                self._say(out, f"💭 {_clip(event.get('text') or '')}")
            return out
        if kind == "decision":
            self._decisions += 1
            self._last_decision = str(event.get("text") or "")
            if _DECISION_SAY.search(self._last_decision):
                self._say(out, f"🧭 {_clip(self._last_decision)}")
            return out
        if kind == "toolchain":
            # External recon heartbeat: name the tool + elapsed so the
            # Working line never sits silent on one phase sentence.
            text = str(event.get("text") or "")
            status = str(event.get("status") or "")
            if status in ("started", "heartbeat"):
                elapsed = event.get("elapsed_s") or 0
                self._current = (text.rstrip("…"),
                                 time.monotonic() - float(elapsed))
            elif self._current and str(event.get("tool") or "") \
                    in self._current[0]:
                self._current = None
            # Heartbeats update the spinner only — a chat line every
            # 10s per tool is exactly the flood Ahmi rejected.
            if text and status not in ("heartbeat",):
                self._say(out, text, kind="toolchain")
            return out
        if kind == "agent":
            # Five named specialists: one line per agent start/finish.
            self._flush_compact(out)
            self._say(out, str(event.get("text") or
                               f"Agent {event.get('agent', '?')}: "
                               f"{event.get('state', '')}"),
                      kind="agent")
            return out
        if kind == "skill":
            self._skills += 1
            line = self._compact_line(event)
            if line:
                self._compact.append(line)
            return out
        if kind in ("identity", "authz"):
            # Identity-diff lines are evidence, bounded by
            # requests x identities; deduped, never grouped away.
            self._say(out, str(event.get("text") or ""))
            return out
        if kind == "canary":
            self._say(out, str(event.get("text") or "🪤 canary callback"))
            return out
        if kind == "approval":
            self._emit(out, event)
            return out
        if kind == "tally":
            self._flush_brain(out)
            self._flush_groups(out)
            self._flush_work_summary(out)
            self._say(out, _clip(event.get("text") or ""),
                      kind="tally", dedupe=False)
            return out
        if kind in ("narration", "grouped", "summary"):
            text = str(event.get("text") or "").strip()
            if event.get("agent") == "brain":
                # Brain transcript: dozens of hypothesis/poke lines.
                # Group them; the notebook/report keeps every word.
                if text:
                    self._brain_notes += 1
                    self._brain_last = text
                return out
            self._flush_compact(out)
            # Narration paragraphs are colleague voice, capped per
            # phase so a chatty engine cannot flood the screen.
            if kind == "narration":
                if self._narr_in_phase >= 6:
                    self._narr_suppressed += 1
                    return out
                self._narr_in_phase += 1
            if text and text not in self._seen_lines:
                self._seen_lines.add(text)
                self._emit(out, {"type": kind, "text": text})
            return out
        if kind == "validator" and event.get("proposed") is not None:
            # Per-batch verdicts aggregate into the phase summary.
            for k in self._validator:
                self._validator[k] += int(event.get(k) or 0)
            return out
        if kind in ("coordinator", "validator"):
            # Coordinator narration is already summary-shaped (one line
            # per wave, never per worker).
            self._say(out, str(event.get("text") or ""), kind=kind)
            return out
        if kind == "worker":
            return out  # per-worker detail: Activity only
        if kind in _INTERNAL_TYPES:
            return out
        # Unknown kinds: say it once, deduped — never a flood.
        text = event.get("text") or event.get("name") or kind
        self._say(out, _clip(str(text)))
        return out


def llm_narrator(llm):
    """LLM one-line narrator for phase boundaries, fail-closed.

    Returns None (deterministic template) when no brain is configured
    or the call fails/returns junk. The prompt carries counts only —
    never credentials, payloads, or evidence bodies.
    """
    if llm is None or not getattr(llm, "enabled", False):
        return None

    def narrate(state: dict) -> str | None:
        try:
            out = llm.complete(
                "You are a senior pentester narrating your own hunt to a "
                "colleague watching live. One plain-English sentence, "
                "max 25 words, no markdown, no invented findings.",
                f"Phase: {state.get('phase')} ({state.get('label')}). "
                f"So far: {state.get('confirmed')} confirmed, "
                f"{state.get('leads')} leads, {state.get('hardening')} "
                "hardening. Say what you are doing now and why.",
                temperature=0.3, max_tokens=80)
        except Exception:
            return None
        if not out or not isinstance(out, str):
            return None
        line = _clip(out.splitlines()[0], 220)
        return line or None

    return narrate
