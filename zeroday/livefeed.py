"""Live step feed — every agent step, shown as it happens.

Robo/Hermes/OpenClaw pattern: thinking indicator with elapsed time, a
tool/module execution feed (name + args, then ✓/✗ + duration), phase
banners, findings the moment they are found, and a running tally.
This module is the single formatter: the TUI renders markup, headless
(--message / daemon / NO_COLOR) renders the same lines as plain text.
"""
from __future__ import annotations

import os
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
    if kind == "thinking":
        return f"💭 Thinking… {event.get('text', '')}".rstrip()
    if kind == "decision":
        return f"🧭 Decision: {event.get('text', '')}"
    if kind == "finding":
        sev = str(event.get("severity", "info")).lower()
        return (f"{SEV_ICON.get(sev, '⚪')} {sev.upper()} FOUND: "
                f"{event.get('title', '?')} — {event.get('endpoint', '')} "
                f"({event.get('confidence', 'suspected')})")
    if kind == "approval":
        return f"⚠ Approval needed: {event.get('text', '')} — reply yes/no"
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
    if kind == "thinking":
        return f"[italic #c792ea]{plain}[/]"
    if kind == "decision":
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
    """Running tally: counts by severity + confirmed."""
    from collections import Counter
    rows = list(findings or [])
    counts = Counter(str(getattr(f, "severity", None) or
                         (f.get("severity") if isinstance(f, dict) else "info")
                         ).lower() for f in rows)
    conf = sum(1 for f in rows
               if (getattr(f, "confidence", None) or
                   (f.get("confidence") if isinstance(f, dict) else "")) == "confirmed")
    parts = [f"{SEV_ICON[s]} {counts[s]} {s}" for s in
             ("critical", "high", "medium", "low", "info") if counts.get(s)]
    return (f"{len(rows)} finding(s) so far ({conf} confirmed)"
            + (" · " + " · ".join(parts) if parts else ""))


def print_event(event: dict) -> None:
    """Headless live feed: one plain step line, flushed immediately."""
    if event.get("type") == "stream":
        return
    print(format_plain(event), flush=True)
