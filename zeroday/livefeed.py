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
                "skill", "trace"):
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


def print_event(event: dict) -> None:
    """Headless live feed: one plain step line, flushed immediately."""
    if event.get("type") == "stream":
        return
    print(format_plain(event), flush=True)
