"""Hermes-pattern startup welcome for the zeroday deck.

Giant gradient block wordmark, then ONE boxed panel: ASCII mark on
the left; model/provider, Available Tools (real tool names),
Available Skills grouped by category (+N more), counts, approvals
mode, scope/target/session and /help on the right. One welcome line
under the box. No Activity side pane by default (F2 toggles it).
Pure functions, width-aware, NO_COLOR safe.
"""

from __future__ import annotations

import os
from pathlib import Path

from .tui_theme import ACCENT, MUTED, PRIMARY, STATUS_GOOD, TEXT

_LABEL = "#b48ce8"          # Robo/Hermes purple info labels
_GRADIENT = ("#FFB347", "#FF9A3D", "#FF7A45", "#F65A4A", "#E64550")

_FONT = {
    "Z": ["██████", "    ██", "  ██  ", "██    ", "██████"],
    "E": ["██████", "██    ", "█████ ", "██    ", "██████"],
    "R": ["█████ ", "██  ██", "█████ ", "██ ██ ", "██  ██"],
    "O": [" ████ ", "██  ██", "██  ██", "██  ██", " ████ "],
    "D": ["█████ ", "██  ██", "██  ██", "██  ██", "█████ "],
    "A": [" ████ ", "██  ██", "██████", "██  ██", "██  ██"],
    "Y": ["██  ██", "██  ██", " ████ ", "  ██  ", "  ██  "],
    "-": ["      ", "      ", "██████", "      ", "      "],
}


def wordmark_lines(word: str = "ZERODAY") -> list[str]:
    rows = [""] * 5
    for ch in word:
        glyph = _FONT[ch]
        for i in range(5):
            rows[i] += glyph[i] + " "
    return [r.rstrip() for r in rows]


def _esc(s: str) -> str:
    return str(s).replace("[", "\\[")


def collect_info(*, brain_label: str, brain_on: bool, session_id: str,
                 target: str | None, source_root: str | None = None,
                 scope: str | None = None,
                 approvals: str | None = None) -> dict:
    """Live startup facts; every probe is fail-soft so the deck always opens."""
    from . import __version__
    provider, _, model = brain_label.partition(" · ")
    if not model:
        provider, model = ("—", brain_label)
    tools: list[str] = []
    try:
        from .agent_chat import AgentChat
        tools = [t["function"]["name"]
                 for t in AgentChat(session_dir=False)._tool_schemas()]
    except Exception:
        try:
            from .agent_shell import build_tool_schemas
            tools = [t["function"]["name"]
                     for t in build_tool_schemas()]
        except Exception:
            pass
    skills: list[str] = []
    skills_by_category: dict[str, list[str]] = {}
    try:
        from .skills import SkillLibrary
        for sk in SkillLibrary().list():
            skills.append(sk.name)
            skills_by_category.setdefault(
                getattr(sk, "category", "general") or "general",
                []).append(sk.name)
    except Exception:
        pass
    jobs, daemon = 0, "off"
    try:
        from .scheduler import daemon_status, load_jobs
        jobs = len(load_jobs())
        daemon = "running" if daemon_status().get("running") else "off"
    except Exception:
        pass
    cwd = str(Path.cwd())
    home = str(Path.home())
    if cwd.startswith(home):
        cwd = "~" + cwd[len(home):]
    return {
        "version": __version__, "provider": provider, "model": model,
        "brain_on": brain_on, "session": session_id, "target": target,
        "source_root": source_root, "workspace": cwd, "tools": tools,
        "scope": scope, "approvals": approvals,
        "skills": skills, "skills_by_category": skills_by_category,
        "jobs": jobs, "daemon": daemon,
    }


def _kv(label: str, value: str) -> str:
    return f"[{_LABEL}]{label:<10}[/][{TEXT}]{_esc(value)}[/]"


_MARK = [
    "        ▄██████▄        ",
    "      ██▀      ▀██      ",
    "     ██   ▄▄▄▄   ██     ",
    "    ██   █    █   ██    ",
    "    ██   █ ▄▄ █   ██    ",
    "     ██  █    █  ██     ",
    "      ██▄ ▀▀▀▀ ▄██      ",
    "        ▀██████▀        ",
    "     ════╪════╪════     ",
    "        zeroday         ",
    "   autonomous pentest   ",
    "        ◆ ◆ ◆           ",
]


def _vis(s: str) -> int:
    import re
    return len(re.sub(r"\[/?[^\]]*\]", "", s).replace("\\[", "["))


def _wrap_words(words: list[str], width: int) -> list[str]:
    lines, cur = [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}" if cur else w
    if cur:
        lines.append(cur)
    return lines or [""]


def welcome_markup(info: dict, width: int = 120) -> str:
    """Wordmark + boxed Hermes panel + one welcome line (Rich markup)."""
    lines: list[str] = []
    if width >= 52:
        for row, colour in zip(wordmark_lines(), _GRADIENT):
            lines.append(f"[bold {colour}]{row}[/]")
    else:
        lines.append(f"[bold {ACCENT}]ZERODAY[/]")
    lines.append(f"[{MUTED}]autonomous pentest agent  ◆  by Ignitee Now"
                 f"  ·  v{info['version']}[/]")
    brain = "on — LLM driving" if info["brain_on"] else \
        "deterministic — zeroday setup"
    tools = info.get("tools") or []
    skills = info.get("skills") or []
    by_cat = info.get("skills_by_category") or {}
    box_w = max(60, min(width - 2, 152))
    mark_w = 26 if box_w >= 100 else 0
    right_w = box_w - mark_w - 7   # borders + padding + divider
    right: list[str] = []
    right.append(f"[bold {TEXT}]{_esc(info['model'])}[/]"
                 f"[{MUTED}] · {_esc(info['provider'])} · {brain}[/]")
    right.append(f"[{_LABEL}]approvals[/] [{TEXT}]"
                 f"{_esc(info.get('approvals') or 'autonomous (dangerous only)')}[/]"
                 f"[{MUTED}] · scope: "
                 f"{_esc(info.get('scope') or 'authorized only')}[/]")
    right.append(f"[{_LABEL}]target[/] [{TEXT}]"
                 f"{_esc(info.get('target') or 'none — say hunt <url>')}[/]"
                 f"[{MUTED}] · session {_esc(str(info['session']))}"
                 f" · {info.get('workspace', '')}[/]")
    right.append("")
    right.append(f"[bold {ACCENT}]Available Tools[/]"
                 f"[{MUTED}] ({len(tools)})[/]")
    for chunk in _wrap_words([f"{t}," for t in tools], right_w):
        right.append(f"[{MUTED}]{_esc(chunk.rstrip(','))}[/]")
    right.append(f"[bold {ACCENT}]Available Skills[/]"
                 f"[{MUTED}] ({len(skills)})[/]")
    shown_cats = 0
    for cat in sorted(by_cat):
        names = by_cat[cat]
        head = ", ".join(names[:4])
        more = f" +{len(names) - 4} more" if len(names) > 4 else ""
        line = f"{cat}: {head + more}"
        if len(line) > right_w:
            line = line[:right_w - 1] + "…"
        right.append(f"[{_LABEL}]{_esc(cat)}:[/] "
                     f"[{MUTED}]{_esc(line[len(cat) + 2:])}[/]")
        shown_cats += 1
        if shown_cats >= 8:
            rest = sum(len(v) for k, v in by_cat.items()
                       if k not in sorted(by_cat)[:8])
            if rest:
                right.append(f"[{MUTED}]… +{rest} more skills[/]")
            break
    if not by_cat and skills:
        for chunk in _wrap_words([f"{t}," for t in skills], right_w)[:3]:
            right.append(f"[{MUTED}]{_esc(chunk.rstrip(','))}[/]")
    right.append(f"[{MUTED}]{len(tools)} tools · {len(skills)} skills · "
                 f"46 attack modules · scheduler daemon "
                 f"{info.get('daemon', 'off')} · {info.get('jobs', 0)} "
                 f"job(s) · [/][{PRIMARY}]/help[/]")
    # Assemble the box.
    inner = box_w - 2
    lines.append(f"[{PRIMARY}]╭{'─' * inner}╮[/]")
    rows = max(len(right), len(_MARK) if mark_w else 0)
    for i in range(rows):
        r = right[i] if i < len(right) else ""
        if mark_w:
            mark = _MARK[i] if i < len(_MARK) else " " * mark_w
            left = f"[{ACCENT}]{mark:<{mark_w}}[/][{MUTED}]│[/] "
            pad = inner - mark_w - 3 - _vis(r)
        else:
            left = " "
            pad = inner - 1 - _vis(r)
        lines.append(f"[{PRIMARY}]│[/]{left}{r}"
                     f"{' ' * max(0, pad)}[{PRIMARY}]│[/]")
    lines.append(f"[{PRIMARY}]╰{'─' * inner}╯[/]")
    lines.append(f"[{TEXT}]Hey — I'm zeroday, healthy and ready. "
                 f"[/][bold {PRIMARY}]What are we hunting today?[/]")
    out = "\n".join(lines)
    if os.environ.get("NO_COLOR") is not None:
        import re
        out = re.sub(r"\[/?[^\]]*\]", "", out).replace("\\[", "[")
    return out


def welcome_plain(info: dict, width: int = 120) -> str:
    import re
    return re.sub(r"\[/?[^\]]*\]", "",
                  welcome_markup(info, width)).replace("\\[", "[")
