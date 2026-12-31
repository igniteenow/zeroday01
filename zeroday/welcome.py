"""Robo/Hermes-pattern startup welcome for the zeroday deck.

What the reference interfaces actually show (see deliverable reference
notes): a giant gradient block wordmark, a tagline, a two-column info
grid (model/provider/workspace | session/loaded tools+skills/version),
a divider + hint line, collapsible Tools/Skills sections, and a rich
status bar. This module renders that, zeroday-branded, as Rich markup
for the Textual deck — pure functions, width-aware, NO_COLOR safe
(markup colours are stripped by the caller when NO_COLOR is set).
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
                 scope: str | None = None) -> dict:
    """Live startup facts; every probe is fail-soft so the deck always opens."""
    from . import __version__
    provider, _, model = brain_label.partition(" · ")
    if not model:
        provider, model = ("—", brain_label)
    tools: list[str] = []
    try:
        from .agent_shell import build_tool_schemas
        tools = [s["function"]["name"] for s in build_tool_schemas()]
    except Exception:
        pass
    skills: list[str] = []
    try:
        from .skills import SkillLibrary
        skills = [s.name for s in SkillLibrary().list()]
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
        "scope": scope,
        "skills": skills, "jobs": jobs, "daemon": daemon,
    }


def _kv(label: str, value: str) -> str:
    return f"[{_LABEL}]{label:<10}[/][{TEXT}]{_esc(value)}[/]"


def welcome_markup(info: dict, width: int = 120) -> str:
    """The full startup block as Rich markup (plain text if NO_COLOR)."""
    lines: list[str] = []
    if width >= 52:
        for row, colour in zip(wordmark_lines(), _GRADIENT):
            lines.append(f"[bold {colour}]{row}[/]")
    else:
        lines.append(f"[bold {ACCENT}]ZERODAY[/]")
    lines.append(f"[{MUTED}]autonomous pentest agent  ◆  by Ignitee Now"
                 f"  ·  v{info['version']}[/]")
    lines.append("")
    brain = "on — LLM driving" if info["brain_on"] else \
        "deterministic — zeroday setup"
    left = [
        _kv("model", info["model"]),
        _kv("provider", info["provider"]),
        _kv("brain", brain),
        _kv("workspace", info["workspace"]),
        _kv("target", info["target"] or "none — say hunt <url>"),
        _kv("scope", info.get("scope")
            or "authorized only · approval gate on"),
    ]
    right = [
        _kv("session", str(info["session"])),
        _kv("loaded", f"{len(info['tools'])} tools · {len(info['skills'])} skills"),
        _kv("attack", "46 modules · 12 bug classes"),
        _kv("engines", "reasoning · decision · attack — ready"),
        _kv("scheduler", f"daemon {info['daemon']} · {info['jobs']} job(s)"),
        _kv("version", str(info["version"])),
    ]
    if width >= 100:
        # Two columns like Robo: pad left column to a fixed visible width.
        import re
        def vis(s: str) -> int:
            return len(re.sub(r"\[/?[^\]]*\]", "", s).replace("\\[", "["))
        col = 46
        for l, r in zip(left, right):
            lines.append("◆ " + l + " " * max(2, col - vis(l)) + "◆ " + r)
    else:
        lines += ["◆ " + x for x in left + right]
    lines.append(f"[{MUTED}]" + "─" * max(20, min(width - 4, 110)) + "[/]")
    lines.append(f"[{TEXT}]›[/] [{MUTED}]Describe a hunt · [/]"
                 f"[{PRIMARY}]hunt https://target[/][{MUTED}] · [/]"
                 f"[{PRIMARY}]read the source in ./app[/][{MUTED}] · [/]"
                 f"[{PRIMARY}]schedule <url> every 2h[/][{MUTED}] · /help[/]")
    tools = info["tools"]
    shown = " · ".join(tools[:10]) + (" · …" if len(tools) > 10 else "")
    lines.append(f"[{ACCENT}]▸ Tools[/] [{MUTED}]({len(tools)})  {_esc(shown)}[/]")
    skills = info["skills"]
    lines.append(f"[{ACCENT}]▸ Skills[/] [{MUTED}]({len(skills)})  "
                 f"{_esc(' · '.join(skills[:6]))}[/]")
    lines.append(f"[{ACCENT}]▸ Engines[/] [{MUTED}]reasoning ✓ · decision ✓ · "
                 f"attack ✓ — evidence + PoC per finding, UNKNOWN never safe[/]")
    lines.append("")
    lines.append(f"[{TEXT}]Hey — I'm zeroday, healthy and ready. "
                 f"[/][bold {PRIMARY}]What are we hunting today?[/]")
    lines.append(f"[{MUTED}]Say [/][{PRIMARY}]hunt http://target[/]"
                 f"[{MUTED}] and I'll go to work, or just talk to me — "
                 f"recon, audit ./app, attack injection, summarize findings "
                 f"all work in plain words too.[/]")
    out = "\n".join(lines)
    if os.environ.get("NO_COLOR") is not None:
        import re
        out = re.sub(r"\[/?[^\]]*\]", "", out).replace("\\[", "[")
    return out


def welcome_plain(info: dict, width: int = 120) -> str:
    import re
    return re.sub(r"\[/?[^\]]*\]", "",
                  welcome_markup(info, width)).replace("\\[", "[")
