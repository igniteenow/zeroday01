"""Startup banner shared by the one-shot CLI and the interactive agent shell.

One look, everywhere: a framed wordmark plus an aligned engagement brief
(target, brain, engine posture, scope note). Unicode box drawing when the
console supports it, plain ASCII otherwise — legacy Windows consoles with a
non-UTF codepage must never crash on a banner.
"""

from __future__ import annotations

import sys

_WORDMARK = "zeroday · autonomous penetration-testing agent"


def _unicode_ok() -> bool:
    enc = (getattr(sys.stdout, "encoding", None) or "").lower()
    return "utf" in enc


def _frame(lines: list[str]) -> str:
    w = max(len(line) for line in lines)
    if _unicode_ok():
        top, bar, bot = "┌" + "─" * (w + 2) + "┐", "│", "└" + "─" * (w + 2) + "┘"
    else:
        top, bar, bot = "+" + "-" * (w + 2) + "+", "|", "+" + "-" * (w + 2) + "+"
    body = [f"{bar} {line.ljust(w)} {bar}" for line in lines]
    return "\n".join([top, *body, bot])


def wordmark() -> str:
    """The framed product mark printed once at session start."""
    return _frame([_WORDMARK])


def _kv(label: str, value: str) -> str:
    return f"   {label:<8}{value}"


def engagement_brief(
    target: str,
    *,
    brain: str,
    guard: str | None = None,
    engine: str | None = None,
) -> str:
    """The aligned key/value block under the wordmark: what is being hunted,
    with which brain, under which rules."""
    lines = [_kv("target", target), _kv("brain", brain)]
    if guard:
        lines[1] += f"   guard {guard}"
    if engine:
        lines.append(_kv("engine", engine))
    lines.append(_kv("scope", "authorized targets only — "
                              "every finding carries request/response evidence"))
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Hermes/Robo/OpenClaw-pattern startup banner: big wordmark, engine posture,
# brain + scope status. Pure ASCII art (safe on Kali/Ubuntu/Red Hat/macOS and
# legacy Windows consoles); colour only on a TTY and never under NO_COLOR.
# --------------------------------------------------------------------------- #

import os as _os

_ASCII = """
##### ##### #####   ###  #####   #   #   #
    # #     #    # #   # #    # # #   # #
   #  ####  #####  #   # #    # #####  #
  #   #     #   #  #   # #    # #   #  #
##### ##### #    #  ###  #####  #   #  #
""".strip(chr(10))


def _colour_ok() -> bool:
    if _os.environ.get("NO_COLOR") is not None:
        return False
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


def engine_status(brain_on: bool = False) -> list[tuple[str, str]]:
    """The three engines Ahmi named, with live posture."""
    return [
        ("reasoning", "LLM-augmented hypotheses" if brain_on
         else "deterministic hypotheses (no LLM key)"),
        ("decision", "attack plan by severity x confidence, coverage ledger"),
        ("attack", "46 modules / 12 bug classes, evidence + PoC per finding"),
    ]


def startup_banner(*, brain: str = "deterministic (no LLM)",
                   brain_on: bool = False, scope: str = "authorized targets only",
                   version: str | None = None) -> str:
    if version is None:
        try:
            from . import __version__ as version
        except Exception:
            version = "1.0.0"
    art = _ASCII
    if _colour_ok():
        art = "\x1b[38;5;208m" + art + "\x1b[0m"
    lines = [art,
             f"  zeroday v{version} - autonomous pentest agent (pentest only)",
             f"  brain     {brain}"]
    for name, desc in engine_status(brain_on):
        lines.append(f"  {name:<10}{desc}")
    lines.append(f"  scope     {scope}")
    lines.append("  What are we hunting today?")
    return "\n".join(lines)
