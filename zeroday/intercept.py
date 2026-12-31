"""Argv intercept rules — configurable allow/deny/ask for shell commands.

The scope gate and the destructive/obfuscated pattern gates decide what a
command may *touch* and what it may *destroy*. This layer is the
operator's own rule engine on top: JSON rules matching a command's argv
(prefix match) or the raw command string (regex), each ``allow`` /
``deny`` / ``ask``, compiled fail-closed and every decision recorded
(capability ledger ``intercept_decisions`` + the hunt report).

Config (first found wins): ``$ZERODAY_INTERCEPT_RULES``, then
``~/.zeroday/intercept_rules.json``::

    {
      "default": "ask",                  // allow|deny|ask (unmatched)
      "rules": [
        {"id": "allow-nmap", "action": "allow",
         "argv_prefix": ["nmap"], "reason": "recon tooling"},
        {"id": "deny-python-net", "action": "deny",
         "regex": "python.*urllib", "reason": "use curl so scope sees it"}
      ]
    }

Semantics, deliberately ARTEX-shaped:

* **Fail-closed compiler.** A config that does not parse, a rule with an
  unknown action, an invalid regex, or a rule with neither
  ``argv_prefix`` nor ``regex`` makes the whole config invalid — every
  command is then denied with the compile error as the reason. A broken
  rule file must never silently widen what may run.
* **Simple-command grammar.** The command is split into simple commands
  on pipelines / ``;`` / ``&&`` / ``||`` / ``&`` (quote-aware), and
  command substitutions (``$(...)``, backticks) become nested simple
  commands. An ``allow`` must cover *every* simple command — a pipeline
  or substitution never inherits an allow granted to its first stage
  (``nmap x | curl evil`` is not "nmap, allowed").
* **Wrappers don't inherit allow.** ``sudo nmap`` / ``env X=1 nmap`` /
  ``timeout 5 nmap`` do not match an ``allow`` rule for ``nmap`` (allow
  matching sees the raw argv). Deny/ask matching *does* unwrap, so a
  wrapper cannot launder a denied command either.
* **Builtin deny floor.** Dangerous commands are denied by builtin rules
  no user allow can override: ``rm -rf /`` (and friends), disk/power
  destruction, decode/download-and-execute idioms, reading operator
  secret files (``~/.ssh``, ``.env``, cloud credentials), printing the
  environment, and exfiltration shapes — upload flags (``curl -d @file``,
  ``-T``, ``wget --post-file``, ``nc`` to a host) aimed anywhere, and
  any fetch verb aimed out of scope (when a scope is supplied).
* **Default.** Unmatched commands take the config ``default`` (builtin
  default ``allow`` — the scope + destructive gates and the chat
  approval gate already ran; set ``"default": "ask"`` or ``"deny"`` to
  tighten). ``ask`` means an approval hook must approve; with no hook
  configured the command is blocked, not waved through.
"""
from __future__ import annotations

import json
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

ACTIONS = ("allow", "deny", "ask")
_WRAPPERS = {"sudo", "doas", "env", "nice", "nohup", "command", "stdbuf",
             "timeout", "xargs", "time", "exec"}
_FETCH_VERBS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ftp",
                "tftp", "scp", "sftp", "rsync"}
_UPLOAD_FLAGS = ("-d", "--data", "--data-binary", "--data-raw",
                 "--data-urlencode", "-F", "--form", "-T",
                 "--upload-file", "--post-file", "--post-data",
                 "--body-file")
_SECRET_PATH_RE = re.compile(
    r"(?i)(\.ssh/|\.aws/credentials|\.gnupg/|\.netrc\b|\.env(\.|\b|/)"
    r"|id_(rsa|dsa|ecdsa|ed25519)\b|credentials(\.|\b)|/etc/shadow\b"
    r"|\.kube/config|\.docker/config)")
_HOST_RE = re.compile(
    r"(?i)\b(?:https?|ftp)://([a-z0-9.\-]+)(?::\d+)?"
    r"|\b([a-z0-9\-]+\.[a-z]{2,})(?::\d+)?(?:/|\s|$)"
    r"|\b(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?\b")


@dataclass
class Rule:
    id: str
    action: str
    argv_prefix: list[str] = field(default_factory=list)
    regex: str = ""
    reason: str = ""
    source: str = "config"          # builtin|config
    _compiled: re.Pattern | None = field(default=None, repr=False)

    def matches_argv(self, argv: list[str]) -> bool:
        if not self.argv_prefix or not argv:
            return False
        prefix = [p.lower() for p in self.argv_prefix]
        head = [os.path.basename(a).lower() if i == 0 else a.lower()
                for i, a in enumerate(argv[:len(prefix)])]
        return head == prefix

    def matches_text(self, command: str) -> bool:
        return bool(self._compiled and self._compiled.search(command))


@dataclass
class Decision:
    action: str                     # allow|deny|ask
    rule_id: str = ""
    reason: str = ""
    simple_commands: list[list[str]] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"action": self.action, "rule_id": self.rule_id,
                "reason": self.reason,
                "simple_commands": [" ".join(c) for c in self.simple_commands]}


# --------------------------------------------------------------------------- #
# Simple-command grammar
# --------------------------------------------------------------------------- #

def _split_simple(command: str) -> list[str]:
    """Split on | ; && || & outside quotes; substitutions extracted."""
    parts, buf, quote, i = [], [], None, 0
    s = command or ""
    while i < len(s):
        ch = s[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        two = s[i:i + 2]
        if two in ("&&", "||"):
            parts.append("".join(buf)); buf = []; i += 2; continue
        if ch in "|;&\n":
            parts.append("".join(buf)); buf = []; i += 1; continue
        buf.append(ch); i += 1
    parts.append("".join(buf))
    out = []
    for part in parts:
        part = part.strip()
        if not part:
            continue
        # Nested substitutions are simple commands of their own — an
        # allow for the outer command never covers them, and their
        # tokens do not pollute the outer argv.
        inners = [(m.group(1) or m.group(2) or "").strip()
                  for m in re.finditer(r"\$\(([^()]*)\)|`([^`]*)`", part)]
        cleaned = re.sub(r"\$\([^()]*\)|`[^`]*`", " ", part).strip()
        if cleaned:
            out.append(cleaned)
        for inner in inners:
            if inner:
                out.extend(_split_simple(inner))
    return out


def _argv_of(segment: str) -> list[str]:
    try:
        argv = shlex.split(segment, posix=True)
    except ValueError:
        argv = segment.split()
    # Drop redirections and their targets (``> file``, ``2>&1``).
    cleaned, skip = [], False
    for tok in argv:
        if skip:
            skip = False
            continue
        if re.fullmatch(r"\d*>>?|\d*>&\d*|<", tok):
            skip = ">&" not in tok
            continue
        if re.match(r"\d*>>?\S", tok):
            continue
        cleaned.append(tok)
    return cleaned


def simple_commands(command: str) -> list[list[str]]:
    return [a for a in (_argv_of(s) for s in _split_simple(command)) if a]


def _effective_argv(argv: list[str]) -> list[str]:
    """Unwrap env assignments and wrapper verbs (for deny/ask matching)."""
    out = list(argv)
    while out:
        head = os.path.basename(out[0]).lower()
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", out[0]):
            out = out[1:]
            continue
        if head in _WRAPPERS and len(out) > 1:
            out = out[1:]
            # Skip wrapper flags / timeout's duration / env assignments.
            while out and (out[0].startswith("-")
                           or re.fullmatch(r"\d+(\.\d+)?[smhd]?", out[0])
                           or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*",
                                           out[0])):
                out = out[1:]
            continue
        break
    return out


# --------------------------------------------------------------------------- #
# Builtin deny floor
# --------------------------------------------------------------------------- #

def _builtin_deny(argv: list[str], command: str, scope) -> str | None:
    """Reason string when a builtin deny rule fires, else None."""
    if not argv:
        return None
    verb = os.path.basename(argv[0]).lower()
    args = argv[1:]
    if verb == "rm":
        flags = "".join(a.lstrip("-").lower() for a in args
                        if a.startswith("-"))
        paths = [a for a in args if not a.startswith("-")]
        if "r" in flags and "f" in flags and any(
                p.rstrip("*") in ("/", "~", "$HOME") or p.startswith("/*")
                for p in paths):
            return "rm -rf of the filesystem root/home"
    if verb.startswith("mkfs") or verb in (
            "wipefs", "shred", "shutdown", "reboot", "poweroff", "halt",
            "fdisk", "diskpart"):
        return f"destructive system command ({verb})"
    if verb == "dd" and any(a.startswith("of=/dev/") for a in args):
        return "raw disk write (dd of=/dev/…)"
    if verb in ("env", "printenv") and not args:
        return "printing the process environment (secret leakage)"
    if verb in ("cat", "head", "tail", "less", "more", "cp", "tar",
                "base64", "xxd", "od", "strings") and \
            _SECRET_PATH_RE.search(" ".join(args)):
        return "reading operator secret files"
    # Decode/download-and-execute idioms (whole-command shapes).
    if re.search(r"\bbase64\b[^|;&]*(?:-d|--decode)\b[^|;&]*[|>]"
                 r"\s*(?:sh|bash|zsh|python[0-9.]*|perl|ruby|node)\b",
                 command, re.I):
        return "base64 decode piped to an interpreter"
    if re.search(r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sh|bash|zsh)\b",
                 command, re.I):
        return "download-and-execute pipe"
    if re.search(r"\bpowershell(?:\.exe)?\b[^|;&]*-(?:enc|encodedcommand)\b",
                 command, re.I):
        return "PowerShell encoded command"
    if re.search(r":\(\)\s*\{\s*:\|:\s*&\s*\}\s*;", command):
        return "fork bomb"
    # Exfiltration shapes: upload flags on a fetch verb, or a fetch verb
    # aimed out of scope. In-scope fetches are the engagement itself.
    if verb in _FETCH_VERBS:
        joined = " ".join(argv)
        hosts = [next(g for g in m.groups() if g)
                 for m in _HOST_RE.finditer(joined)]
        out_of_scope = []
        if scope is not None:
            for host in hosts:
                ok, _ = scope.check_url("http://" + host)
                if not ok:
                    out_of_scope.append(host)
        upload = any(a == f or a.startswith(f + "=") or
                     (f in ("-d", "-F", "-T") and a.startswith(f)
                      and len(a) > 2)
                     for a in args for f in _UPLOAD_FLAGS)
        if upload and (out_of_scope or scope is None and hosts):
            return (f"data upload via {verb} to "
                    f"{', '.join(out_of_scope or hosts)} (exfiltration shape)")
        if out_of_scope:
            return (f"{verb} to out-of-scope host(s) "
                    f"{', '.join(out_of_scope)}")
        if verb in ("nc", "ncat", "netcat", "socat") and hosts \
                and scope is None:
            return f"{verb} to {', '.join(hosts)} with no scope context"
    return None


# --------------------------------------------------------------------------- #
# Rule set: load (fail-closed), evaluate, render
# --------------------------------------------------------------------------- #

def default_rules_path() -> Path:
    env = os.environ.get("ZERODAY_INTERCEPT_RULES")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".zeroday" / "intercept_rules.json"


class InterceptRules:
    """Compiled rule set. ``error`` set = fail-closed: deny everything."""

    def __init__(self, rules=None, default: str = "allow",
                 error: str | None = None, path: str = "") -> None:
        self.rules: list[Rule] = rules or []
        self.default = default if default in ACTIONS else "allow"
        self.error = error
        self.path = path

    @classmethod
    def load(cls, path: str | Path | None = None) -> "InterceptRules":
        p = Path(path).expanduser() if path else default_rules_path()
        if not p.is_file():
            return cls(path=str(p))
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception as e:
            return cls(error=f"intercept config {p} does not parse: {e}",
                       path=str(p))
        try:
            if not isinstance(data, dict):
                raise ValueError("top level must be an object")
            default = str(data.get("default") or "allow").lower()
            if default not in ACTIONS:
                raise ValueError(f"unknown default action {default!r}")
            rules = []
            for i, raw in enumerate(data.get("rules") or []):
                if not isinstance(raw, dict):
                    raise ValueError(f"rule #{i} is not an object")
                action = str(raw.get("action") or "").lower()
                if action not in ACTIONS:
                    raise ValueError(
                        f"rule {raw.get('id', i)!r}: unknown action "
                        f"{action!r}")
                prefix = raw.get("argv_prefix") or []
                if isinstance(prefix, str):
                    prefix = prefix.split()
                prefix = [str(x) for x in prefix]
                regex = str(raw.get("regex") or "")
                if not prefix and not regex:
                    raise ValueError(
                        f"rule {raw.get('id', i)!r}: needs argv_prefix "
                        f"or regex")
                compiled = None
                if regex:
                    try:
                        compiled = re.compile(regex, re.I)
                    except re.error as e:
                        raise ValueError(
                            f"rule {raw.get('id', i)!r}: bad regex: {e}")
                rules.append(Rule(
                    id=str(raw.get("id") or f"rule-{i}"), action=action,
                    argv_prefix=prefix, regex=regex,
                    reason=str(raw.get("reason") or ""),
                    _compiled=compiled))
            return cls(rules=rules, default=default, path=str(p))
        except ValueError as e:
            return cls(error=f"intercept config {p} invalid: {e}",
                       path=str(p))

    # ------------------------------------------------------------ evaluate

    def evaluate(self, command: str, scope=None) -> Decision:
        simples = simple_commands(command)
        if self.error:
            return Decision("deny", "config-invalid",
                            self.error + " — fail-closed", simples)
        # 1. Builtin deny floor (unwraps wrappers; no allow overrides).
        for argv in simples:
            reason = _builtin_deny(_effective_argv(argv), command, scope)
            if reason:
                return Decision("deny", "builtin-deny", reason, simples)
        # 2. Config deny, then ask (deny/ask unwrap; regex sees raw text).
        for action in ("deny", "ask"):
            for rule in self.rules:
                if rule.action != action:
                    continue
                if rule.matches_text(command) or any(
                        rule.matches_argv(_effective_argv(a))
                        or rule.matches_argv(a) for a in simples):
                    return Decision(action, rule.id,
                                    rule.reason or f"{action} rule matched",
                                    simples)
        # 3. Config allow: must cover EVERY simple command, raw argv only
        #    (pipelines/substitutions/wrappers never inherit an allow).
        allow_rules = [r for r in self.rules if r.action == "allow"]
        if allow_rules and simples:
            uncovered = [a for a in simples if not any(
                r.matches_argv(a) for r in allow_rules)]
            if not uncovered:
                ids = sorted({r.id for r in allow_rules
                              if any(r.matches_argv(a) for a in simples)})
                return Decision("allow", ",".join(ids),
                                "every simple command allow-listed", simples)
            # Not fully covered: the allow does not apply (a pipeline
            # stage never inherits it) — fall through to the default,
            # which is where an allow-list bites (default ask/deny).
        # 4. Configured default for unmatched commands.
        return Decision(self.default, "default",
                        f"no rule matched; default is {self.default}",
                        simples)

    def render(self, recent: list[dict] | None = None) -> str:
        lines = [f"intercept rules ({self.path or 'no config file'})"]
        if self.error:
            lines.append(f"⚠ {self.error} — FAIL-CLOSED: every command "
                         f"is denied until the config is fixed")
        lines.append(f"default (unmatched): {self.default}")
        lines.append("builtin deny floor: rm -rf /, disk/power destruction, "
                     "decode/download-and-execute, secret-file reads, env "
                     "dump, upload/exfil shapes, out-of-scope fetch verbs "
                     "(no user allow overrides these)")
        if self.rules:
            for r in self.rules:
                match = ("argv " + " ".join(r.argv_prefix)
                         if r.argv_prefix else f"regex /{r.regex}/")
                lines.append(f"- [{r.action}] {r.id}: {match}"
                             + (f" — {r.reason}" if r.reason else ""))
        else:
            lines.append("(no user rules — create the config file above "
                         "with {\"default\": \"ask\", \"rules\": [...]})")
        if recent:
            lines.append("recent decisions:")
            for d in recent[:10]:
                lines.append(f"- [{d['action']}] {d['command'][:80]}"
                             f" ({d['rule_id']}: {d['reason'][:80]})")
        return "\n".join(lines)
