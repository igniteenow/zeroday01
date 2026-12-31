"""Out-of-box tool-building loop: no fitting module -> build one.

When a hypothesis/surface has no fitting deterministic module, the
agent does not stop at its prewritten code:

1. GAP CHECK — module registry + taxonomy keywords. A fitting module
   means no tool is built (use the proven module).
2. BUILD — LLM writes the probe script when a brain exists;
   deterministic template fallback otherwise. The script must pass
   the dangerous-command classifier and embed its scope host check.
3. RUN — sandboxed (hands.run_code jail), scope-gated, output parsed
   as JSON. Every probe carries a NEGATIVE CONTROL (benign input);
   a finding is only proposed when the canary fires and the control
   does not. Confirmed still means demonstrated proof.
4. SAVE + REUSE — tool saved to ~/.zeroday/tools/ with an index entry
   and a skill entry; the next hunt with the same gap reuses the
   saved tool instead of rebuilding.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlparse

# Hypothesis kinds a deterministic module already covers.
_KNOWN = {
    "sqli": "sqli", "sql injection": "sqli", "xss": "reflected_xss",
    "ssrf": "ssrf", "idor": "idor", "csrf": "csrf", "jwt": "jwt",
    "ssti": "ssti", "xxe": "xxe", "path traversal": "path_traversal",
    "open redirect": "open_redirect", "cors": "cors",
    "command injection": "command_injection",
    "nosql": "nosql_injection", "graphql": "graphql",
    "cache poisoning": "cache_poisoning", "race": "race_condition",
    "deserialization": "deserialization",
}


def tools_dir() -> Path:
    return Path(os.environ.get("ZERODAY_TOOLS_DIR")
                or Path.home() / ".zeroday" / "tools")


def fitting_module(hypothesis: dict) -> str | None:
    """Existing module for this hypothesis kind, or None = gap."""
    kind = str(hypothesis.get("kind") or
               hypothesis.get("title") or "").lower()
    try:
        from .attack import module_names
        names = set(module_names())
    except Exception:
        names = set()
    for key, module in _KNOWN.items():
        if key in kind and module in names:
            return module
    slug = re.sub(r"[^a-z0-9]+", "_", kind).strip("_")
    return slug if slug in names else None


def _slug(hypothesis: dict) -> str:
    base = str(hypothesis.get("kind") or "probe").lower()
    base = re.sub(r"[^a-z0-9]+", "-", base).strip("-")[:40] or "probe"
    host = urlparse(str(hypothesis.get("endpoint") or "")).hostname or ""
    digest = hashlib.sha256(
        f"{base}|{host}|{hypothesis.get('param', '')}".encode()
    ).hexdigest()[:8]
    return f"{base}-{digest}"


def _index_path() -> Path:
    return tools_dir() / "index.json"


def _load_index() -> dict:
    try:
        return json.loads(_index_path().read_text())
    except Exception:
        return {}


def find_saved_tool(hypothesis: dict) -> dict | None:
    entry = _load_index().get(_slug(hypothesis))
    if entry and Path(entry.get("path", "")).exists():
        return entry
    return None


_TEMPLATE = '''#!/usr/bin/env python3
"""Auto-built probe: {kind} on {endpoint} (param {param}).
Scope-locked to {host}; canary + negative control; JSON verdict."""
import json, sys, urllib.parse, urllib.request

ENDPOINT = {endpoint!r}
PARAM = {param!r}
HOST = {host!r}
CANARY = {canary!r}
PAYLOAD = {payload!r}
BENIGN = "zerodaybenigncontrol"

def fetch(value):
    parts = urllib.parse.urlparse(ENDPOINT)
    assert parts.hostname == HOST, "scope lock: host mismatch"
    qs = dict(urllib.parse.parse_qsl(parts.query))
    qs[PARAM] = value
    url = urllib.parse.urlunparse(parts._replace(
        query=urllib.parse.urlencode(qs)))
    req = urllib.request.Request(url, headers={{"User-Agent": "zeroday-probe"}})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read(200000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(200000).decode("utf-8", "replace")

status_p, body_p = fetch(PAYLOAD)
status_c, body_c = fetch(BENIGN)
found = CANARY in body_p and CANARY not in body_c
print(json.dumps({{"found": found, "canary": CANARY,
                   "status_payload": status_p,
                   "status_control": status_c,
                   "control_clean": CANARY not in body_c,
                   "evidence": ("canary reflected raw" if found else
                                "canary not reflected / control dirty")}}))
'''


def build_probe_code(hypothesis: dict, llm=None) -> tuple[str, str]:
    """(code, origin). LLM-written when a brain answers with safe
    code; deterministic template otherwise."""
    endpoint = str(hypothesis.get("endpoint") or "")
    host = urlparse(endpoint).hostname or ""
    param = str(hypothesis.get("param") or "q")
    kind = str(hypothesis.get("kind") or "custom probe")
    canary = "zd" + hashlib.sha256(
        f"{endpoint}|{param}|{kind}".encode()).hexdigest()[:10]
    payload = str(hypothesis.get("payload")
                  or f"<{canary}>\"'{canary}")
    if llm is not None and getattr(llm, "enabled", False):
        try:
            reply = llm.complete(
                "You write ONE small Python probe script for an "
                "authorized pentest. Rules: stdlib only; scope-lock "
                f"to host {host}; send a canary payload AND a benign "
                "negative control; print ONE JSON line "
                '{"found": bool, "control_clean": bool, '
                '"evidence": str}. No destructive actions, no '
                "credential access, no data exfiltration. Reply "
                "with only a ```python code block.",
                f"Hypothesis: {kind}\nEndpoint: {endpoint}\n"
                f"Param: {param}\nCanary: {canary}\n"
                f"Payload: {payload}",
                temperature=0.2, max_tokens=1200)
            m = re.search(r"```(?:python)?\n(.*?)```", reply or "",
                          re.DOTALL)
            code = (m.group(1) if m else "").strip()
            if code and "found" in code:
                from .agent_chat import dangerous_command_reason
                if dangerous_command_reason(code) is None:
                    return code, "llm"
        except Exception:
            pass
    code = _TEMPLATE.format(kind=kind, endpoint=endpoint, param=param,
                            host=host, canary=canary, payload=payload)
    return code, "template"


def save_tool(hypothesis: dict, code: str, origin: str,
              skills=None) -> dict:
    """Persist tool + index + skill entry for reuse next hunt."""
    slug = _slug(hypothesis)
    d = tools_dir()
    d.mkdir(parents=True, exist_ok=True)
    path = d / f"{slug}.py"
    path.write_text(code)
    entry = {"slug": slug, "path": str(path), "origin": origin,
             "kind": str(hypothesis.get("kind") or ""),
             "endpoint": str(hypothesis.get("endpoint") or ""),
             "param": str(hypothesis.get("param") or ""),
             "built_at": time.time(), "runs": 0, "hits": 0}
    index = _load_index()
    index[slug] = entry
    tmp = _index_path().with_suffix(".tmp")
    tmp.write_text(json.dumps(index, indent=1))
    tmp.replace(_index_path())
    # Skill entry so the library remembers the procedure.
    try:
        from .skills import Skill, SkillLibrary
        lib = skills or SkillLibrary()
        lib.save(Skill(
            name=f"tool-{slug}",
            description=(f"Auto-built probe for "
                         f"{entry['kind'] or 'custom gap'} "
                         f"({entry['endpoint']}); reuse before "
                         "rebuilding."),
            body=(f"Tool: {path}\nOrigin: {origin}. Run sandboxed, "
                  "scope-gated; finding only when canary fires and "
                  "negative control stays clean."),
            tags=["tool-building", "probe"], category="tool-building",
            created_by="agent"))
        entry["skill"] = f"tool-{slug}"
    except Exception:
        pass
    return entry


def _run_code(code: str, scope_hosts) -> dict:
    from . import hands
    result = hands.run_code("python", code, jail_root=str(tools_dir()),
                            approved=True, scope=scope_hosts)
    out = str(result.get("output") or result.get("stdout") or "")
    verdict = {}
    for line in reversed(out.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                verdict = json.loads(line)
                break
            except Exception:
                continue
    return {"verdict": verdict, "raw": result}


def build_and_run(hypothesis: dict, *, llm=None, scope_hosts=None,
                  on_event=None, skills=None) -> dict:
    """Full loop: gap -> (reuse | build) -> sandbox run -> validate.

    Returns {gap, module|tool, reused, origin, found, verdict,
    narration}. A fitting module short-circuits: no tool built.
    """
    def emit(text):
        if on_event is not None:
            try:
                on_event({"type": "narration", "text": text})
            except Exception:
                pass

    module = fitting_module(hypothesis)
    if module:
        return {"gap": False, "module": module, "found": None,
                "narration": f"Module {module} already covers this "
                             "— no tool built."}
    endpoint = str(hypothesis.get("endpoint") or "")
    host = urlparse(endpoint).hostname or ""
    if scope_hosts and host and host not in scope_hosts:
        return {"gap": True, "found": None, "refused": "out of scope",
                "narration": f"⛔ {host} is outside pinned scope — "
                             "probe not built or run."}
    saved = find_saved_tool(hypothesis)
    if saved:
        code = Path(saved["path"]).read_text()
        origin, reused = saved.get("origin", "saved"), True
        emit(f"No module fits this gap — reusing saved tool "
             f"{saved['slug']} from the library instead of rebuilding.")
    else:
        code, origin = build_probe_code(hypothesis, llm=llm)
        from .agent_chat import dangerous_command_reason
        reason = dangerous_command_reason(code)
        if reason:
            return {"gap": True, "found": None, "refused": reason,
                    "narration": f"⛔ Built probe failed the "
                                 f"dangerous classifier ({reason}) "
                                 "— not run, not saved."}
        saved = save_tool(hypothesis, code, origin, skills=skills)
        reused = False
        emit(f"No module fits this gap — built a probe tool "
             f"({origin}), saved as {saved['slug']} + skill entry "
             "for reuse.")
    scope_arg = ({"hosts": list(scope_hosts)}
                 if isinstance(scope_hosts, (list, tuple, set))
                 else scope_hosts)
    run = _run_code(code, scope_arg)
    verdict = run["verdict"]
    found = bool(verdict.get("found")) and \
        verdict.get("control_clean") is not False
    # Bookkeeping: runs/hits in the index.
    try:
        index = _load_index()
        entry = index.get(saved["slug"])
        if entry:
            entry["runs"] = int(entry.get("runs", 0)) + 1
            entry["hits"] = int(entry.get("hits", 0)) + (1 if found else 0)
            index[saved["slug"]] = entry
            tmp = _index_path().with_suffix(".tmp")
            tmp.write_text(json.dumps(index, indent=1))
            tmp.replace(_index_path())
            saved = entry
    except Exception:
        pass
    narration = (
        f"Probe {'FOUND the planted issue' if found else 'found nothing'}"
        f" at {endpoint} (canary + negative control"
        f"{' clean' if verdict.get('control_clean') else ' DIRTY'}); "
        + ("validated by control — proposed as confirmed evidence."
           if found else "no finding proposed."))
    emit(narration)
    return {"gap": True, "tool": saved, "reused": reused,
            "origin": origin, "found": found, "verdict": verdict,
            "narration": narration}
