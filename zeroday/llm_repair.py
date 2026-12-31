"""LLM coordination repair (human-pentester phase 2).

Real brains (DeepSeek especially) do not always emit native tool
calls: they print them as text, JSON, fenced blocks, ``<tool_call>``
tags, or DeepSeek's special-token format; they emit malformed JSON
arguments; they answer a do-task with questions only; they refuse or
stall. The old loop treated all of that as a final answer and stopped.

This module is the repair layer, pure and unit-testable:

* ``parse_text_tool_calls`` — every text shape → [{name, args}].
* ``repair_args`` — malformed argument JSON → repaired dict or error
  (the caller sends the error back ONCE for model self-repair).
* ``is_questions_only`` / ``looks_like_stall`` — do-task non-answers.
* ``summarize_tool_result`` — redacted, capped, structured tool
  output for the next round (never a raw 8KB dump).
"""

from __future__ import annotations

import ast
import json
import re

__all__ = [
    "parse_text_tool_calls", "repair_args", "is_questions_only",
    "summarize_tool_result",
]

# DeepSeek special tokens (full-width pipes / lower-block separators).
_DEEPSEEK_RE = re.compile(
    r"<｜tool▁calls▁begin｜>(.*?)<｜tool▁calls▁end｜>", re.DOTALL)
_DEEPSEEK_CALL_RE = re.compile(
    r"<｜tool▁call▁begin｜>(.*?)<｜tool▁call▁end｜>", re.DOTALL)
_TOOL_CALL_TAG_RE = re.compile(
    r"<tool_call(?:\s+name=[\"']?([\w.-]+)[\"']?)?\s*>(.*?)</tool_call>",
    re.DOTALL | re.IGNORECASE)
_FENCED_RE = re.compile(
    r"```(?:json|tool_call|tool|function)?\s*\n?(.*?)```",
    re.DOTALL | re.IGNORECASE)
_FUNCTION_CALL_RE = re.compile(
    r"\b([a-z_][a-z0-9_]*)\s*\(\s*(\{.*?\})\s*\)", re.DOTALL)


def repair_args(raw) -> tuple[dict | None, str | None]:
    """Normalize tool arguments: dict passes, JSON string parses,
    common malformations repair (single quotes, trailing commas,
    unquoted keys, Python literals). Returns (args, error)."""
    if raw is None or raw == "":
        return {}, None
    if isinstance(raw, dict):
        return raw, None
    if not isinstance(raw, str):
        return None, f"arguments must be an object, got {type(raw).__name__}"
    text = raw.strip()
    # Strip a fenced wrapper if the model wrapped the args.
    m = _FENCED_RE.fullmatch(text)
    if m:
        text = m.group(1).strip()
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed, None
        return None, "arguments JSON is not an object"
    except ValueError:
        pass
    # Repairs, in order of safety.
    candidates = []
    candidates.append(re.sub(r",\s*([}\]])", r"\1", text))  # trailing ,
    candidates.append(re.sub(  # unquoted keys
        r"([{,]\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*:)", r'\1"\2"\3',
        candidates[-1]))
    for cand in candidates:
        try:
            parsed = json.loads(cand)
            if isinstance(parsed, dict):
                return parsed, None
        except ValueError:
            continue
    for cand in candidates + [text]:
        # Python-literal dict (single quotes, True/False/None), also
        # after unquoted-key repair: {a: 'x'} -> {"a": 'x'}.
        try:
            parsed = ast.literal_eval(cand)
        except (ValueError, SyntaxError):
            continue
        if isinstance(parsed, dict):
            return {str(k): v for k, v in parsed.items()}, None
    try:
        parsed = ast.literal_eval(text)
        if isinstance(parsed, dict):
            return {str(k): v for k, v in parsed.items()}, None
    except (ValueError, SyntaxError):
        pass
    return None, f"malformed JSON arguments: {text[:160]!r}"


def _call_from_obj(obj, known: set[str]) -> dict | None:
    """One decoded JSON object → {name, args} or None."""
    if not isinstance(obj, dict):
        return None
    # OpenAI-ish nested function shape.
    fn = obj.get("function")
    if isinstance(fn, dict) and fn.get("name"):
        args, err = repair_args(fn.get("arguments"))
        return {"name": str(fn["name"]), "args": args or {},
                "error": err}
    name = obj.get("name") or obj.get("tool") or obj.get("tool_name") \
        or obj.get("function_name")
    if not name:
        return None
    name = str(name)
    if known and name not in known:
        return None
    raw_args = None
    for key in ("arguments", "args", "parameters", "params", "input"):
        if key in obj:
            raw_args = obj[key]
            break
    if raw_args is None:
        # Inline args: {"tool": "recon", "target": "http://..."}
        raw_args = {k: v for k, v in obj.items()
                    if k not in ("name", "tool", "tool_name",
                                 "function_name", "type", "id")}
    args, err = repair_args(raw_args)
    return {"name": name, "args": args or {}, "error": err}


def _calls_from_json_text(text: str, known: set[str]) -> list[dict]:
    text = (text or "").strip()
    if not text:
        return []
    # DeepSeek inner format: function<｜tool▁sep｜>name\n```json {...}```
    calls: list[dict] = []
    for m in re.finditer(
            r"function<｜tool▁sep｜>([\w.-]+)\s*(?:```(?:json)?\s*)?"
            r"(\{.*?\})(?:\s*```)?", text, re.DOTALL):
        name = m.group(1)
        if known and name not in known:
            continue
        args, err = repair_args(m.group(2))
        calls.append({"name": name, "args": args or {}, "error": err})
    if calls:
        return calls
    # Try whole-text JSON, then every balanced {...} / [...] blob.
    blobs = [text]
    for m in re.finditer(r"\{.*\}|\[.*\]", text, re.DOTALL):
        if m.group(0) != text:
            blobs.append(m.group(0))
    for blob in blobs:
        try:
            parsed = json.loads(blob)
        except ValueError:
            # Maybe repairable single object.
            args, err = repair_args(blob)
            if args and ("name" in args or "tool" in args):
                call = _call_from_obj(args, known)
                if call:
                    return [call]
            continue
        items = parsed if isinstance(parsed, list) else [parsed]
        # {"tool_calls": [...]} wrapper.
        if isinstance(parsed, dict) and isinstance(
                parsed.get("tool_calls"), list):
            items = parsed["tool_calls"]
        for item in items:
            call = _call_from_obj(item, known)
            if call:
                calls.append(call)
        if calls:
            return calls
    return calls


def parse_text_tool_calls(content: str, known_tools=None) -> list[dict]:
    """Extract tool calls a model printed as text. Shapes covered:
    ``<tool_call>`` tags (with/without name attr), DeepSeek special
    tokens, fenced json/tool_call blocks, bare JSON object/array,
    ``{"tool": ..., "arguments": ...}``, and ``name({...})`` calls.
    Only known tool names are accepted (when a known set is given) —
    prose mentioning a function is not a tool call."""
    text = content or ""
    known = set(known_tools or [])
    calls: list[dict] = []

    for m in _DEEPSEEK_RE.finditer(text):
        inner = m.group(1)
        for cm in _DEEPSEEK_CALL_RE.finditer(inner):
            calls += _calls_from_json_text(cm.group(1), known)
        if not calls:
            calls += _calls_from_json_text(inner, known)
    if calls:
        return calls

    for m in _TOOL_CALL_TAG_RE.finditer(text):
        name_attr, inner = m.group(1), m.group(2).strip()
        if name_attr and (not known or name_attr in known):
            args, err = repair_args(inner)
            if args is None and inner:
                # Inner may be {"arguments": {...}} or bare JSON.
                inner_calls = _calls_from_json_text(inner, known)
                if inner_calls:
                    calls += inner_calls
                    continue
            calls.append({"name": name_attr, "args": args or {},
                          "error": err})
        else:
            calls += _calls_from_json_text(inner, known)
    if calls:
        return calls

    for m in _FENCED_RE.finditer(text):
        calls += _calls_from_json_text(m.group(1), known)
    if calls:
        return calls

    # Bare JSON (whole reply or embedded object with a tool name).
    calls = _calls_from_json_text(text, known)
    if calls:
        return calls

    # name({...}) function-call style, known tools only.
    if known:
        for m in _FUNCTION_CALL_RE.finditer(text):
            name = m.group(1)
            if name not in known:
                continue
            args, err = repair_args(m.group(2))
            calls.append({"name": name, "args": args or {},
                          "error": err})
    return calls


_QUESTION_START = re.compile(
    r"^(what|which|where|when|why|how|who|can|could|would|should|"
    r"do|does|did|is|are|have|has)\b", re.IGNORECASE)


def is_questions_only(content: str) -> bool:
    """True when a reply to a do-task is only questions / requests for
    clarification — no plan, no action, no answer."""
    text = (content or "").strip()
    if not text:
        return True
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", text)
                 if s.strip()]
    if not sentences:
        return True
    questions = [s for s in sentences
                 if s.endswith("?") or _QUESTION_START.match(s)]
    if len(questions) == len(sentences):
        return True
    # Mostly questions with a greeting/preamble is still a stall.
    lowered = text.lower()
    preamble = ("sure", "okay", "ok", "great", "thanks", "before i",
                "to help", "i need", "could you", "can you tell me",
                "please provide", "please confirm", "let me know")
    if len(questions) >= 1 and any(p in lowered for p in preamble) \
            and not re.search(
                r"\b(plan|step|starting|running|recon|hunt|scan|"
                r"found|result)", lowered):
        return True
    return False


def summarize_tool_result(result, *, cap: int = 2400,
                          redact_fn=None) -> str:
    """Structured, redacted, capped summary of a tool result for the
    model's next round: counts and samples, never a raw dump."""
    if redact_fn is None:
        redact_fn = lambda s: str(s)  # noqa: E731
    if not isinstance(result, dict):
        return redact_fn(str(result))[:cap]
    summary: dict = {}
    for key, value in result.items():
        if key in ("text", "raw", "stdout", "stderr", "body",
                   "response_body", "request_body"):
            if isinstance(value, str) and value:
                summary[key] = value[:600]
            continue
        if isinstance(value, list):
            summary[key] = {"count": len(value),
                            "sample": value[:8]}
        elif isinstance(value, dict):
            summary[key] = {k: ({"count": len(v), "sample": v[:5]}
                                if isinstance(v, list) else v)
                            for k, v in list(value.items())[:12]}
        elif isinstance(value, str):
            summary[key] = value[:400]
        else:
            summary[key] = value
    text = json.dumps(summary, default=str)
    return redact_fn(text)[:cap]
