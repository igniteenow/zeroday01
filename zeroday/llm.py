"""Optional LLM reasoning layer (OpenAI-compatible). Fail-closed.

The agent never *requires* an LLM. If no API key is configured, ``LLM.enabled``
is ``False`` and every call is skipped — the deterministic engine still runs and
still produces a complete report. Configuration is read from the environment
(never hardcoded, never written to disk):

- ``PENTEST_LLM_API_KEY``   (fallback: ``OPENAI_API_KEY``)
- ``PENTEST_LLM_BASE_URL``  (fallback: ``OPENAI_BASE_URL``; default ``https://api.openai.com/v1``)
- ``PENTEST_LLM_MODEL``     (default ``gpt-4o-mini``)

Compatible with OpenAI, DeepSeek (``https://api.deepseek.com/v1``,
``deepseek-chat``), OpenRouter, Ollama, LM Studio and any OpenAI-compatible
endpoint. Uses only the existing ``requests`` dependency — no SDK, no new pins.

Multi-engine mode (``LLMRouter``) lets zeroday carry *all* configured brains at
once and rotate around dead/unhealthy providers instead of following a naive
A,B,A,B list. Extra engines are configured without writing secrets to disk:

- ``PENTEST_LLM_ENGINES`` — JSON list or compact list. Examples:
  ``[{"name":"ollama","base_url":"http://localhost:11434/v1","model":"llama3.1","api_key_env":"OLLAMA_API_KEY"}]``
  or ``ollama|http://localhost:11434/v1|llama3.1|OLLAMA_API_KEY;openrouter|https://openrouter.ai/api/v1|meta/llama|OPENROUTER_API_KEY``
- ``api_key_env`` names the environment variable holding that engine's key; the
  value is read only from the environment and is never shown by ``doctor``.
"""

from __future__ import annotations

import json
import os
import re

import requests

DEFAULT_MODEL = "gpt-4o-mini"
DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_FALLBACK_BASE_URL = "http://localhost:11434/v1"
DEFAULT_FALLBACK_MODEL = "llama3.1"

# Provider presets (env-only keys; values are never shown by doctor/reports).
# The default surface stays OpenAI-compatible (Hermes/LiteLLM style); Anthropic
# gets a native adapter because its /messages API is not OpenAI-shaped.
PROVIDER_PRESETS: dict[str, dict] = {
    "openai": {
        "base_url": DEFAULT_BASE_URL,
        "model": DEFAULT_MODEL,
        "keys": ("PENTEST_LLM_API_KEY", "OPENAI_API_KEY"),
    },
    "deepseek": {
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
        "keys": ("PENTEST_LLM_DEEPSEEK_API_KEY", "DEEPSEEK_API_KEY",
                 "PENTEST_LLM_API_KEY"),
    },
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        "model": "openai/gpt-4o-mini",
        "keys": ("PENTEST_LLM_OPENROUTER_API_KEY", "OPENROUTER_API_KEY",
                 "PENTEST_LLM_API_KEY"),
    },
    "ollama": {
        "base_url": DEFAULT_FALLBACK_BASE_URL,
        "model": DEFAULT_FALLBACK_MODEL,
        "keys": ("PENTEST_LLM_OLLAMA_API_KEY", "OLLAMA_API_KEY",
                 "PENTEST_LLM_API_KEY"),
        "keyless": True,
    },
    "kimi": {
        "base_url": "https://api.moonshot.ai/v1",
        "model": "kimi-k3",
        "keys": ("PENTEST_LLM_KIMI_API_KEY", "MOONSHOT_API_KEY",
                 "KIMI_API_KEY", "PENTEST_LLM_API_KEY"),
    },
    "anthropic": {
        "base_url": "https://api.anthropic.com",
        "model": "claude-sonnet-4-5",
        "keys": ("PENTEST_LLM_ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY",
                 "CLAUDE_API_KEY"),
    },
}


def _env(*names: str, default: str | None = None) -> str | None:
    for n in names:
        v = os.environ.get(n)
        if v:
            return v
    return default


class LLM:
    """A thin OpenAI-compatible chat-completions client with a soft failure mode."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout: float = 60.0,
        provider: str | None = None,
    ) -> None:
        provider_name = (provider or _env("PENTEST_LLM_PROVIDER", default="custom") or "custom").strip().lower()
        if provider_name == "claude":
            provider_name = "anthropic"
        preset = PROVIDER_PRESETS.get(provider_name, {})
        self.provider = provider_name if preset else "custom"
        key_names = preset.get("keys", ("PENTEST_LLM_API_KEY", "OPENAI_API_KEY"))
        self.api_key = api_key if api_key is not None else _env(*key_names)
        self.base_url = (
            base_url if base_url is not None
            else _env("PENTEST_LLM_BASE_URL", "OPENAI_BASE_URL",
                      default=preset.get("base_url", DEFAULT_BASE_URL))
        ).rstrip("/")
        self.model = (
            model if model is not None
            else _env("PENTEST_LLM_MODEL", default=preset.get("model", DEFAULT_MODEL))
        )
        self.timeout = timeout
        # The last transport/API failure, so callers (deck chat, doctor) can
        # say WHY the brain is unreachable instead of shrugging. Never holds
        # credential material — requests errors carry URL + status, not auth
        # headers; the deck additionally redacts key-shaped substrings.
        self.last_error: str | None = None
        # Resolved-settings warnings (e.g. a corrected base URL) — surfaced by
        # the chat header / doctor so a silent misconfiguration never recurs.
        self.config_warnings: list[str] = []
        # Misconfiguration guard: DeepSeek's docs show
        # https://api.deepseek.com/anthropic as the base for the ANTHROPIC SDK
        # (x-api-key auth). This client speaks OpenAI-style Bearer auth, and a
        # request to the /anthropic path is rejected as "missing key". Strip
        # the suffix so the OpenAI-compatible /chat/completions path is used.
        if self.provider != "anthropic" and \
                self.base_url.rstrip("/").endswith("/anthropic"):
            self.base_url = self.base_url.rstrip("/")[: -len("/anthropic")]
            self.config_warnings.append(
                "base URL ended in /anthropic (Anthropic-SDK style) — using "
                "the OpenAI-compatible base instead")
        # Local Ollama commonly has no API key; use a harmless placeholder so
        # the OpenAI-compatible local endpoint can be reached without secrets.
        if preset.get("keyless") and not self.api_key:
            self.api_key = "ollama"
        # Token budget (phase 6): shared Budget or None. Exhaustion
        # degrades to deterministic mode (chat returns None with
        # last_error set) — it never kills a hunt mid-flight.
        self.budget = None

    # ---------------------------------------------------------- budget
    def set_budget(self, budget) -> None:
        self.budget = budget

    @staticmethod
    def _estimate_tokens(messages, max_tokens: int = 0) -> int:
        chars = 0
        for m in messages or []:
            content = m.get("content") if isinstance(m, dict) else m
            chars += len(str(content or ""))
        return chars // 4 + max(0, int(max_tokens or 0))

    def _budget_allows(self, messages, max_tokens: int) -> bool:
        budget = getattr(self, "budget", None)
        if budget is None:
            return True
        if budget.check_tokens(self._estimate_tokens(messages, max_tokens)):
            return True
        self.last_error = "token budget exhausted — deterministic mode"
        return False

    def _budget_record(self, data, messages) -> None:
        budget = getattr(self, "budget", None)
        if budget is None:
            return
        usage = (data or {}).get("usage") or {}
        total = usage.get("total_tokens")
        if not total:
            total = (int(usage.get("prompt_tokens")
                         or usage.get("input_tokens") or 0)
                     + int(usage.get("completion_tokens")
                           or usage.get("output_tokens") or 0))
        if not total:
            # No provider usage: chars/4 estimate of in+out.
            out_chars = 0
            try:
                out_chars = len(str(
                    data["choices"][0]["message"].get("content") or ""))
            except Exception:
                pass
            total = self._estimate_tokens(messages) + out_chars // 4
        budget.consume_tokens(int(total))

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    def complete(
        self,
        system: str,
        user: str,
        *,
        temperature: float = 0.2,
        max_tokens: int = 1200,
    ) -> str | None:
        """Return the assistant's text, or ``None`` if unavailable or the call failed.

        Never raises: any transport/API error degrades to ``None`` so the rest of
        the agent keeps running in deterministic mode.
        """
        if not self.enabled:
            return None
        out = self.chat(
            [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            temperature=temperature,
            max_tokens=max_tokens,
        )
        if not out:
            return None
        try:
            return out["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            return None

    def chat(
        self,
        messages: list[dict],
        *,
        temperature: float = 0.2,
        max_tokens: int = 1200,
        tools: list[dict] | None = None,
    ) -> dict | None:
        """Send an arbitrary message list; return the full response JSON (or None).

        This is the general form used by the AI-agent attack engine, which needs
        to inspect ``tool_calls`` and raw output, not just the text content.
        """
        if not self.enabled:
            return None
        if not self._budget_allows(messages, max_tokens):
            return None
        if self.provider == "anthropic":
            return self._chat_anthropic(
                messages, temperature=temperature, max_tokens=max_tokens, tools=tools)
        payload: dict = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = tools
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        try:
            r = requests.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers=headers,
                timeout=self.timeout,
            )
            r.raise_for_status()
            self.last_error = None
            data = r.json()
            self._budget_record(data, messages)
            return data
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}"
            return None

    def stream_chat(
        self,
        messages: list[dict],
        *,
        temperature: float = 0.3,
        max_tokens: int = 1200,
    ):
        """Yield assistant text deltas via OpenAI-compatible SSE (stream=true).

        One request, no retries — a 401 surfaces once through ``last_error``.
        Fail-closed: any error ends the stream; the reason is in
        ``self.last_error``. The Anthropic provider falls back to a
        single-shot reply emitted as one delta.
        """
        if not self.enabled:
            return
        if not self._budget_allows(messages, max_tokens):
            return
        if self.provider == "anthropic":
            out = self.chat(messages, temperature=temperature,
                            max_tokens=max_tokens)
            try:
                text = out["choices"][0]["message"]["content"] if out else None
            except (KeyError, IndexError, TypeError):
                text = None
            if text:
                yield text
            return
        payload: dict = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": True,
        }
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        try:
            with requests.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers=headers,
                timeout=self.timeout,
                stream=True,
            ) as r:
                r.raise_for_status()
                for raw in r.iter_lines(decode_unicode=True):
                    line = (raw.decode("utf-8", "replace")
                            if isinstance(raw, bytes) else raw)
                    if not line or not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        break
                    try:
                        chunk = json.loads(data)
                        delta = chunk["choices"][0].get("delta", {}).get("content")
                    except (ValueError, KeyError, IndexError, TypeError):
                        continue
                    if delta:
                        yield delta
            budget = getattr(self, "budget", None)
            if budget is not None:
                budget.consume_tokens(
                    self._estimate_tokens(messages, max_tokens))
            self.last_error = None
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}"
            return

    def _anthropic_messages(self, messages: list[dict]) -> tuple[str, list[dict]]:
        """Convert OpenAI-style messages to Anthropic system + content blocks."""
        system_parts: list[str] = []
        out: list[dict] = []
        for msg in messages or []:
            role = msg.get("role")
            content = msg.get("content") or ""
            if role == "system":
                system_parts.append(str(content))
                continue
            if role == "assistant" and msg.get("tool_calls"):
                blocks: list[dict] = []
                if content:
                    blocks.append({"type": "text", "text": str(content)})
                for tc in msg.get("tool_calls") or []:
                    fn = tc.get("function") or {}
                    try:
                        args = json.loads(fn.get("arguments") or "{}")
                    except Exception:
                        args = {}
                    blocks.append({
                        "type": "tool_use",
                        "id": tc.get("id") or f"call_{len(blocks)}",
                        "name": fn.get("name", ""),
                        "input": args if isinstance(args, dict) else {},
                    })
                out.append({"role": "assistant", "content": blocks})
                continue
            if role == "tool":
                out.append({"role": "user", "content": [{
                    "type": "tool_result",
                    "tool_use_id": msg.get("tool_call_id") or "",
                    "content": str(content),
                }]})
                continue
            if role in ("user", "assistant"):
                out.append({"role": role, "content": str(content)})
        return "\n\n".join(system_parts), out

    @staticmethod
    def _anthropic_tools(tools: list[dict] | None) -> list[dict] | None:
        if not tools:
            return None
        converted: list[dict] = []
        for tool in tools:
            fn = (tool or {}).get("function") or {}
            name = fn.get("name")
            if not name:
                continue
            converted.append({
                "name": name,
                "description": fn.get("description", ""),
                "input_schema": fn.get("parameters") or {"type": "object", "properties": {}},
            })
        return converted or None

    def _chat_anthropic(
        self,
        messages: list[dict],
        *,
        temperature: float,
        max_tokens: int,
        tools: list[dict] | None,
    ) -> dict | None:
        """Native Anthropic /messages call, returned in our OpenAI-style shape."""
        system, anth_messages = self._anthropic_messages(messages)
        payload: dict = {
            "model": self.model,
            "messages": anth_messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if system:
            payload["system"] = system
        anth_tools = self._anthropic_tools(tools)
        if anth_tools:
            payload["tools"] = anth_tools
        headers = {
            "x-api-key": self.api_key or "",
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }
        try:
            r = requests.post(
                f"{self.base_url}/v1/messages",
                json=payload,
                headers=headers,
                timeout=self.timeout,
            )
            r.raise_for_status()
            data = r.json()
            self.last_error = None
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}"
            return None
        text_parts: list[str] = []
        tool_calls: list[dict] = []
        for block in data.get("content") or []:
            if block.get("type") == "text":
                text_parts.append(block.get("text") or "")
            elif block.get("type") == "tool_use":
                tool_calls.append({
                    "id": block.get("id") or f"call_{len(tool_calls)}",
                    "type": "function",
                    "function": {
                        "name": block.get("name", ""),
                        "arguments": json.dumps(block.get("input") or {}),
                    },
                })
        message: dict = {"content": "\n".join(p for p in text_parts if p)}
        if tool_calls:
            message["tool_calls"] = tool_calls
        out = {"choices": [{"message": message}],
               "usage": data.get("usage") or {}}
        self._budget_record(out, messages)
        return out

    @staticmethod
    def parse_json(text: str | None) -> dict | None:
        """Leniently extract a JSON object from an LLM response (fences tolerated)."""
        if not text:
            return None
        m = re.search(r"\{[\s\S]*\}", text)
        if not m:
            return None
        try:
            return json.loads(m.group(0))
        except Exception:
            return None


def fallback_llm(timeout: float = 60.0) -> "LLM | None":
    """The guard-mode fallback brain, configured separately from the primary.

    Read from ``PENTEST_LLM_FALLBACK_API_KEY`` / ``_BASE_URL`` / ``_MODEL``
    (e.g. a local Ollama at http://localhost:11434/v1). Returns ``None`` when
    unconfigured — rotation is simply skipped then.
    """
    key = _env("PENTEST_LLM_FALLBACK_API_KEY")
    if not key:
        return None
    return LLM(
        api_key=key,
        base_url=_env("PENTEST_LLM_FALLBACK_BASE_URL", default=DEFAULT_FALLBACK_BASE_URL),
        model=_env("PENTEST_LLM_FALLBACK_MODEL", default=DEFAULT_FALLBACK_MODEL),
        timeout=timeout,
    )


def secondary_llm(timeout: float = 60.0) -> "LLM | None":
    """The alloy second model, when configured.

    Env wins: ``PENTEST_LLM_SECONDARY_API_KEY`` / ``_BASE_URL`` /
    ``_MODEL`` / ``_PROVIDER``. Otherwise the ``secondary_*`` fields of
    ``~/.zeroday/config.json`` (key via ``secondary_api_key_env`` name
    preferred). Returns ``None`` when unconfigured — single-model mode
    is unchanged. A keyless local endpoint (Ollama-style base URL with
    a model) counts as configured.
    """
    key = _env("PENTEST_LLM_SECONDARY_API_KEY")
    base = _env("PENTEST_LLM_SECONDARY_BASE_URL")
    model = _env("PENTEST_LLM_SECONDARY_MODEL")
    provider = _env("PENTEST_LLM_SECONDARY_PROVIDER")
    if not (key or base or model):
        try:
            from .config import load_config, resolve_api_key
            cfg = load_config()
            provider = provider or str(cfg.get("secondary_provider") or "")
            model = model or str(cfg.get("secondary_model") or "")
            base = base or str(cfg.get("secondary_base_url") or "")
            key = resolve_api_key({
                "api_key": cfg.get("secondary_api_key") or "",
                "api_key_env": cfg.get("secondary_api_key_env") or ""})
        except Exception:
            pass
    if not (key or (base and model) or provider == "ollama"):
        return None
    return LLM(api_key=key or "ollama", base_url=base, model=model,
               provider=provider or "custom", timeout=timeout)


def alloy_models(primary=None, timeout: float = 60.0) -> list:
    """[(name, llm)] roster for the coordinator.

    Primary first (a router contributes its first two enabled engines),
    then the configured secondary. One entry = single-model mode,
    zero = deterministic. Names are labels only, never keys.
    """
    roster: list = []
    engines = getattr(primary, "engines", None)
    if engines:
        for i, engine in enumerate(engines):
            if getattr(engine, "enabled", False):
                roster.append((f"primary-{i + 1}" if i else "primary",
                               engine))
            if len(roster) >= 2:
                break
    elif primary is not None and getattr(primary, "enabled", False):
        roster.append(("primary", primary))
    if len(roster) < 2:
        secondary = secondary_llm(timeout=timeout)
        if secondary is not None and getattr(secondary, "enabled", False):
            roster.append(("secondary", secondary))
    return roster[:2]


# --------------------------------------------------------------------------- #
# Multi-engine router
# --------------------------------------------------------------------------- #

_ENGINE_DEFAULTS = {
    "ollama": (DEFAULT_FALLBACK_BASE_URL, DEFAULT_FALLBACK_MODEL),
    "lmstudio": ("http://localhost:1234/v1", "local-model"),
    "deepseek": ("https://api.deepseek.com/v1", "deepseek-chat"),
    "openrouter": ("https://openrouter.ai/api/v1", "openai/gpt-4o-mini"),
}


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (value or "").strip().lower()).strip("-") or "engine"


def _parse_engine_specs(raw: str | None) -> list[dict]:
    """Parse ``PENTEST_LLM_ENGINES`` into normalized engine spec dicts.

    Accepts either a JSON list (dicts or strings) or a compact list separated
    by ``;``/``,`` where each item is ``name|base_url|model|api_key_env``.
    Malformed entries are skipped — engine config must never break the agent.
    """
    if not raw:
        return []
    raw = raw.strip()
    specs: list[dict] = []
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            data = [data]
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    specs.append(dict(item))
                elif isinstance(item, str):
                    parts = [p.strip() for p in re.split(r"[|:]", item) if p.strip()]
                    if parts:
                        specs.append({
                            "name": parts[0],
                            "base_url": parts[1] if len(parts) > 1 else None,
                            "model": parts[2] if len(parts) > 2 else None,
                            "api_key_env": parts[3] if len(parts) > 3 else None,
                        })
            return specs
    except Exception:
        pass

    for chunk in re.split(r"[;,]", raw):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts = [p.strip() for p in chunk.split("|")]
        specs.append({
            "name": parts[0] if parts else "",
            "base_url": parts[1] if len(parts) > 1 else None,
            "model": parts[2] if len(parts) > 2 else None,
            "api_key_env": parts[3] if len(parts) > 3 else None,
        })
    return specs


def extra_llms(timeout: float = 60.0) -> list[tuple[str, LLM]]:
    """Build additional engines from ``PENTEST_LLM_ENGINES`` (env-only).

    Each returned item is ``(name, LLM)``. Entries without a resolvable API key
    are skipped so the router only carries engines that can actually run.
    """
    engines: list[tuple[str, LLM]] = []
    for spec in _parse_engine_specs(os.environ.get("PENTEST_LLM_ENGINES")):
        name = _slug(str(spec.get("name") or "engine"))
        default_base, default_model = _ENGINE_DEFAULTS.get(name, (DEFAULT_BASE_URL, DEFAULT_MODEL))
        api_key_env = str(spec.get("api_key_env") or f"PENTEST_LLM_ENGINE_{name.upper().replace('-', '_')}_API_KEY")
        api_key = spec.get("api_key") or os.environ.get(api_key_env)
        if not api_key:
            continue
        base_url = str(spec.get("base_url") or default_base).rstrip("/")
        model = str(spec.get("model") or default_model)
        engines.append((name, LLM(api_key=api_key, base_url=base_url, model=model, timeout=timeout)))
    return engines


class LLMRouter:
    """Health-aware router over several OpenAI-compatible engines.

    The router has the same fail-closed surface as ``LLM`` (``enabled``,
    ``complete()``, ``chat()``), but spreads calls across the configured
    engines and rotates around providers that error or stall. It deliberately
    avoids naive A,B,A,B rotation: an engine that keeps failing is skipped
    while healthier engines keep the agent moving.
    """

    def __init__(self, engines: list[LLM], names: list[str] | None = None) -> None:
        self._entries = []
        names = names or ["primary"] * len(engines)
        for i, engine in enumerate(engines):
            self._entries.append({
                "name": _slug(names[i] if i < len(names) else f"engine-{i + 1}"),
                "engine": engine,
                "failures": 0,
                "calls": 0,
            })
        self._active_pos = 0
        self.events: list[dict] = []

    @property
    def engines(self) -> list[LLM]:
        return [e["engine"] for e in self._entries]

    def set_budget(self, budget) -> None:
        """Share one token budget across every engine."""
        self.budget = budget
        for engine in self.engines:
            setter = getattr(engine, "set_budget", None)
            if callable(setter):
                setter(budget)
            else:
                engine.budget = budget

    @property
    def enabled(self) -> bool:
        return any(getattr(e["engine"], "enabled", False) for e in self._entries)

    @property
    def can_rotate(self) -> bool:
        return sum(1 for e in self._entries if getattr(e["engine"], "enabled", False)) > 1

    def _ordered_entries(self) -> list[tuple[int, dict]]:
        return (
            [(i, self._entries[i]) for i in range(self._active_pos, len(self._entries))]
            + [(i, self._entries[i]) for i in range(0, self._active_pos)]
        )

    def _active_entry(self) -> dict | None:
        enabled = [(i, e) for i, e in self._ordered_entries()
                   if getattr(e["engine"], "enabled", False)]
        if not enabled:
            return None
        healthy = [(i, e) for i, e in enabled if e["failures"] == 0]
        if healthy:
            return healthy[0][1]
        return min(enabled, key=lambda item: (item[1]["failures"], item[1]["calls"]))[1]

    @property
    def model(self) -> str:
        entry = self._active_entry()
        return getattr(entry["engine"], "model", "multi-engine") if entry else "multi-engine"

    @property
    def base_url(self) -> str:
        entry = self._active_entry()
        return getattr(entry["engine"], "base_url", "") if entry else ""

    @property
    def active_name(self) -> str:
        entry = self._active_entry()
        return entry["name"] if entry else "none"

    def rotate(self, reason: str = "manual") -> bool:
        """Advance to the next enabled engine; return False when no alternative exists."""
        if not self.can_rotate:
            return False
        for offset in range(1, len(self._entries) + 1):
            idx = (self._active_pos + offset) % len(self._entries)
            entry = self._entries[idx]
            if getattr(entry["engine"], "enabled", False):
                self._active_pos = idx
                self.events.append({"event": "rotate", "reason": reason, "to": entry["name"]})
                return True
        return False

    def _record_failure(self, entry: dict, reason: str) -> None:
        entry["failures"] += 1
        self.events.append({"event": "engine-failure", "engine": entry["name"], "reason": reason})

    def _record_success(self, entry: dict) -> None:
        entry["failures"] = 0
        entry["calls"] += 1

    def chat(
        self,
        messages: list[dict],
        *,
        temperature: float = 0.2,
        max_tokens: int = 1200,
        tools: list[dict] | None = None,
    ) -> dict | None:
        if not self.enabled:
            return None
        # Sticky health-aware routing: stay on the active healthy engine, and
        # only move when it fails or the guard explicitly rotates. This avoids
        # the naive A,B,A,B provider rotation ARTEX was criticized for.
        for idx, entry in self._ordered_entries():
            engine = entry["engine"]
            if not getattr(engine, "enabled", False):
                continue
            try:
                out = engine.chat(messages, temperature=temperature, max_tokens=max_tokens, tools=tools)
            except Exception as exc:  # defensive: engine objects must never kill the loop
                self._record_failure(entry, f"{type(exc).__name__}: {exc}")
                continue
            if out is None:
                self._record_failure(entry, "unavailable-or-error")
                continue
            self._record_success(entry)
            self._active_pos = idx
            return out
        return None

    def complete(
        self,
        system: str,
        user: str,
        *,
        temperature: float = 0.2,
        max_tokens: int = 1200,
    ) -> str | None:
        if not self.enabled:
            return None
        out = self.chat(
            [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            temperature=temperature,
            max_tokens=max_tokens,
        )
        if not out:
            return None
        try:
            return out["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            return None

    @property
    def last_error(self) -> str | None:
        """Most recent engine failure reason (engines sanitize; never keys)."""
        for e in self._entries:
            err = getattr(e["engine"], "last_error", None)
            if err:
                return err
        return None

    def stream_chat(self, messages: list[dict], *, temperature: float = 0.3,
                    max_tokens: int = 1200):
        """Stream from the active healthy engine, falling back to a single
        non-streamed reply when the engine has no streaming path."""
        entry = self._active_entry()
        if entry is None:
            return
        engine = entry["engine"]
        stream = getattr(engine, "stream_chat", None)
        if stream is None:
            text = engine.complete(messages[0]["content"] if messages else "",
                                   messages[-1]["content"] if messages else "",
                                   temperature=temperature, max_tokens=max_tokens) \
                if hasattr(engine, "complete") else None
            if text:
                yield text
            return
        yield from stream(messages, temperature=temperature, max_tokens=max_tokens)

    @staticmethod
    def parse_json(text: str | None) -> dict | None:
        return LLM.parse_json(text)

    def status(self) -> dict:
        """Report-facing engine health (no secrets)."""
        active = self.active_name
        return {
            "mode": "multi-engine" if len(self._entries) > 1 else "single-engine",
            "active": active,
            "engines": [
                {
                    "name": e["name"],
                    "model": getattr(e["engine"], "model", ""),
                    "base_url": getattr(e["engine"], "base_url", ""),
                    "enabled": bool(getattr(e["engine"], "enabled", False)),
                    "failures": e["failures"],
                    "calls": e["calls"],
                    "active": e["name"] == active,
                }
                for e in self._entries
            ],
            "events": list(self.events),
        }


def configured_router(primary: LLM | None = None, timeout: float = 60.0) -> LLMRouter:
    """Build the engine roster: primary, guard fallback, then env extras.

    The returned router may contain one engine (ordinary single-LLM mode) or
    several (multi-engine mode). Disabled engines are retained in status so the
    report can show exactly what was configured without leaking keys.
    """
    engines: list[LLM] = []
    names: list[str] = []
    if primary is not None:
        engines.append(primary)
        names.append("primary")
    fallback = fallback_llm(timeout=timeout)
    if fallback is not None:
        engines.append(fallback)
        names.append("fallback")
    for name, engine in extra_llms(timeout=timeout):
        engines.append(engine)
        names.append(name)
    return LLMRouter(engines, names=names)
