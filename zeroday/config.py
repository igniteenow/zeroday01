"""First-run configuration — the agent introduces itself once, then remembers.

Install should end with a working agent, not a README. The first time zeroday
runs on a machine it asks three questions (name, persona, brain), writes the
answers to ``~/.zeroday/config.json``, and layers the persona onto
``~/.zeroday/SOUL.md``. Every later run loads the same identity — the user
never repeats themselves, and scripts stay untouched because the wizard only
fires on an interactive terminal.

Config file (``~/.zeroday/config.json``)::

    {
      "version": 1,
      "agent_name": "zeroday",
      "persona": "senior autonomous pentest agent",
      "provider": "",          // "", openai, deepseek, openrouter, ollama,
                               // kimi, anthropic, custom
      "model": "",
      "base_url": "",
      "api_key": "",          // written with 0600 perms; env vars always win
      "api_key_env": "",      // PREFERRED: name of an env var holding the
                              // key (e.g. "DEEPSEEK_API_KEY") — the secret
                              // itself never lands on disk. In the wizard,
                              // answer the key prompt with env:NAME.
      "created_at": 1798000000.0
    }

Everything is optional; an empty provider means deterministic mode, which is
a complete agent on its own. Re-run the wizard any time with ``zeroday setup``.
"""

from __future__ import annotations

import getpass
import json
import re
import sys
import time
from pathlib import Path

CONFIG_DIR = Path.home() / ".zeroday"
CONFIG_PATH = CONFIG_DIR / "config.json"
SOUL_PATH = CONFIG_DIR / "SOUL.md"

CONFIG_VERSION = 2

_PROVIDERS = ("", "openai", "deepseek", "openrouter", "ollama",
              "kimi", "anthropic", "custom")
# Public alias for modules that validate configs (assistant config checker).
KNOWN_PROVIDERS = _PROVIDERS

_PROVIDER_KEY_HINTS = {
    "openai": "OPENAI_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "ollama": "(local Ollama needs no key; OLLAMA_API_KEY only for remote)",
    "kimi": "MOONSHOT_API_KEY or KIMI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "custom": "PENTEST_LLM_API_KEY",
}

# Where a wizard-collected key is bridged at startup: the generic var every
# preset accepts (except anthropic) plus the provider's own primary var, so
# doctor/reports show the engine as configured under its canonical name.
_PROVIDER_KEY_ENV = {
    "openai": "OPENAI_API_KEY",
    "deepseek": "PENTEST_LLM_DEEPSEEK_API_KEY",
    "openrouter": "PENTEST_LLM_OPENROUTER_API_KEY",
    "ollama": "PENTEST_LLM_OLLAMA_API_KEY",
    "kimi": "PENTEST_LLM_KIMI_API_KEY",
    "anthropic": "PENTEST_LLM_ANTHROPIC_API_KEY",
    "custom": "PENTEST_LLM_API_KEY",
}

_PROVIDER_DEFAULT_MODEL = {
    "openai": "gpt-4o-mini",
    "deepseek": "deepseek-chat",
    "openrouter": "openai/gpt-4o-mini",
    "ollama": "llama3.1",
    "kimi": "kimi-k3",
    "anthropic": "claude-sonnet-4-5",
    "custom": "",
}


def resolve_provider(choice: str) -> str | None:
    """Map a wizard answer to a provider key.

    Accepts the menu number (``"5"``), the provider name (``"kimi"``,
    case-insensitive), or ``"none"``/``""`` for deterministic mode. Returns
    ``None`` for input that is neither, so the wizard can re-ask instead of
    silently dropping the brain.
    """
    c = choice.strip().lower()
    if c in ("", "0", "none", "deterministic"):
        return ""
    if c in _PROVIDERS:
        return c
    try:
        idx = int(c)
    except ValueError:
        return None
    if 0 <= idx < len(_PROVIDERS):
        return _PROVIDERS[idx]
    return None


def load_config() -> dict:
    """Read the persisted config; corrupt or missing files degrade to defaults."""
    cfg = {
        "version": CONFIG_VERSION,
        "agent_name": "zeroday",
        "persona": "",
        "provider": "",
        "model": "",
        "base_url": "",
        "api_key": "",
        "api_key_env": "",
        "created_at": None,
        # Identity-diff refs: {"userA": {"cookie_env": "MY_COOKIE",
        # "markers": [...], "role": "user"}} — env var NAMES only,
        # never credential values (see zeroday.identities).
        "identities": {},
        # Alloy second model (phase 4): when set, coordinator workers
        # alternate objectives between primary and secondary while the
        # coordinator transfers proven facts. Env PENTEST_LLM_SECONDARY_*
        # wins over these. Key via env-ref name, never required on disk.
        "secondary_provider": "",
        "secondary_model": "",
        "secondary_base_url": "",
        "secondary_api_key": "",
        "secondary_api_key_env": "",
    }
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for k in cfg:
                if k in data:
                    cfg[k] = data[k]
    except Exception:
        pass
    return cfg


_ENV_REF_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def resolve_api_key(cfg: dict) -> str:
    """The configured key: env-ref wins, then stored value.

    ``api_key_env`` names an environment variable; only the *name* is
    persisted. A stored ``api_key`` of the form ``env:NAME`` is treated
    the same way (and normalized on save), so a secret value is never
    required on disk. Plaintext storage remains available for
    convenience — owner-only file (0600 in a 0700 dir) — but it is not
    encryption at rest; see SECURITY.md.
    """
    import os
    name = str(cfg.get("api_key_env") or "").strip()
    stored = str(cfg.get("api_key") or "").strip()
    if not name and stored.startswith("env:"):
        name = stored[4:].strip()
        stored = ""
    if name and _ENV_REF_RE.match(name):
        return os.environ.get(name, "") or stored
    return stored


def save_config(cfg: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        import os
        os.chmod(CONFIG_DIR, 0o700)
    except OSError:
        pass
    cfg = dict(cfg, version=CONFIG_VERSION)
    # Normalize env:NAME key answers into a reference — the resolved
    # secret is never written back to disk.
    stored = str(cfg.get("api_key") or "").strip()
    if stored.startswith("env:") and _ENV_REF_RE.match(stored[4:].strip()):
        cfg["api_key_env"] = stored[4:].strip()
        cfg["api_key"] = ""
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    try:
        # The config can hold an API key — keep it owner-only on POSIX.
        import os
        os.chmod(CONFIG_PATH, 0o600)
    except OSError:
        pass


def is_first_run() -> bool:
    return not CONFIG_PATH.exists()


def needs_setup() -> bool:
    """True when setup should run: first run, or a config written by an older
    wizard (``version`` older than CONFIG_VERSION — e.g. one that never asked
    for an API key). Existing installs get the upgraded wizard once, prefilled,
    instead of silently loading a keyless config forever.
    """
    if is_first_run():
        return True
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or int(data.get("version") or 0) < CONFIG_VERSION:
            return True
        # A key-shaped model field is a broken config from the pre-key-prompt
        # era — rerun setup so the wizard can salvage the key into its slot.
        return looks_like_secret(data.get("model") or "")
    except Exception:
        return True  # unreadable/corrupt config: rerun setup, never strand the user


def provider_key_env(provider: str) -> tuple[str, ...]:
    """Env var names a provider's key can come from (canonical + generic)."""
    primary = _PROVIDER_KEY_ENV.get(provider or "")
    return tuple(n for n in (primary, "PENTEST_LLM_API_KEY") if n)


_SECRETISH_RE = re.compile(
    r"^(?:sk|pk|ghp|gho|ghu|ghs|ghr|xox[baprs]|sk-ant|sk-proj)[-_][A-Za-z0-9_\-]{8,}$"
    r"|^[A-Za-z0-9_\-]{32,}$"
)


def looks_like_secret(value: str) -> bool:
    """True when a string smells like an API key/token, not a model name.

    Used to catch the classic misconfiguration — an API key pasted into the
    model field (the pre-v2 wizard had no key prompt, so keys landed there) —
    before it is bridged into env vars or printed on a status line.
    """
    v = (value or "").strip()
    if not v or " " in v:
        return False
    return bool(_SECRETISH_RE.match(v))


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        answer = input(f"  {prompt}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return default
    return answer or default


def _ask_secret(prompt: str, keep_existing: bool = False) -> str:
    """Masked key prompt. Blank means 'keep the stored key' when there is one."""
    hint = " [stored — Enter to keep]" if keep_existing else ""
    try:
        answer = getpass.getpass(f"  {prompt}{hint}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""
    except Exception:
        # getpass can fail on exotic terminals; fall back to a visible prompt
        # rather than skipping the key entirely.
        return _ask(prompt)
    return answer


def _layer_soul(agent_name: str, persona: str) -> None:
    """Add the operator's persona to ~/.zeroday/SOUL.md without clobbering it."""
    block = (
        f"\n\n## Operator identity (first-run setup)\n"
        f"You are {agent_name}. {persona}\n"
    )
    try:
        existing = SOUL_PATH.read_text(encoding="utf-8") if SOUL_PATH.exists() else ""
        if "Operator identity (first-run setup)" in existing:
            # Replace a previous wizard block, keep everything else.
            existing = existing.split("\n\n## Operator identity (first-run setup)")[0]
        SOUL_PATH.parent.mkdir(parents=True, exist_ok=True)
        SOUL_PATH.write_text(existing.rstrip() + block, encoding="utf-8")
    except OSError:
        pass  # soul is a nicety, never a hard failure


def run_first_run_wizard() -> dict:
    """Interactive first-run setup. No-op (defaults) when not a TTY."""
    if not sys.stdin.isatty():
        cfg = load_config()
        if is_first_run():
            save_config(cfg)
        return cfg

    prev = load_config()  # prefill when re-run via `zeroday setup`

    print()
    print("  zeroday — first-run setup")
    print("  -------------------------")
    print("  One time only. Everything here is changeable later in")
    print(f"  {CONFIG_PATH} and ~/.zeroday/SOUL.md, or by re-running: zeroday setup")
    print()

    agent_name = _ask("Agent name", prev.get("agent_name") or "zeroday")
    persona = _ask("Persona (one line — how the agent should operate)",
                   prev.get("persona") or
                   "senior autonomous pentest agent: methodical, evidence-first, "
                   "never reports an unverified claim")
    print()
    print("  Brain (optional — deterministic mode is a complete agent without one):")
    for i, p in enumerate(_PROVIDERS):
        label = p or "none (deterministic)"
        print(f"    {i}. {label}")
    prev_provider = prev.get("provider") or ""
    while True:
        choice = _ask("Provider number or name", prev_provider or "0")
        provider = resolve_provider(choice)
        if provider is not None:
            break
        print(f"  ! {choice!r} is not a provider — pick a number 0-{len(_PROVIDERS) - 1} "
              f"or a name ({', '.join(p for p in _PROVIDERS if p)}).")

    model = base_url = api_key = ""
    if provider:
        prev_model = (prev.get("model") or "").strip()
        prev_key = prev.get("api_key") or ""
        # Salvage: configs from before the wizard had a key prompt often hold
        # the API key in the MODEL field. Move it to the key slot — never
        # display it, never prefill a model with it.
        if looks_like_secret(prev_model):
            if not prev_key:
                prev_key = prev_model
            prev_model = ""
            print("  ! found a key stored in the model field — moving it to the "
                  "masked API-key slot (it is never shown).")
        while True:
            model = _ask("Model", prev_model or
                         _PROVIDER_DEFAULT_MODEL.get(provider, ""))
            if not looks_like_secret(model):
                break
            print("  ! that looks like an API key, not a model name — the "
                  "masked key prompt is next; give me a model like "
                  f"'{_PROVIDER_DEFAULT_MODEL.get(provider) or 'gpt-4o-mini'}'.")
        base_url = _ask("Base URL (blank for provider default)",
                        prev.get("base_url") or "")
        hint = _PROVIDER_KEY_HINTS.get(provider, "")
        if provider == "ollama":
            print(f"  -> {hint}.")
        else:
            api_key = _ask_secret(
                f"API key ({hint}; stored in {CONFIG_PATH}, env vars override; "
                f"or answer env:NAME to store only a reference)",
                keep_existing=bool(prev_key))
            if not api_key:
                api_key = prev_key
            if not api_key:
                print("  ! no key — the brain stays OFF (deterministic mode) "
                      "until you add one: `zeroday setup` or set "
                      f"{hint or 'PENTEST_LLM_API_KEY'} in the environment.")
            else:
                print("  ✓ key stored (owner-only file). env vars with the same "
                      "name still override it.")

    cfg = {
        "version": CONFIG_VERSION,
        "agent_name": agent_name,
        "persona": persona,
        "provider": provider,
        "model": model,
        "base_url": base_url,
        "api_key": api_key,
        "api_key_env": prev.get("api_key_env") or "",
        "created_at": prev.get("created_at") or time.time(),
        "identities": prev.get("identities") or {},
    }
    save_config(cfg)
    _layer_soul(agent_name, persona)
    print()
    brain = (f"{provider} · {model or 'default model'}"
             + ("" if api_key or provider == "ollama" else " (no key yet)")) \
        if provider else "deterministic (no LLM)"
    print(f"  {agent_name} is configured — brain: {brain}. "
          "Say what you want hunted.")
    print()
    return cfg


def apply_llm_config(cfg: dict) -> None:
    """Bridge the wizard's provider settings into the env the LLM layer reads.

    Uses ``os.environ.setdefault`` — explicit environment always wins over the
    config file, and CLI flags win over both (handled by the caller).
    """
    import os
    provider = cfg.get("provider") or ""
    if provider:
        os.environ.setdefault("PENTEST_LLM_PROVIDER", provider)
    if cfg.get("model") and not looks_like_secret(cfg["model"]):
        os.environ.setdefault("PENTEST_LLM_MODEL", cfg["model"])
    if cfg.get("base_url"):
        os.environ.setdefault("PENTEST_LLM_BASE_URL", cfg["base_url"])
    key = resolve_api_key(cfg)
    if key:
        # Generic var first (accepted by every OpenAI-compatible preset),
        # then the provider's canonical var (covers anthropic, whose preset
        # does not read PENTEST_LLM_API_KEY).
        os.environ.setdefault("PENTEST_LLM_API_KEY", key)
        primary = _PROVIDER_KEY_ENV.get(provider)
        if primary:
            os.environ.setdefault(primary, key)
