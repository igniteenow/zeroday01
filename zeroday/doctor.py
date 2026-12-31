"""`zeroday doctor` — environment self-check for any OS.

Production-readiness means a user on Windows Server, Debian, or macOS can run
one command and immediately see what zeroday can do on their machine. Doctor
reports (and always exits 0 — it diagnoses, never fails):

* platform facts (OS, release, Python) and whether the venv is sane
* external tool availability (recon + adapter tools)
* optional extras (semgrep, Playwright browser channels, gh CLI)
* LLM configuration (which env vars are set — never their values)
* brain health — a live 1-token ping per configured engine (ok / 401 /
  unreachable with the reason, key material always redacted; ``--no-ping``
  skips it, and ``run_checks()`` stays network-free unless asked)
* writable state directories (~/.zeroday for skills/knowledge/reports)

The report is also available as JSON (``--json``) for automation.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import sys
import tempfile
from pathlib import Path

# Tools zeroday can use, grouped by the capability they unlock.
TOOL_GROUPS: dict[str, list[str]] = {
    "recon": ["subfinder", "sublist3r", "assetfinder", "amass", "gau",
              "waybackurls", "httpx", "naabu", "masscan", "nmap"],
    "attack-adapters": ["dalfox", "sqlmap", "katana", "nuclei", "ffuf"],
    "legacy-toolchain": ["whatweb"],
    "extras": ["semgrep", "gh", "googler", "ddgr", "playwright"],
}

LLM_VARS = [
    "PENTEST_LLM_PROVIDER", "PENTEST_LLM_API_KEY", "PENTEST_LLM_BASE_URL",
    "PENTEST_LLM_MODEL", "PENTEST_LLM_ENGINES",
    "PENTEST_LLM_DEEPSEEK_API_KEY", "DEEPSEEK_API_KEY",
    "PENTEST_LLM_OPENROUTER_API_KEY", "OPENROUTER_API_KEY",
    "PENTEST_LLM_KIMI_API_KEY", "MOONSHOT_API_KEY", "KIMI_API_KEY",
    "PENTEST_LLM_OLLAMA_API_KEY", "OLLAMA_API_KEY",
    "PENTEST_LLM_ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY", "CLAUDE_API_KEY",
    "PENTEST_LLM_FALLBACK_API_KEY", "PENTEST_LLM_FALLBACK_BASE_URL",
    "PENTEST_LLM_FALLBACK_MODEL", "PENTEST_GUARD", "OPENAI_API_KEY",
    "PENTEST_LLM_SECONDARY_API_KEY", "PENTEST_LLM_SECONDARY_BASE_URL",
    "PENTEST_LLM_SECONDARY_MODEL",
]


def _check_writable(d: Path) -> dict:
    try:
        d.mkdir(parents=True, exist_ok=True)
        probe = d / f".doctor-{os.getpid()}"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return {"path": str(d), "writable": True}
    except OSError as e:
        return {"path": str(d), "writable": False, "error": str(e)}


def _brain_check(timeout: float = 8.0) -> dict:
    """Ping each configured brain with a 1-token request.

    Never raises, never exposes keys: engine status carries provider, model,
    and a redacted failure reason only. This is the answer to "is it the
    agent or the key?" — a 401 here means the provider rejected the key.
    """
    import re as _re

    try:
        from .config import apply_llm_config, load_config
        from .llm import LLM, configured_router
        apply_llm_config(load_config())
        router = configured_router(LLM(timeout=timeout), timeout=timeout)
    except Exception as e:
        return {"enabled": False, "error": f"{type(e).__name__}: {e}",
                "engines": []}
    engines = []
    for eng in router.engines:
        entry = {"provider": getattr(eng, "provider", "?"),
                 "model": getattr(eng, "model", "?")}
        if not getattr(eng, "enabled", False):
            entry["status"] = "disabled — no key"
            engines.append(entry)
            continue
        reply = eng.complete("Reply with the single word: ok", "ping",
                             temperature=0.0, max_tokens=8)
        if reply:
            entry["status"] = "ok"
        else:
            reason = getattr(eng, "last_error", None) or "no response"
            reason = _re.sub(r"(?:sk|pk|ghp|xox[baprs])[-_][A-Za-z0-9_\-]{4,}",
                             "sk-…", str(reason))[:140]
            entry["status"] = f"unreachable: {reason}"
        engines.append(entry)
    # Alloy: is a second model configured for coordinator alternation?
    alloy = {"configured": False}
    try:
        from .llm import secondary_llm
        sec = secondary_llm(timeout=timeout)
        if sec is not None:
            alloy = {"configured": True,
                     "model": getattr(sec, "model", "?"),
                     "provider": getattr(sec, "provider", "?")}
    except Exception:
        pass
    return {"enabled": bool(router.enabled), "engines": engines,
            "alloy": alloy}


def run_checks(ping: bool = False) -> dict:
    """Run every check and return a JSON-serializable report.

    ``ping=False`` (default) keeps this network-free; the CLI passes True so
    `zeroday doctor` live-checks the brain unless ``--no-ping`` is given.
    """
    tools = {
        group: {t: bool(shutil.which(t)) for t in names}
        for group, names in TOOL_GROUPS.items()
    }
    present = sorted(
        t for group in tools.values() for t, ok in group.items() if ok)

    llm = {v: bool(os.environ.get(v)) for v in LLM_VARS}
    for var in sorted(v for v in os.environ if v.startswith("PENTEST_LLM_ENGINE_")):
        llm[var] = bool(os.environ.get(var))

    state_dirs = [
        _check_writable(Path.home() / ".zeroday"),
        _check_writable(Path(tempfile.gettempdir())),
    ]

    from .banner import engine_status
    from .scheduler import daemon_status, load_jobs
    try:
        sched = {"jobs": len(load_jobs()), "daemon": daemon_status()}
    except Exception:
        sched = {"jobs": 0, "daemon": {"running": False}}
    try:
        from .identities import load_identities
        identities = [i.as_dict() for i in load_identities()]
    except Exception:
        identities = []
    try:
        from .graph import default_graph_path, graph_enabled
        graph_path = default_graph_path()
        graph_info = {"path": str(graph_path),
                      "enabled": graph_enabled(),
                      "exists": graph_path.exists()}
        if graph_path.exists():
            from .graph import DualGraph
            _g = DualGraph(graph_path)
            try:
                _s = _g.summary()
                graph_info["nodes"] = _s["nodes"]
                graph_info["coverage_pct"] = _s["coverage"]["pct"]
            finally:
                _g.close()
    except Exception:
        graph_info = {}
    try:
        from .proxy import mitm_status
        from .traffic import TrafficStore
        _ts = TrafficStore()
        try:
            traffic_info = _ts.stats()
        finally:
            _ts.close()
        traffic_info["proxy"] = mitm_status()
    except Exception:
        traffic_info = {}
    try:
        from .browser_tool import browser_status
        browser_info = browser_status()
    except Exception:
        browser_info = {}
    try:
        from .ingest import FORMATS as _ingest_formats
        from .mcp_server import TOOL_NAMES as _mcp_tools
        mcp_info = {"transport": "stdio (JSON-RPC)", "tools": _mcp_tools,
                    "ingest_formats": list(_ingest_formats),
                    "console": "loopback-only web UI (zeroday console)"}
    except Exception:
        mcp_info = {}
    try:
        from .agent_chat import (approval_mode_label,
                                 normalize_approval_mode)
        _mode = normalize_approval_mode(
            os.environ.get("ZERODAY_APPROVAL_MODE")) or "autonomous"
        approvals = {"mode": _mode, "label": approval_mode_label(_mode),
                     "env": "ZERODAY_APPROVAL_MODE"}
    except Exception:
        approvals = {"mode": "autonomous",
                     "label": "autonomous (dangerous only)"}
    report = {
        "approvals": approvals,
        "mcp": mcp_info,
        "browser": browser_info,
        "traffic": traffic_info,
        "graph": graph_info,
        "identities": identities,
        "engines": [{"name": n, "posture": d} for n, d in engine_status()],
        "scheduler": sched,
        "platform": {
            "os": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "python_ok": sys.version_info >= (3, 10),
            "executable": sys.executable,
        },
        "tools_present": present,
        "tools": tools,
        "llm": llm,
        "state_dirs": state_dirs,
    }
    if ping:
        report["brain"] = _brain_check()
    return report


def format_text(report: dict) -> str:
    """Render the report as human-readable text."""
    p = report["platform"]
    lines = [
        "zeroday doctor — environment self-check",
        "",
        f"Platform : {p['os']} {p['release']} ({p['machine']})",
        f"Python   : {p['python']}  ({'OK' if p['python_ok'] else 'TOO OLD — need 3.10+'})",
        f"Exe      : {p['executable']}",
        "",
        "External tools:",
    ]
    for group, tools in report["tools"].items():
        have = [t for t, ok in tools.items() if ok]
        missing = [t for t, ok in tools.items() if not ok]
        line = f"  {group:<17} "
        line += ("present: " + ", ".join(have)) if have else "none present"
        if missing and have:
            line += f"   (missing: {', '.join(missing)})"
        lines.append(line)
    lines.append("")
    lines.append("LLM configuration (set/unset, values never shown):")
    for var, is_set in report["llm"].items():
        lines.append(f"  {var:<34} {'set' if is_set else '—'}")
    brain = report.get("brain")
    if brain is not None:
        lines.append("")
        lines.append("Brain (live ping, 1 token per engine):")
        if brain.get("error"):
            lines.append(f"  could not build engines: {brain['error']}")
        elif not brain.get("engines"):
            lines.append("  no brain configured — deterministic mode "
                         "(run `zeroday setup` to add one)")
        for e in brain.get("engines", []):
            lines.append(f"  {e['provider']:<12} {e['model']:<28} {e['status']}")
    lines.append("")
    lines.append("Engines:")
    for e in report.get("engines", []):
        lines.append(f"  {e['name']:<10}{e['posture']}")
    identities = report.get("identities") or []
    if identities:
        desc = ", ".join(
            f"{i['name']}[{i['role']}]"
            + ("" if i.get("configured") else " (not configured)")
            for i in identities)
        lines.append(f"  identities {desc}  (zeroday identities / "
                     "authz-matrix; values never shown)")
    graph_info = report.get("graph") or {}
    if graph_info:
        state = ("disabled (ZERODAY_GRAPH=off)"
                 if not graph_info.get("enabled")
                 else f"{graph_info.get('coverage_pct', 0)}% coverage"
                 if graph_info.get("exists") else "not created yet")
        lines.append(f"  graph      {graph_info.get('path', '')} · {state}"
                     "  (zeroday coverage / graph)")
    traffic_info = report.get("traffic") or {}
    if traffic_info:
        proxy = traffic_info.get("proxy") or {}
        mitm = ("available (openssl; local CA "
                + ("present" if proxy.get("ca_exists") else "not created yet")
                + ")" if proxy.get("mitm_available")
                else "unavailable (no openssl — CONNECT tunnel metadata only)")
        lines.append(f"  traffic    {traffic_info.get('exchanges', 0)} "
                     f"exchange(s) at {traffic_info.get('path', '')} "
                     "(zeroday traffic / proxy / har / repeater)")
        lines.append(f"  proxy      loopback recording, scope-gated · "
                     f"MITM {mitm}")
    browser_info = report.get("browser") or {}
    if browser_info:
        state = ("available — " + browser_info.get("reason", "")
                 if browser_info.get("available")
                 else "UNAVAILABLE — " + browser_info.get("reason", "")
                 + "; install: " + browser_info.get("install_hint", ""))
        lines.append(f"  browser    {state} "
                     "(zeroday browser <url> / browser status)")
    mcp_info = report.get("mcp") or {}
    if mcp_info:
        lines.append(f"  mcp        stdio JSON-RPC · "
                     f"{len(mcp_info.get('tools') or [])} tools "
                     "(zeroday mcp; dangerous tools need approval=true "
                     "+ scope target)")
        lines.append(f"  ingest     "
                     f"{'/'.join(mcp_info.get('ingest_formats') or [])} "
                     "into the dual graph, leads only "
                     "(zeroday ingest <file>)")
        lines.append("  console    loopback web UI, token auth "
                     "(zeroday console; non-loopback bind refused)")
    lines.append("  report     client-grade HTML (CWE/CVSS, print/PDF) + "
                 "exports jira/github/csv (zeroday export <report> "
                 "--format …)")
    lines.append("  benchmark  published FP/recall/speed/cost numbers "
                 "(zeroday benchmark; --ci-gate fails on benign "
                 "confirmed > 0; see BENCHMARKS.md)")
    _appr = report.get("approvals") or {}
    lines.append(f"  approvals  {_appr.get('label', 'autonomous')} "
                 "(chat: approval mode autonomous|smart|manual, /yolo; "
                 "env ZERODAY_APPROVAL_MODE; --approval-mode/--yolo)")
    lines.append("  sandbox    shell/tool creation: env scrubbed of keys, "
                 "cwd jail, clamped timeout, approval hook "
                 "(limits in SECURITY.md)")
    try:
        from .intercept import InterceptRules
        from .skills import SkillLibrary
        _rules = InterceptRules.load()
        lines.append(
            f"  skills     {len(SkillLibrary().names())} in registry "
            f"(surface-trigger selected; chat: skills)")
        lines.append(
            f"  intercept  argv allow/deny/ask rules: "
            f"{len(_rules.rules)} user rule(s), default {_rules.default}"
            + (" — CONFIG INVALID, fail-closed" if _rules.error else "")
            + " (zeroday intercept rules)")
        lines.append("  ledger     capability/trace ledger at "
                     "~/.zeroday/ledger.db (zeroday capabilities / "
                     "trace search <query>)")
    except Exception:
        pass
    lines.append("  governor   workers 4 default · ~6.7 req/s per host "
                 "(--rate 0.15) + burst/jitter + 429/503 backoff · "
                 "budgets --max-requests/--max-time/--max-tokens")
    sched = report.get("scheduler") or {}
    lines.append(f"  scheduler {sched.get('jobs', 0)} job(s), daemon "
                 f"{'running' if (sched.get('daemon') or {}).get('running') else 'stopped'}"
                 "  (zeroday schedule list / zeroday daemon status)")
    lines.append("")
    lines.append("State directories:")
    for d in report["state_dirs"]:
        ok = "writable" if d["writable"] else f"NOT WRITABLE ({d.get('error', '')})"
        lines.append(f"  {d['path']:<50} {ok}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    report = run_checks(ping="--no-ping" not in argv)
    if "--json" in argv:
        print(json.dumps(report, indent=2))
    else:
        print(format_text(report))
    return 0
