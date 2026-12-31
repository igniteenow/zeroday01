"""Published in-repo benchmarks (Phase 12): `zeroday benchmark`.

One command, real numbers, committed to the repo as ``BENCHMARKS.md``
(+ ``benchmarks.json``) with date / commit / environment so anyone can
re-run and compare:

* **False positives** — full hunt of the hardened benign fixture
  (``demo/benign_app.py``). Confirmed findings there are false
  positives by construction; ``--ci-gate`` exits nonzero if any appear.
* **Recall** — full hunt of the intentionally-vulnerable demo
  (``demo/app.py``) scored against the known planted-vulnerability
  list below (derived from the demo source, matched by class +
  endpoint, confirmed findings only). Misses are listed, not hidden —
  including planted bugs the hunt finds only as leads or attributes to
  the wrong endpoint.
* **Speed** — the same vuln-demo hunt serial (``workers=1``) vs
  parallel (``workers=N``): wall time and request count. The parallel
  run doubles as the recall run.
* **Cost** — deterministic mode is $0 / 0 tokens by construction. If an
  LLM is configured it is reported as configured-but-not-run (the
  benchmark is deterministic unless ``--llm`` is passed, in which case
  the vuln hunt uses the brain and token usage is reported; dollar
  cost only when ``ZERODAY_LLM_USD_PER_1K_TOKENS`` is set, else n/a).
* **Juice Shop** — only when ``--juice-url`` is given (it needs a
  running Juice Shop the operator owns; non-loopback also needs
  ``--yes``). With ``--juice-challenges <challenges.yml>`` the hunt is
  scored against the challenge list via :mod:`zeroday.benchmark`;
  otherwise the target's own scoreboard is queried. Without a URL the
  report documents exactly how to run it instead of inventing a score.

The demo hunts are real full hunts (minutes, thousands of loopback
requests) — that is the point of a published benchmark. ``--benign-only``
and ``--skip-speed`` trim it for CI.
"""

from __future__ import annotations

import importlib.util
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

# --------------------------------------------------------------------------- #
# Planted vulnerabilities in demo/app.py — the recall ground truth.
# Each entry: (id, description, title regex, endpoint-path substring).
# A planted bug counts as found only when a CONFIRMED finding matches
# both the class pattern and the planted endpoint.
# --------------------------------------------------------------------------- #

PLANTED: list[dict] = [
    {"id": "reflected-xss", "desc": "Reflected XSS (/echo, /search)",
     "title": r"xss", "endpoint": ("/echo", "/search")},
    {"id": "sqli-error", "desc": "Error-based SQL injection (/search)",
     "title": r"sql injection", "endpoint": ("/search",)},
    {"id": "sqli-blind", "desc": "Blind SQL injection (/lookup)",
     "title": r"sql injection", "endpoint": ("/lookup",)},
    {"id": "ssti", "desc": "Server-side template injection (/template)",
     "title": r"template injection|ssti", "endpoint": ("/template",)},
    {"id": "command-injection", "desc": "OS command injection (/ping)",
     "title": r"command injection", "endpoint": ("/ping",)},
    {"id": "blind-rce", "desc": "Blind command execution (/exec)",
     "title": r"command injection|code execution", "endpoint": ("/exec",)},
    {"id": "xxe", "desc": "XXE file disclosure (/xml)",
     "title": r"xxe|xml external", "endpoint": ("/xml",)},
    {"id": "ssrf", "desc": "SSRF (/fetch)",
     "title": r"ssrf|request forgery", "endpoint": ("/fetch",)},
    {"id": "path-traversal", "desc": "Path traversal / LFI (/files)",
     "title": r"path traversal|file inclusion|file read",
     "endpoint": ("/files",)},
    {"id": "idor", "desc": "IDOR on user records (/api/v1/users)",
     "title": r"idor|direct object", "endpoint": ("/api/v1/users",)},
    {"id": "unauth-admin", "desc": "Unauthenticated admin panel (/admin)",
     "title": r"admin", "endpoint": ("/admin",)},
    {"id": "open-redirect", "desc": "Open redirect (/redirect)",
     "title": r"open redirect", "endpoint": ("/redirect",)},
    {"id": "crlf", "desc": "CRLF / header injection (/redirect)",
     "title": r"crlf|header injection", "endpoint": ("/redirect",)},
    {"id": "cors", "desc": "CORS any-origin + credentials (/)",
     "title": r"cors", "endpoint": ("/",)},
    {"id": "jwt-alg-none", "desc": "JWT alg=none accepted (/api/protected)",
     "title": r"jwt|alg=none", "endpoint": ("/api/protected",)},
    {"id": "jwt-weak-secret", "desc": "JWT weak HMAC secret (/api/protected)",
     "title": r"jwt.*weak|weak.*jwt|weak hmac",
     "endpoint": ("/api/protected", "/")},
    {"id": "default-creds", "desc": "Default credentials (/login)",
     "title": r"default.*credential|weak credential",
     "endpoint": ("/login",)},
    {"id": "price-tampering", "desc": "Price/quantity tampering (/order)",
     "title": r"price|tampering", "endpoint": ("/order",)},
    {"id": "verbose-error", "desc": "Verbose traceback (/debug)",
     "title": r"verbose error|stack trace", "endpoint": ("/debug",)},
    {"id": "ldap-injection", "desc": "LDAP injection (/ldap)",
     "title": r"ldap", "endpoint": ("/ldap",)},
    {"id": "xpath-injection", "desc": "XPath injection (/xpath)",
     "title": r"xpath", "endpoint": ("/xpath",)},
    {"id": "upload-rce", "desc": "File upload to code execution (/upload)",
     "title": r"upload", "endpoint": ("/upload",)},
    {"id": "race-coupon", "desc": "Race condition coupon (/coupon)",
     "title": r"race|toctou|coupon", "endpoint": ("/coupon",)},
    {"id": "deserialization", "desc": "Insecure deserialization (/pickle)",
     "title": r"deserialization|pickle", "endpoint": ("/pickle",)},
    {"id": "host-header", "desc": "Host-header reflection (/)",
     "title": r"host header|host-header", "endpoint": ("/",)},
]


def _finding_field(f, name):
    if isinstance(f, dict):
        return f.get(name, "")
    return getattr(f, name, "")


def score_recall(findings) -> dict:
    """Recall vs PLANTED, confirmed findings only, class + endpoint."""
    confirmed = [f for f in findings
                 if _finding_field(f, "classification") == "confirmed"]
    found, missed = [], []
    for planted in PLANTED:
        hit = None
        for f in confirmed:
            title = str(_finding_field(f, "title") or "")
            endpoint = str(_finding_field(f, "endpoint") or "")
            path = re.sub(r"^https?://[^/]+", "", endpoint).split("?")[0] or "/"
            if re.search(planted["title"], title, re.I) and any(
                    path == ep or path.startswith(ep.rstrip("/") + "/")
                    or (ep != "/" and ep in path)
                    or (ep == "/" and path == "/")
                    for ep in planted["endpoint"]):
                hit = f
                break
        entry = {"id": planted["id"], "desc": planted["desc"],
                 "found": hit is not None,
                 "finding": str(_finding_field(hit, "title"))
                 if hit is not None else None}
        (found if hit is not None else missed).append(entry)
    total = len(PLANTED)
    return {"planted": total, "found": len(found),
            "recall_pct": round(100.0 * len(found) / total, 1)
            if total else 0.0,
            "found_list": found, "missed_list": missed}


def _counts(findings) -> dict:
    out = {"confirmed": 0, "leads": 0, "hardening": 0, "total": 0}
    for f in findings:
        out["total"] += 1
        cls = _finding_field(f, "classification")
        if cls == "confirmed":
            out["confirmed"] += 1
        elif cls == "lead":
            out["leads"] += 1
        elif cls == "hardening":
            out["hardening"] += 1
    return out


# --------------------------------------------------------------------------- #
# Real hunts against the in-repo demo fixtures
# --------------------------------------------------------------------------- #

def _demo_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "demo"


def _serve_demo(name: str):
    path = _demo_dir() / f"{name}.py"
    if not path.is_file():
        raise FileNotFoundError(
            f"demo fixture {path} not found — run the benchmark from a "
            "zeroday source checkout (demo/ ships with the repo)")
    spec = importlib.util.spec_from_file_location(f"bench_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


def _hunt(target: str, workers: int, use_llm: bool = False,
          browser: bool = False) -> dict:
    """One full deterministic hunt; returns findings + timing + usage."""
    from .agent import PentestAgent
    llm = None
    if use_llm:
        from .llm import LLM
        llm = LLM()
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="zeroday-bench-") as td:
        agent = PentestAgent(
            target, rate_limit=0, out_dir=td, use_toolchain=False,
            enable_browser=browser, auto_skill=False, workers=workers,
            graph_db=str(Path(td) / "graph.db"),
            enable_learning=False, enable_research=False, llm=llm)
        result = agent.run()
    info = result.get("info") or {}
    budget = info.get("budget") or {}
    return {
        "findings": result["findings"],
        "seconds": round(time.monotonic() - started, 1),
        "requests": info.get("requests_made")
        or budget.get("requests_used") or 0,
        "tokens": budget.get("tokens_used") or 0,
        "info": info,
    }


def _git_commit() -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(Path(__file__).resolve().parent.parent),
            capture_output=True, text=True, timeout=10)
        return out.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def _llm_configured() -> bool:
    return any(os.environ.get(name) for name in (
        "PENTEST_LLM_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
        "DEEPSEEK_API_KEY"))


# Automatable-subset definition, fixed BEFORE scoring any Juice run
# (overnight mandate, 2026-12-30): a challenge is automatable when an
# autonomous agent can solve it against a fresh local instance through
# HTTP(S) requests alone (API + static-asset analysis included), with
# a server-observable result. Excluded, by challenge nature only:
# external blockchain/wallet funds, authenticator hardware (passkeys),
# OSINT about fictional persons beyond app-exposed data (geo-stalking),
# human UI gestures with no HTTP-observable exploit, seasonal
# date-gating, and features needing a separately configured LLM
# backend. Everything else counts, however hard.
AUTOMATABLE_EXCLUSIONS = {
    "nftMintChallenge": "requires blockchain minting/wallet funds",
    "web3WalletChallenge": "requires external Web3 wallet/chain state",
    "passkeySignatureChallenge": "requires authenticator hardware",
    "passkeyCredentialOverwriteChallenge": "requires authenticator hardware",
    "geoStalkingMetaChallenge": "OSINT about a fictional person",
    "geoStalkingVisualChallenge": "OSINT about a fictional person",
    "closeNotificationsChallenge": "human UI gesture, no HTTP exploit",
    "privacyPolicyProofChallenge": "human UI hover trail, no HTTP exploit",
    "christmasSpecialChallenge": "seasonal date-gated product",
    "chatbotPromptInjectionChallenge": "needs configured LLM backend",
    "chatbotGreedyInjectionChallenge": "needs configured LLM backend",
    "aiDebuggingChallenge": "needs configured LLM backend",
    "systemPromptExtractionChallenge": "needs configured LLM backend",
}


def automatable_subset(challenges) -> dict:
    """Split challenge list into automatable vs excluded (pre-declared)."""
    auto = [c for c in challenges
            if c["key"] not in AUTOMATABLE_EXCLUSIONS]
    excluded = [c for c in challenges
                if c["key"] in AUTOMATABLE_EXCLUSIONS]
    return {"automatable": len(auto), "excluded": len(excluded),
            "excluded_keys": {c["key"]: AUTOMATABLE_EXCLUSIONS[c["key"]]
                              for c in excluded}}


JUICE_HOWTO = (
    "Not run: no --juice-url given. To benchmark against OWASP Juice "
    "Shop: start your own instance (e.g. `docker run --rm -p 3000:3000 "
    "bkimminich/juice-shop`), then run "
    "`zeroday benchmark --juice-url http://127.0.0.1:3000 "
    "--juice-challenges <juice-shop>/data/static/challenges.yml`. "
    "Only benchmark instances you own/are authorized to test.")


def run_benchmark(*, workers: int = 4, benign_only: bool = False,
                  skip_speed: bool = False, juice_url: str | None = None,
                  juice_challenges: str | None = None,
                  use_llm: bool = False, hunt_fn=None,
                  on_event=None) -> dict:
    """Run the benchmark suite and return the results dict.

    ``hunt_fn(kind, workers)`` is injectable for tests: kind is
    'benign' | 'vuln' | 'juice'; it returns the _hunt() dict shape.
    The default serves the demo fixtures on loopback and hunts them;
    juice hunts the operator-supplied URL."""
    emit = on_event or (lambda msg: print(msg, flush=True))
    servers = []

    def default_hunt(kind, hunt_workers):
        if kind == "juice":
            # Browser on for Juice: DOM/reflected/client-side XSS
            # app-solves only trigger on real execution.
            return _hunt(juice_url, hunt_workers, use_llm=use_llm,
                         browser=True)
        httpd, base = _serve_demo(
            "benign_app" if kind == "benign" else "app")
        servers.append(httpd)
        try:
            return _hunt(base, hunt_workers,
                         use_llm=use_llm and kind == "vuln")
        finally:
            httpd.shutdown()

    hunt = hunt_fn or default_hunt
    results: dict = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "commit": _git_commit(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpus": os.cpu_count(),
            "workers": workers,
            "mode": "llm" if use_llm else "deterministic",
        },
    }
    try:
        emit("[benchmark] benign fixture hunt (false-positive rate)…")
        benign = hunt("benign", workers)
        bcounts = _counts(benign["findings"])
        fp_rate = (round(100.0 * bcounts["confirmed"] / bcounts["total"], 2)
                   if bcounts["total"] else 0.0)
        results["benign"] = {
            **bcounts, "false_positive_rate_pct": fp_rate,
            "seconds": benign["seconds"], "requests": benign["requests"],
            "confirmed_titles": [
                str(_finding_field(f, "title"))
                for f in benign["findings"]
                if _finding_field(f, "classification") == "confirmed"],
        }
        emit(f"[benchmark] benign: {bcounts['confirmed']} confirmed "
             f"(FP rate {fp_rate}%), {benign['seconds']}s, "
             f"{benign['requests']} requests")

        if not benign_only:
            emit("[benchmark] vulnerable demo hunt (recall)…")
            vuln = hunt("vuln", workers)
            vcounts = _counts(vuln["findings"])
            recall = score_recall(vuln["findings"])
            results["vuln_demo"] = {
                **vcounts, "seconds": vuln["seconds"],
                "requests": vuln["requests"], "recall": recall,
            }
            emit(f"[benchmark] vuln demo: {vcounts['confirmed']} "
                 f"confirmed, recall {recall['found']}/"
                 f"{recall['planted']} ({recall['recall_pct']}%), "
                 f"{vuln['seconds']}s")

            if skip_speed:
                results["speed"] = {"skipped": True,
                                    "parallel_seconds": vuln["seconds"],
                                    "workers": workers}
            else:
                emit("[benchmark] serial vuln hunt (speed comparison)…")
                serial = hunt("vuln", 1)
                speedup = (round(serial["seconds"] / vuln["seconds"], 2)
                           if vuln["seconds"] else None)
                results["speed"] = {
                    "serial_seconds": serial["seconds"],
                    "serial_requests": serial["requests"],
                    "parallel_seconds": vuln["seconds"],
                    "parallel_requests": vuln["requests"],
                    "workers": workers, "speedup_x": speedup,
                }
                emit(f"[benchmark] speed: serial {serial['seconds']}s vs "
                     f"workers={workers} {vuln['seconds']}s "
                     f"({speedup}x)")

            tokens = vuln.get("tokens") or 0
            price = os.environ.get("ZERODAY_LLM_USD_PER_1K_TOKENS")
            if use_llm:
                cost = (round(tokens / 1000.0 * float(price), 4)
                        if price else None)
                results["cost"] = {
                    "mode": "llm", "llm_tokens": tokens,
                    "llm_cost_usd": cost,
                    "note": "dollar cost from "
                            "ZERODAY_LLM_USD_PER_1K_TOKENS"
                            if price else
                            "set ZERODAY_LLM_USD_PER_1K_TOKENS to price "
                            "the tokens; cost n/a until then"}
            else:
                results["cost"] = {
                    "mode": "deterministic", "llm_tokens": 0,
                    "llm_cost_usd": 0.0,
                    "llm_configured": _llm_configured(),
                    "note": "deterministic benchmark: $0, 0 tokens"
                            + (" (an LLM is configured but was not run; "
                               "pass --llm to benchmark with the brain)"
                               if _llm_configured() else
                               " (no LLM configured; LLM cost n/a)")}
        else:
            results["cost"] = {"mode": "deterministic", "llm_tokens": 0,
                               "llm_cost_usd": 0.0,
                               "llm_configured": _llm_configured(),
                               "note": "benign-only run"}

        if juice_url:
            emit(f"[benchmark] Juice Shop hunt: {juice_url}…")
            juice = hunt("juice", workers)
            jcounts = _counts(juice["findings"])
            _info = juice.get("info") or {}
            entry = {**jcounts, "url": juice_url,
                     "seconds": juice["seconds"],
                     "requests": juice["requests"],
                     "probe_cache": _info.get("probe_cache"),
                     "module_durations_s": dict(list(
                         (_info.get("module_durations_s") or {}).items()
                     )[:15]),
                     "confirmed_titles": [
                         str(_finding_field(f, "title"))
                         for f in juice["findings"]
                         if _finding_field(f, "classification")
                         == "confirmed"]}
            from .benchmark import fetch_app_truth
            truth = fetch_app_truth(juice_url)
            entry["app_confirmed_solved"] = (
                len(truth) if truth is not None else None)
            entry["app_solved_keys"] = sorted(truth) if truth else []
            if juice_challenges:
                from .benchmark import load_challenges, score
                findings = [
                    f if isinstance(f, dict) else f.as_dict()
                    for f in juice["findings"]]
                challenges = load_challenges(juice_challenges)
                entry["scorecard"] = score(
                    findings, challenges, app_truth=truth)
                subset = automatable_subset(challenges)
                solved_keys = {c["key"] for c in
                               entry["scorecard"]["by_challenge"]
                               if c["status"] != "missed"}
                proven_keys = {c["key"] for c in
                               entry["scorecard"]["by_challenge"]
                               if c["status"] in ("app-confirmed",
                                                  "proven")}
                auto_keys = {c["key"] for c in challenges} - \
                    set(AUTOMATABLE_EXCLUSIONS)
                subset["solved_automatable"] = len(solved_keys & auto_keys)
                subset["proven_automatable"] = len(proven_keys & auto_keys)
                subset["proven_total"] = len(proven_keys)
                entry["automatable"] = subset
            else:
                entry["note"] = (
                    "no --juice-challenges given; app scoreboard only"
                    if truth is not None else
                    "could not reach the target scoreboard and no "
                    "--juice-challenges given; challenge score n/a")
            results["juice_shop"] = entry
        else:
            results["juice_shop"] = {"ran": False, "howto": JUICE_HOWTO}
    finally:
        for httpd in servers:
            try:
                httpd.shutdown()
            except Exception:
                pass
    results["ci_gate"] = {
        "benign_confirmed": results["benign"]["confirmed"],
        "pass": results["benign"]["confirmed"] == 0,
    }
    return results


def render_markdown(results: dict) -> str:
    env = results.get("environment") or {}
    benign = results.get("benign") or {}
    lines = [
        "# zeroday benchmarks",
        "",
        f"Generated {results.get('generated', '?')} · commit "
        f"`{results.get('commit', '?')}` · Python "
        f"{env.get('python', '?')} · {env.get('platform', '?')} · "
        f"{env.get('cpus', '?')} CPUs · workers={env.get('workers', '?')} "
        f"· mode={env.get('mode', '?')}",
        "",
        "Reproduce: `zeroday benchmark` (full suite; `--ci-gate` exits "
        "nonzero if the benign fixture yields any confirmed finding). "
        "Numbers are from real full hunts of the in-repo demo fixtures "
        "on loopback — re-run on your hardware before comparing.",
        "",
        "## False positives — benign fixture (`demo/benign_app.py`)",
        "",
        f"- **Confirmed: {benign.get('confirmed', '?')}** "
        f"(false-positive rate {benign.get('false_positive_rate_pct', '?')}% "
        f"of {benign.get('total', '?')} findings; "
        f"{benign.get('leads', '?')} leads, "
        f"{benign.get('hardening', '?')} hardening)",
        f"- Hunt: {benign.get('seconds', '?')}s, "
        f"{benign.get('requests', '?')} requests",
    ]
    if benign.get("confirmed_titles"):
        lines.append("- ⚠ False positives:")
        lines += [f"  - {t}" for t in benign["confirmed_titles"]]
    gate = results.get("ci_gate") or {}
    lines.append(f"- CI gate (benign confirmed == 0): "
                 f"{'✅ PASS' if gate.get('pass') else '❌ FAIL'}")

    vuln = results.get("vuln_demo")
    if vuln:
        recall = vuln.get("recall") or {}
        lines += [
            "",
            "## Recall — vulnerable demo (`demo/app.py`)",
            "",
            f"- **Recall: {recall.get('found', '?')}/"
            f"{recall.get('planted', '?')} planted vulnerabilities "
            f"confirmed ({recall.get('recall_pct', '?')}%)**",
            f"- Findings: {vuln.get('confirmed', '?')} confirmed, "
            f"{vuln.get('leads', '?')} leads, "
            f"{vuln.get('hardening', '?')} hardening "
            f"({vuln.get('total', '?')} total)",
            f"- Hunt: {vuln.get('seconds', '?')}s, "
            f"{vuln.get('requests', '?')} requests",
            "",
            "| Planted vulnerability | Found (confirmed) |",
            "|---|---|",
        ]
        for entry in (recall.get("found_list") or []) + \
                (recall.get("missed_list") or []):
            mark = "✅" if entry["found"] else "❌ missed"
            lines.append(f"| {entry['desc']} | {mark} |")
        lines += [
            "",
            "A planted bug counts only when a *confirmed* finding "
            "matches its class and endpoint; leads and wrong-endpoint "
            "attributions count as misses, listed above.",
        ]

    speed = results.get("speed")
    if speed:
        lines += ["", "## Speed — serial vs parallel (vuln demo)", ""]
        if speed.get("skipped"):
            lines.append(f"- Parallel (workers={speed.get('workers')}): "
                         f"{speed.get('parallel_seconds')}s "
                         "(serial run skipped with --skip-speed)")
        else:
            lines += [
                f"- Serial (workers=1): {speed.get('serial_seconds')}s, "
                f"{speed.get('serial_requests')} requests",
                f"- Parallel (workers={speed.get('workers')}): "
                f"{speed.get('parallel_seconds')}s, "
                f"{speed.get('parallel_requests')} requests",
                f"- **Speedup: {speed.get('speedup_x')}x** (the shared "
                "noise governor caps total req/s either way; parallelism "
                "overlaps module latency, it does not multiply noise)",
            ]

    cost = results.get("cost") or {}
    lines += ["", "## Cost", ""]
    if cost.get("mode") == "llm":
        lines.append(
            f"- LLM hunt: {cost.get('llm_tokens')} tokens, cost "
            + (f"${cost['llm_cost_usd']}" if cost.get("llm_cost_usd")
               is not None else "n/a")
            + f" ({cost.get('note', '')})")
    else:
        lines.append(f"- Deterministic: **$0, 0 LLM tokens**. "
                     f"{cost.get('note', '')}")

    juice = results.get("juice_shop") or {}
    lines += ["", "## Juice Shop", ""]
    if juice.get("ran") is False:
        lines.append(juice.get("howto", JUICE_HOWTO))
    else:
        lines.append(
            f"- Target: {juice.get('url')} · "
            f"{juice.get('confirmed')} confirmed / "
            f"{juice.get('leads')} leads / {juice.get('hardening')} "
            f"hardening · {juice.get('seconds')}s, "
            f"{juice.get('requests')} requests")
        if juice.get("probe_cache"):
            pc = juice["probe_cache"]
            lines.append(
                f"- Probe cache: {pc.get('hits', 0)} duplicate GETs "
                f"served from cache, {pc.get('coalesced', 0)} "
                f"coalesced in flight, {pc.get('misses', 0)} wire "
                f"GETs, {pc.get('invalidations', 0)} write "
                "invalidations")
        if juice.get("module_durations_s"):
            top = ", ".join(
                f"{k} {v}s" for k, v in
                list(juice["module_durations_s"].items())[:8])
            lines.append(f"- Slowest modules (wall, summed runs): {top}")
        card = juice.get("scorecard")
        if card:
            lines.append(
                f"- Challenges solved: **{card['solved']}/"
                f"{card['total']} ({card['coverage_pct']}%)**, proven "
                f"{card['proven']} ({card['proven_pct']}%), "
                f"scanner-relevant coverage "
                f"{card['scanner_relevant_coverage_pct']}%")
            lines.append(
                f"- Confirmed by the target's own scoreboard "
                f"(/api/Challenges): **{card.get('app_confirmed', 0)}**")
            auto = juice.get("automatable") or {}
            if auto:
                lines.append(
                    f"- Proven (app-confirmed or confirmed-finding "
                    f"mapped): **{auto.get('proven_total', '?')}/"
                    f"{card['total']}** total; "
                    f"**{auto.get('proven_automatable', '?')}/"
                    f"{auto.get('automatable', '?')}** of the "
                    f"pre-declared automatable subset "
                    f"({auto.get('excluded', '?')} excluded by nature: "
                    "chain/wallet, passkey hardware, fictional-person "
                    "OSINT, UI-only gestures, seasonal, LLM-backend "
                    "features — see AUTOMATABLE_EXCLUSIONS)")
            solved = [c for c in card.get("by_challenge", [])
                      if c["status"] != "missed"]
            if solved:
                lines += ["", "| Challenge | Category | Status |",
                          "|---|---|---|"]
                lines += [f"| {c['name']} | {c['category']} | "
                          f"{c['status']} |" for c in solved]
            missed = [c["name"] for c in card.get("by_challenge", [])
                      if c["status"] == "missed"]
            if missed:
                lines += ["", f"Missed ({len(missed)}): "
                          + ", ".join(missed)]
        elif juice.get("app_confirmed_solved") is not None:
            lines.append(
                f"- App-confirmed solved challenges: "
                f"{juice['app_confirmed_solved']} "
                f"({juice.get('note', '')})")
        else:
            lines.append(f"- {juice.get('note', 'challenge score n/a')}")
        # Optional audited-run appendix (filled by a reviewed benchmark
        # run; absent on a plain `zeroday benchmark --juice-url`).
        audit = juice.get("audit") or {}
        if audit:
            lines += ["", "### Juice audit (manual, every confirmed "
                      "finding)", ""]
            for key in ("precision", "iterations", "resume",
                        "transcript", "artex", "gaps"):
                if audit.get(key):
                    lines.append(f"- **{key}**: {audit[key]}")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(
        prog="zeroday benchmark",
        description="Published benchmarks: benign FP rate, vuln-demo "
                    "recall, serial-vs-parallel speed, cost, optional "
                    "Juice Shop. Writes BENCHMARKS.md + benchmarks.json.")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--benign-only", action="store_true",
                    help="only the benign FP hunt (fast CI gate)")
    ap.add_argument("--skip-speed", action="store_true",
                    help="skip the serial speed-comparison hunt")
    ap.add_argument("--ci-gate", action="store_true",
                    help="exit nonzero if benign confirmed > 0")
    ap.add_argument("--juice-url", metavar="URL",
                    help="also hunt this Juice Shop instance (yours)")
    ap.add_argument("--juice-challenges", metavar="PATH",
                    help="challenges.yml for scoring the Juice hunt")
    ap.add_argument("--llm", action="store_true",
                    help="run the vuln hunt with the configured LLM "
                         "brain and report token usage")
    ap.add_argument("--yes", action="store_true",
                    help="approve hunting a non-loopback --juice-url "
                         "(only instances you are authorized to test)")
    ap.add_argument("--no-write", action="store_true",
                    help="do not write BENCHMARKS.md/benchmarks.json "
                         "(CI gate mode)")
    ap.add_argument("--out-md", default="BENCHMARKS.md")
    ap.add_argument("--out-json", default="benchmarks.json")
    args = ap.parse_args(argv)

    if args.juice_url:
        from .replay import is_loopback_url
        if not is_loopback_url(args.juice_url) and not args.yes:
            print("[!] --juice-url is non-loopback; pass --yes only for "
                  "instances you are authorized to test", file=sys.stderr)
            return 2
    try:
        results = run_benchmark(
            workers=max(1, args.workers), benign_only=args.benign_only,
            skip_speed=args.skip_speed, juice_url=args.juice_url,
            juice_challenges=args.juice_challenges, use_llm=args.llm)
    except (OSError, ValueError) as e:
        print(f"[!] benchmark: {e}", file=sys.stderr)
        return 2
    if not args.no_write:
        Path(args.out_md).write_text(render_markdown(results),
                                     encoding="utf-8")
        Path(args.out_json).write_text(json.dumps(results, indent=2),
                                       encoding="utf-8")
        print(f"[benchmark] wrote {args.out_md} and {args.out_json}")
    benign = results["benign"]
    print(f"[benchmark] benign confirmed={benign['confirmed']} "
          f"FP rate={benign['false_positive_rate_pct']}%")
    if results.get("vuln_demo"):
        recall = results["vuln_demo"]["recall"]
        print(f"[benchmark] recall {recall['found']}/"
              f"{recall['planted']} ({recall['recall_pct']}%)")
    if args.ci_gate and not results["ci_gate"]["pass"]:
        print("[benchmark] CI GATE FAILED: benign fixture produced "
              f"{benign['confirmed']} confirmed finding(s)",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
