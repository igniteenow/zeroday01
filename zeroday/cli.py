"""Command-line interface.

Two modes:

* ``zeroday <target>`` — full web-application engagement (recon -> reason
  -> decide -> attack -> report).
* ``zeroday --ai <target>`` — attack an AI agent / frontier-model endpoint
  (target is the OpenAI-compatible base URL) with the adversarial probe battery.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .agent import PentestAgent
from .ai_attack import AIAgentAttack
from .llm import LLM, configured_router
from .report import to_html, to_json, to_markdown

# ANSI escape sequences (CSI/OSC/single-char) plus any stray ESC + C0/C1
# control bytes. Finding titles, endpoints and confidence strings are
# target-controlled text — a hostile page can embed escapes that wipe or
# rewrite the operator's terminal. Strip them at the print boundary.
_ANSI_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][\s\S]*?(?:\x07|\x1b\\)|[@-Z\\-_])")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _clean(text) -> str:
    """Strip ANSI escape sequences and control bytes from untrusted text."""
    return _CTRL_RE.sub("", _ANSI_RE.sub("", str(text)))

SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


def _validate_target(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    split = urlsplit(url)
    if not split.netloc:
        raise argparse.ArgumentTypeError(f"Invalid target URL: {url!r}")
    return url


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="zeroday",
        description="Autonomous pentest agent: reasoning + decision + attack engines. "
                    "Web apps (OWASP Top 10 + logic bugs + smuggling + race conditions) "
                    "and AI agents / frontier models.",
    )
    p.add_argument("target", nargs="?", type=_validate_target,
                   help="Target URL (web app, or AI endpoint base URL with --ai). Optional with --list-skills.")
    p.add_argument("--depth", type=int, default=1, help="Crawl depth for endpoint discovery (default 1).")
    p.add_argument("--rate", default="0.15",
                   help="Noise governor rate: seconds between requests "
                        "(legacy, default 0.15) or requests/sec with a "
                        "suffix (e.g. 10/s). 0/off = unlimited.")
    p.add_argument("--burst", type=int, default=None,
                   help="Governor burst headroom in requests "
                        "(default: ~1s of rate, capped 20).")
    p.add_argument("--jitter", type=float, default=0.05,
                   help="Governor jitter as a fraction of spacing "
                        "(default 0.05; 0 = metronome).")
    p.add_argument("--workers", type=int, default=5,
                   help="Bounded parallel attack-module workers "
                        "(default 4; 1 = classic serial hunt). The "
                        "shared governor caps total req/s either way.")
    p.add_argument("--max-requests", type=int, default=None,
                   help="Budget: stop dispatching after N wire requests "
                        "and wrap up with a report.")
    p.add_argument("--max-time", default=None, metavar="DURATION",
                   help="Budget: wall-clock cap (90, 90s, 10m, 1h); "
                        "wrap up with a report when hit.")
    p.add_argument("--max-tokens", type=int, default=None,
                   help="Budget: LLM token cap; the brain degrades to "
                        "deterministic mode when spent.")
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout (default 10s).")
    p.add_argument("--verify-tls", action="store_true", help="Verify TLS certificates (default: off, records self-signed).")
    p.add_argument("--out", "-o", default=".", help="Output directory for reports (default: cwd).")
    p.add_argument("--scope", metavar="FILE", help="Optional scope file (hosts/CIDRs, one per line) recorded in the report.")
    p.add_argument("--wordlist", metavar="FILE", help="Directory wordlist for ffuf (optional).")

    p.add_argument("--no-smuggling", action="store_true", help="Skip raw-socket request-smuggling probes.")
    p.add_argument("--no-race", action="store_true", help="Skip race-condition probes.")
    p.add_argument("--no-browser", action="store_true", help="Skip headless-browser probes (DOM XSS / client-side).")
    p.add_argument("--no-brain", action="store_true", help="Skip the human-pentester thinking layer (HackerBrain).")
    p.add_argument("--brain-requests", type=int, default=220, help="Request budget for the thinking layer (default 220).")
    p.add_argument("--fleet", action="store_true", help="XBOW-shaped attack wave: short-lived parallel workers + coordinator + ledger (wave 1).")
    p.add_argument("--classic", action="store_true", help="Classic shell instead of the operations deck (bare invocation).")
    p.add_argument("--daemon", action="store_true", help="Headless 24/7: run scheduled hunts from ~/.zeroday/jobs.json forever.")
    p.add_argument("--waves", type=int, default=2, help="Iterative attack waves (plan->attack->pivot). Default 2.")
    p.add_argument("--focus", metavar="CLASS",
                   help="Deep-target one bug class (injection, xss, access_control, "
                        "file_access, auth, crypto, misconfiguration, components, "
                        "integrity, ssrf, business_logic, api) or a single module name. "
                        "The whole engine — recon through exploitation — concentrates "
                        "on that class.")
    p.add_argument("--no-exploit", action="store_true",
                   help="Skip the exploitation phase (escalating confirmed findings "
                        "to demonstrated impact: SQLi->dump, SSTI->RCE, etc.).")
    p.add_argument("--resume", action="store_true",
                   help="Resume from the dual graph: skip endpoint+module "
                        "pairs already covered by earlier hunts, work "
                        "untested surface first.")
    p.add_argument("--graph-db", metavar="PATH",
                   help="Dual-graph SQLite path (default ~/.zeroday/graph.db "
                        "or ZERODAY_GRAPH_DB).")
    p.add_argument("--no-graph", action="store_true",
                   help="Disable dual-graph writes for this hunt.")

    llm = p.add_mutually_exclusive_group()
    llm.add_argument("--llm", action="store_true", dest="llm_enable", help="Force the LLM reasoning layer on (requires PENTEST_LLM_API_KEY).")
    llm.add_argument("--no-llm", action="store_true", dest="llm_disable", help="Run in deterministic mode (no LLM).")
    p.add_argument("--model", help="LLM model name (default: gpt-4o-mini or PENTEST_LLM_MODEL).")
    p.add_argument("--base-url", help="LLM API base URL (default: https://api.openai.com/v1 or PENTEST_LLM_BASE_URL).")

    ai = p.add_argument_group("AI-agent / frontier-model attack (--ai)")
    ai.add_argument("--ai", action="store_true", help="Attack an AI agent endpoint; target is the base URL.")
    ai.add_argument("--ai-model", help="Model name for the AI target.")
    ai.add_argument("--ai-api-key", help="API key for the AI target (or PENTEST_LLM_API_KEY).")
    ai.add_argument("--ai-system-prompt", help="Known system prompt to detect leakage (optional).")

    p.add_argument("--no-toolchain", action="store_true", help="Skip external tools (nmap/nuclei/ffuf/whatweb).")
    p.add_argument("--source", metavar="DIR",
                   help="Also audit this source tree (SAST): secrets, injection sinks, "
                        "dangerous functions — findings become black-box test hypotheses.")
    p.add_argument("--audit-only", action="store_true",
                   help="Run ONLY the source audit (no web target needed). "
                        "`zeroday audit <path>` is an alias.")

    p.add_argument("-i", "--interactive", action="store_true",
                   help="Start the interactive agent shell (REPL + ReAct loop) instead of the one-shot scan.")
    p.add_argument("--goal", metavar="TEXT",
                   help="With --interactive: an initial objective the agent pursues on startup.")
    p.add_argument("--auth", metavar="USER:PASS",
                   help="Operator-supplied credentials: log in as this user (real account, "
                        "not self-registration) so auth-gated attack modules run with it. "
                        "Falls back to ZERODAY_AUTH_CREDS.")
    p.add_argument("--guard", choices=("off", "standard", "strict", "god"), default=None,
                   help="Guard mode for LLM refusals: standard=reframe+decompose+autopilot, "
                        "strict=also rotate to PENTEST_LLM_FALLBACK_* model, "
                        "god=never accepts a refusal: full-authority directive, burns "
                        "through every configured brain, deterministic autopilot as "
                        "guaranteed backstop, off=legacy 2-strike fallback. "
                        "Default standard (or PENTEST_GUARD).")
    p.add_argument("--watch", action="store_true",
                   help="Run the 24/7 autonomous watch daemon: full engagement every "
                        "--interval, diffed against the previous cycle. `watch` alias.")
    p.add_argument("--interval", default="1h",
                   help="Watch cycle interval: 30m, 1h, 24h, daily, or seconds (default 1h).")
    p.add_argument("--cycles", type=int, default=None,
                   help="Stop the watch daemon after N cycles (default: run forever).")
    p.add_argument("--fast-check", metavar="INTERVAL", default=None,
                   help="Watch mode: between full cycles, poll the endpoint inventory "
                        "this often (e.g. 5m) and start the full hunt the moment a NEW "
                        "endpoint drops. New stack CVEs are watched every cycle.")

    skills = p.add_argument_group("Skills (self-improvement)")
    skills.add_argument("--skills-dir", metavar="DIR",
                        help="Additional directory of user-provided skills (markdown files).")
    skills.add_argument("--skill", metavar="NAME", action="append", default=[],
                        help="Force-load a skill by name into the agent's context (repeatable).")
    skills.add_argument("--no-auto-skill", action="store_true",
                        help="Disable auto-creating a skill from the top confirmed finding.")
    skills.add_argument("--list-skills", action="store_true",
                        help="List the available skills and exit.")
    skills.add_argument("--verify-findings", dest="verify_findings", action="store_true",
                        default=True,
                        help="Re-issue confirmed findings before reporting and downgrade any that fail to reproduce (default: on).")
    skills.add_argument("--no-verify-findings", dest="verify_findings", action="store_false",
                        help="Disable reproduce-before-report verification.")
    skills.add_argument("--no-learning", dest="learning", action="store_false", default=True,
                        help="Disable the learning engine (cross-engagement outcome memory).")
    skills.add_argument("--no-research", dest="research", action="store_false", default=True,
                        help="Disable the research engine (CVE lookups + technique research).")
    p.add_argument("--version", action="version", version="zeroday")
    return p


def _print_web_results(result: dict) -> None:
    from .ui import bold, scorecard, sev
    findings = result["findings"]
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    print(f"\n{bold('Findings detail')} — "
          f"{len(findings)} total, each with captured evidence")
    for f in findings:
        print(f"\n[{sev(f.severity.upper(), f.severity)}] {_clean(f.title)}")
        print(f"  {_clean(f.endpoint)}  ({_clean(f.confidence)})")

    # Decision transparency: bug-class coverage, research actions, chains.
    info = result.get("info") or {}
    matrix = ((info.get("coverage") or {}).get("bug_classes") or {})
    summary = matrix.get("_summary") or {}
    if summary:
        print(f"\n=== Bug classes: {summary.get('tested', 0)}/{summary.get('classes', 0)} "
              f"fully tested ({summary.get('pct', 0)}%) — "
              f"{summary.get('unknown', 0)} partial/unknown (never assumed safe) ===")
    chains = [f for f in findings if "chain-composition" in (f.tags or [])]
    if chains:
        print(f"=== Chains composed: {len(chains)} multi-bug attack path(s) ===")
        for c in chains:
            print(f"  🔗 [{sev(c.severity.upper(), c.severity)}] "
                  f"{_clean(c.title.split('—')[0].strip())} ({_clean(c.confidence)})")
    research = (info.get("research") or {}).get("notes") or []
    if research:
        triggers = sorted({_clean(n.get("trigger", "?")) for n in research})
        print(f"=== Research: {len(research)} lookup(s) "
              f"({', '.join(triggers)}) ===")
    print("\n" + scorecard(result))


def _run_ai(args) -> int:
    print(f"[*] AI-agent / frontier-model target: {args.target}")
    print("[*] Authorized targets only. Every probe records its prompt/response.")
    attack = AIAgentAttack(
        args.target,
        api_key=args.ai_api_key,
        model=args.ai_model,
        known_system_prompt=args.ai_system_prompt,
        timeout=args.timeout,
    )
    result = attack.run()
    findings = result["findings"]
    info = {
        "tech": ["AI agent / LLM endpoint"],
        "headers": {},
        "tls": None,
        "waf": [],
        "endpoints": [f"{args.target}/chat/completions"],
        "surface": [],
        "toolchain": {},
        "reasoning": {
            "analysis": (
                f"AI-agent attack against {args.target}: {len(findings)} vulnerability "
                "class(es) demonstrated across " + ", ".join(result["info"]["llm_categories_covered"]) + "."
            ),
            "hypotheses": [], "plan": [], "owasp_gaps": [],
        },
    }
    info.update(result["info"])
    os.makedirs(args.out, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    base = os.path.join(args.out, f"ai-zeroday-{stamp}")
    paths = {}
    with open(base + ".json", "w", encoding="utf-8") as f:
        f.write(to_json(findings, info, args.target))
    paths["json"] = base + ".json"
    with open(base + ".md", "w", encoding="utf-8") as f:
        f.write(to_markdown(findings, info, args.target))
    paths["markdown"] = base + ".md"
    with open(base + ".html", "w", encoding="utf-8") as f:
        f.write(to_html(findings, info, args.target))
    paths["html"] = base + ".html"

    print(f"\n=== AI-agent attack results: {len(findings)} finding(s) ===")
    for f in findings:
        print(f"\n[{f.severity.upper()}] {f.title}  ({f.confidence})")
        print(f"  {', '.join(f.tags)}")
    print("\n=== Reports ===")
    for kind, path in paths.items():
        print(f"  {kind}: {path}")
    return 0


def _run_audit(args) -> int:
    """White-box mode: audit a source tree (SAST) and report."""
    from .sast import audit_source, run_semgrep, summarize
    path = args.source
    if not os.path.isdir(path):
        build_parser().error(f"--source: no such directory: {path}")
    print(f"[*] SAST: auditing source tree {path}")
    findings = audit_source(path)
    sg = run_semgrep(path)
    if sg:
        findings += sg
        print(f"[*] semgrep added {len(sg)} finding(s)")
    summary = summarize(findings)
    print(f"\n=== SAST results: {len(findings)} finding(s) ===")
    for sev in ("critical", "high", "medium", "low", "info"):
        if summary.get(sev):
            print(f"  {SEV_EMOJI[sev]} {sev}: {summary[sev]}")
    for f in findings[:25]:
        print(f"\n[{f['severity'].upper()}] {f['title']}")
        print(f"  {f['file']}:{f['line']}  ({f.get('cwe', '')})")
        print(f"  {f['evidence']}")
    if len(findings) > 25:
        print(f"\n  ... and {len(findings) - 25} more (see JSON report)")
    os.makedirs(args.out, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out = os.path.join(args.out, f"sast-{stamp}.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump({"source": os.path.abspath(path), "summary": summary,
                   "findings": findings}, fh, indent=2)
    print(f"\n=== Report ===\n  json: {out}")
    return 0


def _run_agent_chat(argv: list[str]) -> int:
    """`zeroday agent-chat` — TUI by default, one-shot with --message."""
    target = None
    source = None
    session_id = "default"
    message = None
    approval_mode = None   # None = session/env/autonomous
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--source" and i + 1 < len(argv):
            source, i = argv[i + 1], i + 2
        elif a.startswith("--source="):
            source, i = a.split("=", 1)[1], i + 1
        elif a == "--session" and i + 1 < len(argv):
            session_id, i = argv[i + 1], i + 2
        elif a.startswith("--session="):
            session_id, i = a.split("=", 1)[1], i + 1
        elif a == "--message" and i + 1 < len(argv):
            message, i = argv[i + 1], i + 2
        elif a.startswith("--message="):
            message, i = a.split("=", 1)[1], i + 1
        elif a == "--no-approval":
            approval_mode, i = "autonomous", i + 1  # legacy alias
        elif a == "--yolo":
            approval_mode, i = "autonomous", i + 1
        elif a == "--approval-mode" and i + 1 < len(argv):
            approval_mode, i = argv[i + 1], i + 2
        elif a.startswith("--approval-mode="):
            approval_mode, i = a.split("=", 1)[1], i + 1
        elif a in ("-h", "--help"):
            print("usage: zeroday agent-chat [target] [--source DIR] "
                  "[--session ID] [--approval-mode "
                  "autonomous|smart|manual] [--yolo] [--no-approval] "
                  "[--message \"...\"]")
            return 0
        elif not a.startswith("-") and target is None:
            target, i = a, i + 1
        else:
            print(f"error: unknown agent-chat argument {a!r}",
                  file=sys.stderr)
            return 2
    if approval_mode is not None:
        from .agent_chat import normalize_approval_mode
        if normalize_approval_mode(approval_mode) is None:
            print(f"error: --approval-mode must be "
                  f"autonomous|smart|manual, got {approval_mode!r}",
                  file=sys.stderr)
            return 2
        approval_mode = normalize_approval_mode(approval_mode)
    if target and "://" not in target:
        target = "http://" + target
    from .config import apply_llm_config, load_config
    apply_llm_config(load_config())
    if message is None:
        from .agent_chat import AgentChat
        from .llm import LLM, configured_router
        from .tui import Deck
        llm = LLM(timeout=60.0)
        router = configured_router(llm, timeout=60.0)
        brain = router if len(router.engines) > 1 else llm
        ctl = AgentChat(llm=brain, target=target, source_root=source,
                        session_id=session_id,
                        approval_mode=approval_mode,
                        out_dir="./reports/deck")
        Deck(target=target, source_root=source, agent_chat=ctl,
             session_id=session_id).run()
        return 0
    from .agent_chat import AgentChat
    from .llm import LLM, configured_router
    llm = LLM(timeout=60.0)
    router = configured_router(llm, timeout=60.0)
    brain = router if len(router.engines) > 1 else llm
    ctl = AgentChat(llm=brain, target=target, source_root=source,
                    session_id=session_id,
                    approval_mode=approval_mode)
    from .livefeed import print_event
    result = ctl.handle(message, on_event=print_event)
    print(_clean(result.text))
    if result.needs_approval and sys.stdin.isatty():
        try:
            answer = input("Choice [1-5/y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = ""
        result = ctl.handle(
            answer if answer in ("1", "2", "3", "4", "5")
            else "yes" if answer in ("y", "yes") else "no",
            on_event=print_event)
        print(_clean(result.text))
    return 0 if result.ok else 1



def _run_replay(argv: list[str]) -> int:
    """`zeroday replay <finding-id> [--report PATH] [--target BASE] [--yes]`

    Re-sends the stored payload request (scope-gated; non-loopback needs
    approval) and verdicts still-reproducible / fixed / changed.
    Exit: 0 still-reproducible, 1 fixed, 2 changed/error/usage.
    """
    import argparse as _ap
    from .livefeed import print_event
    from .replay import is_loopback_url, replay_from_report
    ap = _ap.ArgumentParser(prog="zeroday replay")
    ap.add_argument("finding_id",
                    help="stable ZD- id, numeric id, or 1-based position")
    ap.add_argument("--report", metavar="PATH",
                    help="report JSON (default: newest zeroday-*.json nearby)")
    ap.add_argument("--target", metavar="BASE",
                    help="rebase onto another origin (patched/staging); "
                         "scope is built from this origin")
    ap.add_argument("--yes", action="store_true",
                    help="approve replay against a non-loopback target "
                         "(only for targets you are authorized to test)")
    args = ap.parse_args(argv)
    approved = bool(args.yes)
    if not approved and sys.stdin.isatty():
        # Peek at the destination to decide whether to prompt: loopback
        # replays (the demo) never prompt.
        try:
            from .replay import find_latest_report, load_report, resolve_finding
            path = args.report or find_latest_report()
            data = load_report(path) if path else {}
            finding, _ = resolve_finding(data.get("findings") or [],
                                         args.finding_id)
            url = (args.target or (finding.evidence.url if finding else ""))
            if url and not is_loopback_url(url):
                answer = input(
                    f"Replay finding {args.finding_id} against non-loopback "
                    f"{url}? Only if authorized. [y/N] ").strip().lower()
                approved = answer in ("y", "yes")
                if not approved:
                    print("[!] replay not approved — nothing sent")
                    return 2
        except Exception:
            pass  # replay_from_report below reports the real error
    try:
        result, path = replay_from_report(
            args.finding_id, args.report, target_base=args.target,
            approved=approved, on_event=print_event)
    except (FileNotFoundError, LookupError, ValueError, OSError) as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    print(f"[*] report: {path}")
    print(_clean(result.render()))
    return {"still-reproducible": 0, "fixed": 1}.get(result.verdict, 2)


def _run_retest(argv: list[str]) -> int:
    """`zeroday retest <report.json> [--target ORIGIN] [--yes] [--out DIR]`

    Replays ALL confirmed findings in the report (replay engine, scope-
    gated; non-loopback needs approval), verdicts still-vulnerable /
    fixed / changed / error, persists the confirmed->fixed->regressed
    lifecycle, writes retest JSON+Markdown reports.
    Exit: 0 all fixed/none, 1 still-vulnerable/regressed,
    2 changed/error/usage.
    """
    import argparse as _ap
    from .livefeed import print_event
    from .replay import find_latest_report, is_loopback_url, load_report
    ap = _ap.ArgumentParser(prog="zeroday retest")
    ap.add_argument("report", nargs="?",
                    help="hunt report JSON (default: newest nearby)")
    ap.add_argument("--target", metavar="ORIGIN",
                    help="rebase onto another origin (patched/staging); "
                         "scope is built from this origin, never widened")
    ap.add_argument("--yes", action="store_true",
                    help="approve retest against a non-loopback target "
                         "(only for targets you are authorized to test)")
    ap.add_argument("--out", "-o", default="./reports/retest",
                    help="output directory for retest reports")
    ap.add_argument("--state", metavar="PATH",
                    help="lifecycle state file (default "
                         "~/.zeroday/retest/state.json)")
    ap.add_argument("--json", action="store_true",
                    help="print the retest report as JSON")
    args = ap.parse_args(argv)
    path = args.report or find_latest_report()
    if not path:
        print("[!] no report found — run a hunt first or pass a report "
              "JSON path", file=sys.stderr)
        return 2
    approved = bool(args.yes)
    if not approved and sys.stdin.isatty():
        try:
            data = load_report(path)
            url = args.target or data.get("target") or ""
            if url and not is_loopback_url(url):
                answer = input(
                    f"Retest all confirmed findings in {path} against "
                    f"non-loopback {url}? Only if authorized. [y/N] "
                ).strip().lower()
                approved = answer in ("y", "yes")
                if not approved:
                    print("[!] retest not approved — nothing sent")
                    return 2
        except Exception:
            pass  # run_retest below reports the real error
    from .retest import run_retest
    try:
        report = run_retest(path, target_base=args.target,
                            approved=approved, out_dir=args.out,
                            state_path=args.state,
                            on_event=None if args.json else print_event)
    except (FileNotFoundError, LookupError, ValueError, OSError) as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    if args.json:
        payload = report.as_dict()
        payload["paths"] = report.paths
        print(json.dumps(payload, indent=2))
    else:
        print(_clean(report.render()))
    return report.exit_code


def _run_export(argv: list[str]) -> int:
    """`zeroday export <report.json> --format jira|github|csv [--out DIR]`

    One issue-ready file per CONFIRMED finding plus an index; leads and
    hardening observations are withheld (not vulnerabilities). Secrets
    are redacted. Sends nothing anywhere — files only."""
    import argparse as _ap
    from .exports import FORMATS, export_report
    from .replay import find_latest_report
    ap = _ap.ArgumentParser(prog="zeroday export")
    ap.add_argument("report", nargs="?",
                    help="hunt report JSON (default: newest nearby)")
    ap.add_argument("--format", required=True, choices=FORMATS,
                    help="jira | github | csv")
    ap.add_argument("--out", "-o", metavar="DIR",
                    help="output directory (default "
                         "exports/<report-stem>-<format>)")
    args = ap.parse_args(argv)
    path = args.report or find_latest_report()
    if not path:
        print("[!] no report found — run a hunt first or pass a report "
              "JSON path", file=sys.stderr)
        return 2
    try:
        result = export_report(path, args.format, out_dir=args.out)
    except (OSError, ValueError) as e:
        print(f"[!] export: {e}", file=sys.stderr)
        return 2
    print(f"[+] exported {result['exported']} confirmed finding(s) "
          f"as {result['format']} issues in {result['out_dir']} "
          f"({result['withheld']['leads']} lead(s) + "
          f"{result['withheld']['hardening']} hardening withheld — "
          "not vulnerabilities; secrets redacted)")
    for written in result["files"]:
        print(f"    {written}")
    return 0


def _run_oast(argv: list[str]) -> int:
    """`zeroday oast status|serve [--port N]` — the OAST canary listener."""
    cmd = argv[0] if argv else "status"
    if cmd in ("-h", "--help", "help"):
        print("usage: zeroday oast status|serve [--port N]")
        return 0
    if cmd == "status":
        from .oast import status_text
        print(status_text())
        return 0
    if cmd == "serve":
        import argparse as _ap
        from .oast import OastServer
        ap = _ap.ArgumentParser(prog="zeroday oast serve")
        ap.add_argument("--port", type=int, default=None,
                        help="loopback port (default: ZERODAY_OAST_PORT or ephemeral)")
        args = ap.parse_args(argv[1:])
        server = OastServer(
            port=args.port,
            on_callback=lambda cb: print(
                f"🪤 canary callback received — {cb.label or 'probe'} "
                f"from {cb.source} at {cb.timestamp} (token matched)",
                flush=True)).start()
        print(f"[*] OAST canary listening on 127.0.0.1:{server.port} "
              f"· base {server.base_url}")
        print("    blind SSRF/XXE confirm only on a token-matched callback; "
              "Ctrl+C stops.")
        if server.external_base_url:
            print(f"    external base: {server.external_base_url} "
                  "(must route back to this listener)")
        try:
            import time as _t
            while True:
                _t.sleep(3600)
        except KeyboardInterrupt:
            print("\n[*] canary stopped")
        finally:
            server.stop()
        return 0
    print("usage: zeroday oast status|serve [--port N]")
    return 2


def _confirm_dangerous(detail: str, yes: bool) -> bool:
    """Approval gate for destructive/live-traffic CLI actions (planner
    kill, proxy-rule add/remove), mirroring the replay/repeater pattern:
    ``--yes`` approves, an interactive terminal is prompted, and a
    non-interactive caller without ``--yes`` is refused — never a
    silent destructive default."""
    if yes:
        return True
    if sys.stdin.isatty():
        try:
            answer = input(f"{detail} [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer in ("y", "yes"):
            return True
    print("[!] not approved — nothing changed (pass --yes to approve)",
          file=sys.stderr)
    return False


# --------------------------------------------------------------------- #
# Planner steer/kill surface (zeroday.planner.TodoStore)
# --------------------------------------------------------------------- #

def _planner_hunt_ids(store) -> list[str]:
    """Hunt ids present in the planner store, most recently updated
    first. TodoStore is per-hunt by design and exposes no hunt index,
    so discovery is one read-only query over its own DB file."""
    import sqlite3
    from urllib.request import pathname2url
    # pathname2url: a DB path containing '?'/'#'/spaces must not break
    # (or redirect) the read-only URI.
    conn = sqlite3.connect(
        f"file:{pathname2url(str(store.path))}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT hunt_id FROM planner_intents GROUP BY hunt_id"
            " ORDER BY MAX(updated_at) DESC").fetchall()
    finally:
        conn.close()
    return [r[0] for r in rows]


def _intent_dict(intent) -> dict:
    return {**intent.as_dict(), "hunt_id": intent.hunt_id,
            "host": intent.host}


def _intent_line(intent) -> str:
    bits = [f"#{intent.id} [{intent.state}] {intent.kind}",
            intent.endpoint, f"prio={intent.priority}"]
    if intent.title:
        bits.append(f"— {intent.title}")
    bits.append(f"(hunt {intent.hunt_id}, attempts "
                f"{intent.attempts}/{intent.max_attempts}"
                + (", mutating" if intent.mutation else "") + ")")
    if intent.steer_note:
        bits.append(f"note: {intent.steer_note}")
    if intent.block_reason:
        bits.append(f"blocked: {intent.block_reason}")
    return _clean(" ".join(bits))


def _run_planner(argv: list[str]) -> int:
    """`zeroday planner list|steer|kill|pause|resume` — operator
    steering over the persistent planner TodoStore
    (~/.zeroday/planner.db or ZERODAY_PLANNER_DB). Sends no traffic and
    cannot widen scope: it only reprioritizes/annotates/cancels queued
    intents, which dispatch through the usual scope-gated paths.
    `kill` is terminal, so it is approval-gated (--yes or prompt)."""
    import argparse as _ap
    from .planner import STATES, TodoStore
    ap = _ap.ArgumentParser(prog="zeroday planner")
    sub = ap.add_subparsers(dest="cmd", required=True)
    common = _ap.ArgumentParser(add_help=False)
    common.add_argument("--planner-db", metavar="PATH",
                        help="planner SQLite path (default "
                             "~/.zeroday/planner.db or "
                             "ZERODAY_PLANNER_DB)")
    common.add_argument("--json", action="store_true")
    lst = sub.add_parser("list", parents=[common],
                         help="list intents (all hunts by default)")
    lst.add_argument("--hunt", metavar="ID",
                     help="only this hunt id (default: every hunt)")
    lst.add_argument("--state", choices=STATES)
    lst.add_argument("--kind", metavar="KIND")
    lst.add_argument("--limit", type=int, default=100)
    steer = sub.add_parser("steer", parents=[common],
                           help="reprioritize / annotate / retarget "
                                "an open intent")
    steer.add_argument("intent_id", type=int)
    steer.add_argument("--priority", type=int, metavar="N",
                       help="new priority 0..100 (higher runs first)")
    steer.add_argument("--note", metavar="TEXT")
    steer.add_argument("--endpoint", metavar="PATH",
                       help="retarget to this endpoint path (path only; "
                            "query values never persist)")
    steer.add_argument("note_words", nargs="*",
                       help="steer note as bare words (alternative to "
                            "--note)")
    for verb, helptext in (
            ("kill", "cancel an intent (terminal; approval-gated)"),
            ("pause", "pause a pending/running intent"),
            ("resume", "resume a paused/blocked intent")):
        p = sub.add_parser(verb, parents=[common], help=helptext)
        p.add_argument("intent_id", type=int)
        if verb == "kill":
            p.add_argument("--reason", metavar="TEXT",
                           default="cancelled by operator")
            p.add_argument("--yes", action="store_true",
                           help="approve the kill without prompting")
    # parse_known_args: argparse cannot intermix a nargs="*" positional
    # with optionals, so `steer 1 --priority 90 focus here` would die
    # with "unrecognized arguments". Leftover bare words are the steer
    # note (either order); leftover flags are still a usage error.
    args, extras = ap.parse_known_args(argv)
    if extras:
        if args.cmd != "steer" or any(e.startswith("-") for e in extras):
            ap.error(f"unrecognized arguments: {' '.join(extras)}")
        args.note_words = [*args.note_words, *extras]
    store = TodoStore(args.planner_db)
    try:
        if args.cmd == "list":
            hunts = [args.hunt] if args.hunt else _planner_hunt_ids(store)
            rows = []
            for hunt in hunts:
                rows += store.list_intents(hunt, state=args.state,
                                           kind=args.kind)
            # Global priority order: with several hunts, truncating
            # hunt-by-hunt would hide a high-priority intent behind a
            # recently-touched hunt's low-priority rows.
            rows.sort(key=lambda i: (-i.priority, i.id))
            rows = rows[:max(1, args.limit)]
            if args.json:
                print(json.dumps(
                    {"planner_db": str(store.path),
                     "hunts": hunts,
                     "intents": [_intent_dict(i) for i in rows]},
                    indent=2))
            elif not rows:
                print("No planner intents"
                      + (f" for hunt {args.hunt}" if args.hunt else "")
                      + f" in {store.path}. Intents appear when a hunt "
                        "confirms findings (SQLi→schema, auth→"
                        "identity-diff, new endpoint→frontier).")
            else:
                for intent in rows:
                    print(_intent_line(intent))
                print(f"({len(rows)} intent(s); steer/kill/pause/resume "
                      "by #id)")
            return 0
        before = store.get(args.intent_id)
        if before is None:
            print(f"[!] no planner intent #{args.intent_id} in "
                  f"{store.path}", file=sys.stderr)
            return 2
        if args.cmd == "steer":
            note = args.note or (" ".join(args.note_words) or None)
            if args.priority is not None and \
                    not 0 <= args.priority <= 100:
                print("[!] --priority must be 0..100", file=sys.stderr)
                return 2
            if args.priority is None and note is None and \
                    not args.endpoint:
                print("usage: zeroday planner steer <id> "
                      "[--priority N] [--note TEXT] [--endpoint PATH]",
                      file=sys.stderr)
                return 2
            intent = store.steer(args.intent_id,
                                 priority=args.priority, note=note,
                                 endpoint=args.endpoint)
            verb = "steered"
        elif args.cmd == "kill":
            if not _confirm_dangerous(
                    f"Kill planner intent #{before.id} "
                    f"[{before.state}] {before.kind} "
                    f"{before.endpoint} (hunt {before.hunt_id})? "
                    "This is terminal.", args.yes):
                return 2
            intent = store.cancel(args.intent_id, reason=args.reason)
            verb = "killed"
        elif args.cmd == "pause":
            intent, verb = store.pause(args.intent_id), "paused"
        else:  # resume
            intent, verb = store.resume(args.intent_id), "resumed"
        if intent is None:
            print(f"[!] intent #{before.id} is [{before.state}] — "
                  f"{args.cmd} does not apply (terminal intents cannot "
                  "be steered/killed; pause needs pending/running; "
                  "resume needs paused/blocked)", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(_intent_dict(intent), indent=2))
        else:
            print(f"[+] {verb} {_intent_line(intent)}")
        return 0
    finally:
        store.close()


# --------------------------------------------------------------------- #
# Proxy live intercept rules + evidence verification
# (zeroday.proxy rules file, zeroday.traffic evidence blobs)
# --------------------------------------------------------------------- #

def _proxy_rules_path(explicit: str | None = None):
    """Shared live-rules file: a running `zeroday proxy` watches it
    (mtime reload, last-good set kept on a bad edit) and
    `zeroday proxy rules add|remove` edits it. Distinct from the argv
    intercept rules (~/.zeroday/intercept_rules.json). Keep in sync
    with agent_chat._proxy_rules_path."""
    from pathlib import Path
    env = os.environ.get("ZERODAY_PROXY_RULES")
    return Path(explicit or env
                or Path.home() / ".zeroday" / "proxy_rules.json"
                ).expanduser()


# parse_intercept_rule(s) is fail-closed but not exception-uniform:
# malformed shapes ({"priority": {...}}, {"drop_headers": "x"}, ...)
# raise TypeError/AttributeError as well as ValueError. Every rules
# load/validate/write site catches all of them — a bad file or rule
# must be a clean refusal, never a traceback.
_RULE_ERRORS = (OSError, ValueError, TypeError, AttributeError)


def _load_proxy_rules(path) -> list[dict]:
    """Validated rules from the shared file ([] if absent). An invalid
    file raises — fail-closed, never silently treated as no rules."""
    from .proxy import load_intercept_rules_file
    if not path.exists():
        return []
    return [r.as_dict() for r in load_intercept_rules_file(path)]


def _write_proxy_rules(path, rules: list[dict]) -> list[dict]:
    """Validate the whole set, then atomically replace the file
    (0600 — rules can carry header values). Returns normalized rules."""
    from .proxy import parse_intercept_rules
    normalized = [r.as_dict()
                  for r in parse_intercept_rules({"rules": rules})]
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps({"rules": normalized}, indent=2) + "\n",
                   encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(path)
    return normalized


def _proxy_rule_line(rule: dict) -> str:
    match = rule.get("match") or {}
    bits = [f"{rule.get('id')} [{rule.get('action', 'forward')}]"]
    for key in ("host", "path", "scheme"):
        if match.get(key):
            bits.append(f"{key}={match[key]}")
    if match.get("methods"):
        bits.append("methods=" + ",".join(match["methods"]))
    if match.get("headers"):
        bits.append("headers=" + ",".join(match["headers"]))
    for key in ("priority", "delay_ms", "response_delay_ms",
                "drop_status"):
        if rule.get(key):
            bits.append(f"{key}={rule[key]}")
    if rule.get("modify_request"):
        bits.append("modify_request")
    if rule.get("modify_response"):
        bits.append("modify_response")
    if not rule.get("enabled", True):
        bits.append("(disabled)")
    return _clean(" ".join(bits))


def _run_proxy_rules(argv: list[str]) -> int:
    """`zeroday proxy rules list|add|remove` — edit the live intercept
    rules file a running proxy watches. Rules only ever apply after
    the proxy's scope gate and cannot rewrite host/URL. Add/remove
    change live traffic handling, so they are approval-gated."""
    import argparse as _ap
    from .proxy import parse_intercept_rule
    ap = _ap.ArgumentParser(prog="zeroday proxy rules")
    sub = ap.add_subparsers(dest="cmd", required=True)
    common = _ap.ArgumentParser(add_help=False)
    common.add_argument("--rules", metavar="FILE",
                        help="rules file (default "
                             "~/.zeroday/proxy_rules.json or "
                             "ZERODAY_PROXY_RULES)")
    common.add_argument("--json", action="store_true")
    sub.add_parser("list", parents=[common], help="list live rules")
    add = sub.add_parser(
        "add", parents=[common],
        help="add one rule (JSON object, or flags); approval-gated")
    add.add_argument("rule_json", nargs="?",
                     help='full rule as JSON, e.g. \'{"id":"block-admin",'
                          '"match":{"path":"/admin/*"},"action":"drop",'
                          '"drop_status":403}\'')
    add.add_argument("--id", metavar="ID")
    add.add_argument("--action", choices=("forward", "drop", "modify"))
    add.add_argument("--host", metavar="GLOB")
    add.add_argument("--path", metavar="GLOB_OR_PREFIX")
    add.add_argument("--method", action="append", default=[],
                     metavar="VERB", help="match method (repeatable)")
    add.add_argument("--match-header", action="append", default=[],
                     metavar="'Name: regex'",
                     help="match request header (repeatable; empty "
                          "regex = presence)")
    add.add_argument("--priority", type=int)
    add.add_argument("--delay-ms", type=int)
    add.add_argument("--response-delay-ms", type=int)
    add.add_argument("--drop-status", type=int)
    add.add_argument("--drop-body", metavar="TEXT")
    add.add_argument("--set-request-header", action="append", default=[],
                     metavar="'Name: value'")
    add.add_argument("--set-response-header", action="append",
                     default=[], metavar="'Name: value'")
    add.add_argument("--response-status", type=int)
    add.add_argument("--disabled", action="store_true")
    add.add_argument("--yes", action="store_true",
                     help="approve without prompting")
    rem = sub.add_parser("remove", parents=[common],
                         help="remove a rule by id; approval-gated")
    rem.add_argument("rule_id")
    rem.add_argument("--yes", action="store_true",
                     help="approve without prompting")
    args = ap.parse_args(argv)
    path = _proxy_rules_path(args.rules)
    try:
        rules = _load_proxy_rules(path)
    except _RULE_ERRORS as e:
        print(f"[!] proxy rules file {path} is invalid ({e}) — "
              "refusing to touch it (fix or delete it first)",
              file=sys.stderr)
        return 2
    if args.cmd == "list":
        if args.json:
            print(json.dumps({"path": str(path), "rules": rules},
                             indent=2))
        elif not rules:
            print(f"No proxy intercept rules in {path}. Add one: "
                  "zeroday proxy rules add --id block-admin "
                  "--path '/admin/*' --action drop --drop-status 403")
        else:
            for rule in rules:
                print(_proxy_rule_line(rule))
            print(f"({len(rules)} rule(s) in {path}; a running "
                  "`zeroday proxy` reloads this file live)")
        return 0
    if args.cmd == "remove":
        if not any(r.get("id") == args.rule_id for r in rules):
            print(f"[!] no proxy rule {args.rule_id!r} in {path}",
                  file=sys.stderr)
            return 1
        if not _confirm_dangerous(
                f"Remove live proxy rule {args.rule_id!r} from {path}?",
                args.yes):
            return 2
        try:
            kept = _write_proxy_rules(
                path, [r for r in rules if r.get("id") != args.rule_id])
        except _RULE_ERRORS as e:
            print(f"[!] proxy rules: {e}", file=sys.stderr)
            return 2
        print(f"[-] removed proxy rule {args.rule_id!r} "
              f"({len(kept)} left in {path})")
        return 0
    # add: JSON object and/or flags (flags win on the fields they set).
    data: dict = {}
    if args.rule_json:
        try:
            data = json.loads(args.rule_json)
        except ValueError as e:
            print(f"[!] rule JSON is invalid: {e}", file=sys.stderr)
            return 2
        if not isinstance(data, dict):
            print("[!] rule JSON must be an object", file=sys.stderr)
            return 2
    # Nested shapes are validated before merging flags into them:
    # {"match": "x"} / {"match": {"headers": []}} must be a clean
    # refusal, not a dict()/indexing crash (the parser would reject
    # them too, but only if flag-merging lets it reach the parser).
    for key in ("match", "modify_request", "modify_response"):
        if data.get(key) is not None and \
                not isinstance(data[key], dict):
            print(f"[!] invalid proxy rule: {key} must be an object",
                  file=sys.stderr)
            return 2
    match = dict(data.get("match") or {})
    if match.get("headers") is not None and \
            not isinstance(match["headers"], dict):
        print("[!] invalid proxy rule: match.headers must be an object",
              file=sys.stderr)
        return 2
    if args.host:
        match["host"] = args.host
    if args.path:
        match["path"] = args.path
    if args.method:
        match["methods"] = [m.upper() for m in args.method]
    for raw in args.match_header:
        name, _, pattern = raw.partition(":")
        match.setdefault("headers", {})[name.strip()] = pattern.strip()
    if match:
        data["match"] = match
    for key, value in (("id", args.id), ("action", args.action),
                       ("priority", args.priority),
                       ("delay_ms", args.delay_ms),
                       ("response_delay_ms", args.response_delay_ms),
                       ("drop_status", args.drop_status),
                       ("drop_body", args.drop_body)):
        if value is not None:
            data[key] = value
    if args.disabled:
        data["enabled"] = False
    for flag, key in ((args.set_request_header, "modify_request"),
                      (args.set_response_header, "modify_response")):
        if flag:
            headers = {}
            for raw in flag:
                name, sep, value = raw.partition(":")
                if not sep:
                    print(f"[!] header needs 'Name: value', got {raw!r}",
                          file=sys.stderr)
                    return 2
                headers[name.strip()] = value.strip()
            modify = dict(data.get(key) or {})
            if modify.get("headers") is not None and \
                    not isinstance(modify["headers"], dict):
                print(f"[!] invalid proxy rule: {key}.headers must be "
                      "an object", file=sys.stderr)
                return 2
            modify["headers"] = {**(modify.get("headers") or {}),
                                 **headers}
            data[key] = modify
    if args.response_status is not None:
        modify = dict(data.get("modify_response") or {})
        modify["status"] = args.response_status
        data["modify_response"] = modify
        data.setdefault("action", "modify")
    if not data.get("id") and not data.get("name"):
        taken = {r.get("id") for r in rules}
        n = len(rules) + 1
        while f"rule-{n}" in taken:
            n += 1
        data["id"] = f"rule-{n}"
    try:
        parsed = parse_intercept_rule(data, len(rules)).as_dict()
    except _RULE_ERRORS as e:
        print(f"[!] invalid proxy rule: {e}", file=sys.stderr)
        return 2
    if any(r.get("id") == parsed["id"] for r in rules):
        print(f"[!] duplicate proxy rule id {parsed['id']!r} "
              "(remove it first)", file=sys.stderr)
        return 2
    if not _confirm_dangerous(
            f"Add live proxy rule {_proxy_rule_line(parsed)} to "
            f"{path}? It applies to in-scope proxied traffic only.",
            args.yes):
        return 2
    try:
        written = _write_proxy_rules(path, [*rules, parsed])
    except _RULE_ERRORS as e:
        print(f"[!] proxy rules: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"path": str(path), "rule": parsed,
                          "rules": written}, indent=2))
    else:
        print(f"[+] added proxy rule {_proxy_rule_line(parsed)} "
              f"({len(written)} rule(s) in {path}; a running proxy "
              "picks it up live)")
    return 0


def _run_proxy_verify(argv: list[str]) -> int:
    """`zeroday proxy verify [<sha256>|<blob-file>|<exchange-id>]` —
    offline evidence verification. A 64-hex hash checks that blob in
    the traffic blob store; a file path checks the file against its
    name (or --sha); an exchange number/TX-id checks that exchange
    against its blob; no selector verifies the whole store read-only
    (never heals/backfills). Exit: 0 ok, 1 verification failed,
    2 usage/not-found."""
    import argparse as _ap
    from pathlib import Path
    ap = _ap.ArgumentParser(prog="zeroday proxy verify")
    ap.add_argument("selector", nargs="?",
                    help="evidence sha256, blob file path, or exchange "
                         "number/TX-id (default: whole store)")
    ap.add_argument("--sha", metavar="SHA256",
                    help="expected hash for a blob file selector")
    ap.add_argument("--blob-dir", metavar="DIR",
                    help="evidence blob root (default: <traffic-db "
                         "dir>/blobs or ZERODAY_TRAFFIC_BLOB_DIR)")
    ap.add_argument("--json", action="store_true")
    _traffic_store_arg(ap)
    args = ap.parse_args(argv)
    from .traffic import (EvidenceBlobStore, TrafficStore,
                          default_traffic_path, verify_blob_file,
                          verify_evidence_offline)
    db_path = Path(args.traffic_db).expanduser() if args.traffic_db \
        else default_traffic_path()
    blob_root = Path(args.blob_dir).expanduser() if args.blob_dir \
        else Path(os.environ.get("ZERODAY_TRAFFIC_BLOB_DIR")
                  or db_path.parent / "blobs").expanduser()
    selector = (args.selector or "").strip()
    not_found = False
    if not selector:
        result = verify_evidence_offline(db_path, blob_root)
        label = f"evidence store {db_path}"
        not_found = not db_path.exists()
    elif re.fullmatch(r"[0-9a-fA-F]{64}", selector):
        result = EvidenceBlobStore(blob_root).verify(selector.lower())
        label = f"evidence blob {selector.lower()}"
        not_found = result.get("error") == "missing"
    elif Path(selector).expanduser().is_file():
        result = verify_blob_file(Path(selector).expanduser(), args.sha)
        label = f"blob file {selector}"
    else:
        label = f"exchange {selector}"
        if not db_path.exists():
            # Never create (or migrate/backfill) a store just to
            # verify it — verification is read-only.
            result = {"ok": False,
                      "errors": [f"traffic DB not found: {db_path}"]}
            not_found = True
        else:
            store = TrafficStore(db_path, blob_dir=blob_root,
                                 evidence=False)
            try:
                result = store.verify_evidence(selector)
            finally:
                store.close()
            not_found = bool(result.get("errors"))
    ok = bool(result.get("ok"))
    if args.json:
        print(json.dumps(result, indent=2, default=str))
    elif ok:
        extra = ""
        if "verified" in result:
            extra = (f" ({result['verified']}/{result['checked']} "
                     "exchange(s) verified"
                     + (f", {len(result.get('orphan_blobs') or [])} "
                        "orphan blob(s)" if result.get("orphan_blobs")
                        else "") + ")")
        elif result.get("size") is not None:
            extra = f" ({result['size']} bytes)"
        print(f"[+] {label}: OK — hash matches{extra}")
    else:
        detail = result.get("error") or "; ".join(
            f"{k}: {result[k]}" for k in
            ("missing", "tampered", "mismatched", "errors")
            if result.get(k))
        print(f"[!] {label}: FAILED — {detail or 'hash mismatch'} "
              "(tampered or missing evidence is reported, never healed)",
              file=sys.stderr)
    if ok:
        return 0
    return 2 if not_found else 1


def _traffic_store_arg(ap):
    ap.add_argument("--traffic-db", metavar="PATH",
                    help="traffic store SQLite path (default "
                         "~/.zeroday/traffic/traffic.db or "
                         "ZERODAY_TRAFFIC_DB)")


def _run_proxy(argv: list[str]) -> int:
    """`zeroday proxy --target URL [--port 8080] [--allow-host H ...]
    [--mitm] [--upstream-ca PEM]` — loopback recording proxy.

    Scope-gated forwarding, secrets redacted at capture. HTTPS is a
    CONNECT tunnel (metadata only) unless --mitm (local CA, upstream TLS
    always verified). Live intercept rules come from the shared rules
    file (default ~/.zeroday/proxy_rules.json, watched for edits;
    manage with `zeroday proxy rules list|add|remove`; --no-rules
    disables). `zeroday proxy verify <hash|file|exchange>` checks
    evidence blobs offline. Ctrl+C stops."""
    if argv and argv[0] == "rules":
        return _run_proxy_rules(argv[1:])
    if argv and argv[0] == "verify":
        return _run_proxy_verify(argv[1:])
    import argparse as _ap
    from .proxy import RecordingProxy, mitm_status
    ap = _ap.ArgumentParser(prog="zeroday proxy")
    ap.add_argument("--target", required=True, metavar="URL",
                    help="authorized target that defines the scope "
                         "(only in-scope requests are forwarded)")
    ap.add_argument("--port", type=int, default=8080,
                    help="loopback port (default 8080; 0 = ephemeral)")
    ap.add_argument("--allow-host", action="append", default=[],
                    metavar="HOST",
                    help="explicit extra in-scope host (repeatable; "
                         "operator-declared, never inferred)")
    ap.add_argument("--mitm", action="store_true",
                    help="decrypt HTTPS with a locally generated CA "
                         "(trust it in your browser first; upstream TLS "
                         "still verified). Default: CONNECT tunnel, "
                         "metadata only")
    ap.add_argument("--ca-dir", metavar="DIR",
                    help="MITM CA directory (default ~/.zeroday/proxy-ca)")
    ap.add_argument("--upstream-ca", metavar="PEM",
                    help="CA bundle to verify upstream TLS against "
                         "(lab PKI; verification is never disabled)")
    ap.add_argument("--rules", metavar="FILE",
                    help="live intercept rules JSON to watch (default "
                         "~/.zeroday/proxy_rules.json or "
                         "ZERODAY_PROXY_RULES; created empty if absent)")
    ap.add_argument("--no-rules", action="store_true",
                    help="do not load/watch any intercept rules file")
    _traffic_store_arg(ap)
    args = ap.parse_args(argv)
    target = _validate_target(args.target)
    rules_path = None
    if not args.no_rules:
        rules_path = _proxy_rules_path(args.rules)
        if not rules_path.exists():
            try:
                _write_proxy_rules(rules_path, [])
            except _RULE_ERRORS as e:
                print(f"[!] proxy rules: {e}", file=sys.stderr)
                return 2
    from .traffic import TrafficStore
    try:
        proxy = RecordingProxy(
            target, port=args.port, store=TrafficStore(args.traffic_db),
            allow_hosts=args.allow_host, mitm=args.mitm,
            ca_dir=args.ca_dir, upstream_ca=args.upstream_ca,
            intercept_rules_file=rules_path,
            on_event=lambda line: print(f"  {_clean(line)}", flush=True))
    except (*_RULE_ERRORS, RuntimeError) as e:
        print(f"[!] proxy: {e}", file=sys.stderr)
        return 2
    proxy.start()
    print(f"[*] recording proxy on {proxy.url} · scope {target}"
          + (f" + {args.allow_host}" if args.allow_host else ""))
    if rules_path is not None:
        print(f"    intercept rules: {len(proxy.list_intercept_rules())}"
              f" live from {rules_path} (edit via `zeroday proxy rules"
              " add|remove`; reloads live, in-scope traffic only)")
    print("    point your browser's HTTP/HTTPS proxy at it; out-of-scope "
          "requests get 403 (recorded, not forwarded).")
    if args.mitm:
        print(f"    MITM on — trust this CA in your browser: "
              f"{proxy.ca.ca_cert}")
        print("    upstream TLS is verified (never downgraded); HTTP/1.1 "
              "only; pinning/mTLS will fail honestly.")
    else:
        st = mitm_status(args.ca_dir)
        print("    HTTPS = CONNECT tunnel, metadata only (not decrypted). "
              + ("--mitm available (openssl found)." if st["mitm_available"]
                 else "--mitm unavailable: no openssl on PATH."))
    print("    secrets are redacted before storage. Ctrl+C stops; then: "
          "zeroday traffic · zeroday repeater <N>")
    try:
        import time as _t
        while True:
            _t.sleep(3600)
    except KeyboardInterrupt:
        print(f"\n[*] proxy stopped — {proxy.captured} captured, "
              f"{proxy.blocked} blocked out-of-scope")
    finally:
        proxy.stop()
        proxy.store.close()
    return 0


def _run_traffic(argv: list[str]) -> int:
    """`zeroday traffic [list|show N] [--limit N] [--host H] [--json]`"""
    import argparse as _ap
    from .traffic import TrafficStore, render_traffic
    ap = _ap.ArgumentParser(prog="zeroday traffic")
    ap.add_argument("cmd", nargs="?", default="list",
                    choices=["list", "show"])
    ap.add_argument("selector", nargs="?",
                    help="exchange number or TX-id (for show)")
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--host", metavar="HOST")
    ap.add_argument("--source", metavar="SRC",
                    help="proxy | har | repeater | browser")
    ap.add_argument("--json", action="store_true")
    _traffic_store_arg(ap)
    args = ap.parse_args(argv)
    store = TrafficStore(args.traffic_db)
    try:
        if args.cmd == "show":
            if not args.selector:
                print("usage: zeroday traffic show <N>", file=sys.stderr)
                return 2
            ex = store.get(args.selector)
            if ex is None:
                print(f"[!] no exchange {args.selector!r}", file=sys.stderr)
                return 2
            if args.json:
                print(json.dumps(ex.as_dict(), indent=2))
            else:
                print(_clean(ex.summary()))
                print(f"  request headers: {ex.request_headers}")
                if ex.request_body:
                    print(f"  request body: {ex.request_body[:500]}")
                print(f"  response headers: {ex.response_headers}")
                if ex.response_body:
                    print(f"  response body: {ex.response_body[:1000]}")
                if ex.note:
                    print(f"  note: {ex.note}")
            return 0
        rows = store.list(limit=args.limit, host=args.host,
                          source=args.source)
        if args.json:
            print(json.dumps([r.as_dict() for r in rows], indent=2))
        else:
            print(_clean(render_traffic(rows)))
        return 0
    finally:
        store.close()


def _run_har(argv: list[str]) -> int:
    """`zeroday har import file.har [--target URL]` /
    `zeroday har export [out.har] [--limit N] [--host H]`"""
    import argparse as _ap
    from .traffic import TrafficStore, export_har, import_har
    if not argv or argv[0] not in ("import", "export"):
        print("usage: zeroday har import <file.har> [--target URL] | "
              "zeroday har export [out.har]", file=sys.stderr)
        return 2
    cmd = argv[0]
    ap = _ap.ArgumentParser(prog=f"zeroday har {cmd}")
    ap.add_argument("path", nargs="?",
                    help="HAR file to import, or output file for export "
                         "(default: stdout)")
    ap.add_argument("--target", metavar="URL",
                    help="scope for imported exchanges (out-of-scope "
                         "entries are stored tagged, not fed to the graph)")
    ap.add_argument("--limit", type=int, default=1000)
    ap.add_argument("--host", metavar="HOST")
    ap.add_argument("--graph-db", metavar="PATH")
    _traffic_store_arg(ap)
    args = ap.parse_args(argv[1:])
    store = TrafficStore(args.traffic_db)
    try:
        if cmd == "import":
            if not args.path:
                print("usage: zeroday har import <file.har>",
                      file=sys.stderr)
                return 2
            try:
                with open(args.path, encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError) as e:
                print(f"[!] har import: {e}", file=sys.stderr)
                return 2
            try:
                result = import_har(
                    data, store,
                    target=_validate_target(args.target) if args.target
                    else None, graph_db=args.graph_db)
            except ValueError as e:
                print(f"[!] har import: {e}", file=sys.stderr)
                return 2
            print(f"[+] imported {result['imported']} exchange(s) "
                  f"({result['skipped']} skipped), "
                  f"{result['endpoints']} endpoint(s), "
                  f"{result['graph_fed']} fed to the dual graph; "
                  "secrets redacted on import, nothing was sent.")
            for row in result["surface"][:20]:
                print(f"    {row['method']} {row['path']}"
                      + (f" ?{','.join(row['params'])}"
                         if row["params"] else ""))
            return 0
        rows = list(reversed(store.list(limit=args.limit, host=args.host)))
        text = json.dumps(export_har(rows), indent=2)
        if args.path:
            with open(args.path, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
            print(f"[+] exported {len(rows)} exchange(s) to {args.path} "
                  "(secrets stay redacted)")
        else:
            print(text)
        return 0
    finally:
        store.close()


def _run_repeater(argv: list[str]) -> int:
    """`zeroday repeater <exchange-id|url> [--method M] [--header 'K: V']
    [--body TEXT] [--edit[=key=value]] [--target URL] [--yes]`

    Edit + resend one captured exchange, scope-gated, diffed vs original.
    Stored credentials are redacted and never resent; supply a fresh
    --header for an authenticated resend."""
    import argparse as _ap
    from .traffic import (TrafficStore, is_loopback_url, parse_request_text,
                          repeater, request_text)
    ap = _ap.ArgumentParser(prog="zeroday repeater")
    ap.add_argument("selector",
                    help="exchange number, TX-id, or a full URL")
    ap.add_argument("--method", metavar="M")
    ap.add_argument("--url", metavar="URL",
                    help="edited URL (must stay in scope)")
    ap.add_argument("--header", action="append", default=[],
                    metavar="'K: V'",
                    help="set a header (repeatable; 'K:' removes it)")
    ap.add_argument("--body", metavar="TEXT")
    ap.add_argument("--edit", nargs="?", const="editor", default=None,
                    metavar="key=value",
                    help="bare --edit opens $EDITOR on the raw request; "
                         "--edit method=POST / url=… / body=… / "
                         "header:Name=value edits inline (repeatable "
                         "via multiple flags is not supported — use "
                         "--method/--header/--body for several)")
    ap.add_argument("--target", metavar="URL",
                    help="declared scope (default: the original "
                         "exchange's origin)")
    ap.add_argument("--upstream-ca", metavar="PEM",
                    help="CA bundle for upstream TLS verification "
                         "(never disabled)")
    ap.add_argument("--yes", action="store_true",
                    help="approve resend to a non-loopback target "
                         "(only for targets you are authorized to test)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--timeout", type=float, default=15.0)
    _traffic_store_arg(ap)
    args = ap.parse_args(argv)
    headers: dict[str, str] = {}
    for raw in args.header:
        if ":" not in raw:
            print(f"[!] --header needs 'Name: value', got {raw!r}",
                  file=sys.stderr)
            return 2
        k, v = raw.split(":", 1)
        headers[k.strip()] = v.strip()
    method, url, body = args.method, args.url, args.body
    store = TrafficStore(args.traffic_db)
    try:
        if args.edit == "editor":
            ex = store.get(args.selector)
            if ex is None:
                print("[!] --edit needs a stored exchange number",
                      file=sys.stderr)
                return 2
            import subprocess
            import tempfile
            editor = os.environ.get("EDITOR") or os.environ.get("VISUAL") \
                or "vi"
            with tempfile.NamedTemporaryFile(
                    "w+", suffix=".http", delete=False,
                    encoding="utf-8") as fh:
                fh.write("# Edit the request, save, quit. Secrets were "
                         "redacted at capture —\n# add a fresh "
                         "Authorization/Cookie line if you need one.\n")
                fh.write(request_text(ex))
                tmp = fh.name
            try:
                subprocess.run([editor, tmp], check=False)
                with open(tmp, encoding="utf-8") as fh:
                    edited = parse_request_text(fh.read())
            except (OSError, ValueError) as e:
                print(f"[!] --edit: {e}", file=sys.stderr)
                return 2
            finally:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            method = method or edited["method"]
            url = url or edited["url"]
            body = body if body is not None else edited["body"]
            headers = {**edited["headers"], **headers}
        elif args.edit:
            if "=" not in args.edit:
                print("[!] --edit needs key=value or bare --edit (editor)",
                      file=sys.stderr)
                return 2
            key, value = args.edit.split("=", 1)
            key = key.strip().lower()
            if key == "method":
                method = value.strip()
            elif key == "url":
                url = value.strip()
            elif key == "body":
                body = value
            elif key.startswith("header:"):
                headers[key.split(":", 1)[1].strip()] = value.strip()
            else:
                print(f"[!] unknown --edit key {key!r} "
                      "(method|url|body|header:Name)", file=sys.stderr)
                return 2
        # Approval: prompt for non-loopback when interactive.
        approved = bool(args.yes)
        probe_url = url or (args.selector if args.selector.startswith(
            ("http://", "https://")) else None)
        if probe_url is None:
            ex = store.get(args.selector)
            probe_url = ex.url if ex else ""
        if not approved and probe_url and not is_loopback_url(probe_url) \
                and sys.stdin.isatty():
            answer = input(
                f"Resend edited request to non-loopback {probe_url}? "
                "Only if authorized. [y/N] ").strip().lower()
            approved = answer in ("y", "yes")
            if not approved:
                print("[!] repeater not approved — nothing sent")
                return 2
        result = repeater(
            store, args.selector, method=method, url=url, headers=headers,
            body=body,
            target=_validate_target(args.target) if args.target else None,
            approved=approved, timeout=args.timeout,
            upstream_ca=args.upstream_ca)
        if args.json:
            print(json.dumps(result.as_dict(), indent=2))
        else:
            print(_clean(result.render()))
        return 0 if result.ok else 2
    finally:
        store.close()


def _run_browser(argv: list[str]) -> int:
    """`zeroday browser <url> [--target URL] [--identity NAME]
    [--screenshot PATH|--no-screenshot] [--dom-xss] [--yes] [--json]`

    Scope-gated headless-Chromium browse: DOM/forms/links/JS-surface
    extraction into graph+traffic, screenshot artifact. Degrades honestly
    to verified-TLS HTTP extraction when Playwright/Chromium is missing
    (doctor reports it); approval required for non-loopback."""
    import argparse as _ap
    from .browser_tool import browse_url, browser_status
    if argv and argv[0] == "status":
        st = browser_status()
        print(f"browser: {'available' if st['available'] else 'UNAVAILABLE'}"
              f" — {st['reason']}")
        if st["bundled_chromium"]:
            print(f"  bundled chromium: {st['bundled_chromium']}")
        if st["system_browser"]:
            print(f"  system browser: {st['system_browser']}")
        if not st["available"]:
            print(f"  install: {st['install_hint']}")
            print("  until then: HTTP extraction fallback, JS surface "
                  "UNKNOWN (never safe), hunts continue")
        return 0
    ap = _ap.ArgumentParser(prog="zeroday browser")
    ap.add_argument("url", help="authorized URL to browse")
    ap.add_argument("--target", metavar="URL",
                    help="scope origin (default: the URL itself)")
    ap.add_argument("--allow-host", action="append", default=[],
                    metavar="HOST", help="explicit extra in-scope host")
    ap.add_argument("--identity", metavar="NAME",
                    help="authenticated session as this identity "
                         "(anon/userA/userB/admin; creds from env refs)")
    ap.add_argument("--screenshot", metavar="PATH",
                    help="screenshot artifact path (default "
                         "~/.zeroday/browser/<time>-<host>.png)")
    ap.add_argument("--no-screenshot", action="store_true")
    ap.add_argument("--dom-xss", action="store_true",
                    help="also run the DOM XSS execution-canary probe "
                         "over the extracted surface (needs a browser)")
    ap.add_argument("--upstream-ca", metavar="PEM",
                    help="CA bundle for TLS verification in HTTP "
                         "fallback (verification never disabled)")
    ap.add_argument("--yes", action="store_true",
                    help="approve browsing a non-loopback target "
                         "(only for targets you are authorized to test)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--graph-db", metavar="PATH")
    _traffic_store_arg(ap)
    args = ap.parse_args(argv)
    url = _validate_target(args.url)
    from .traffic import TrafficStore, is_loopback_url
    approved = bool(args.yes)
    if not approved and not is_loopback_url(url) and sys.stdin.isatty():
        answer = input(
            f"Browse non-loopback {url} in headless Chromium? "
            "Only if authorized. [y/N] ").strip().lower()
        approved = answer in ("y", "yes")
        if not approved:
            print("[!] browser not approved — nothing loaded")
            return 2
    store = TrafficStore(args.traffic_db)
    try:
        result = browse_url(
            url, target=_validate_target(args.target) if args.target
            else None, allow_hosts=args.allow_host,
            identity_name=args.identity, approved=approved,
            screenshot=args.screenshot, no_screenshot=args.no_screenshot,
            dom_xss=args.dom_xss, timeout=args.timeout,
            upstream_ca=args.upstream_ca, store=store,
            graph_db=args.graph_db)
    finally:
        store.close()
    if args.json:
        print(json.dumps({k: v for k, v in result.items() if k != "text"},
                         indent=2, default=str))
    else:
        print(_clean(result["text"]))
    return 0 if result["ok"] else 2


def _run_ingest(argv: list[str]) -> int:
    """`zeroday ingest <file> [--format auto|nmap|nuclei|httpx|ffuf]
    [--target URL] [--graph-db PATH] [--json]` — scanner output into
    the dual graph. Sends nothing; findings are leads only, never
    auto-confirmed; --target scopes which hosts are graphed."""
    import argparse as _ap
    from .ingest import FORMATS, ingest_file, render_ingest
    ap = _ap.ArgumentParser(prog="zeroday ingest")
    ap.add_argument("file", help="scanner output file (nmap XML / "
                    "nuclei JSONL / httpx JSONL / ffuf JSON)")
    ap.add_argument("--format", default="auto",
                    choices=["auto", *FORMATS],
                    help="input format (default: auto-detect)")
    ap.add_argument("--target", metavar="URL",
                    help="declared scope: only in-scope hosts are "
                         "graphed, the rest skipped+counted "
                         "(scope never widens)")
    ap.add_argument("--graph-db", metavar="PATH")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        summary = ingest_file(
            args.file, fmt=args.format, graph_db=args.graph_db,
            target=_validate_target(args.target) if args.target else None)
    except (OSError, ValueError) as e:
        print(f"[!] ingest: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(summary, indent=2, default=str))
    else:
        print(_clean(render_ingest(summary)))
    return 0


def _run_mcp(argv: list[str]) -> int:
    """`zeroday mcp [--graph-db PATH] [--traffic-db PATH]
    [--report PATH] [--out DIR]` — MCP server over stdio (JSON-RPC).
    Dangerous tools require approval=true + explicit scope target."""
    from .mcp_server import main as mcp_main
    return mcp_main(argv)


def _run_console(argv: list[str]) -> int:
    """`zeroday console [--port N] [--host 127.0.0.1]` — local web
    console (loopback bind enforced, token auth, approval+scope
    gated actions)."""
    from .console import main as console_main
    return console_main(argv)


def _run_identities(argv: list[str]) -> int:
    """`zeroday identities [--json]` — configured test identities.

    Names/roles/env-var-names only; credential values are never shown.
    """
    from .identities import identities_text, load_identities
    rows = load_identities()
    if "--json" in argv:
        print(json.dumps([i.as_dict() for i in rows], indent=2))
    else:
        print(identities_text(rows))
    return 0


def _run_authz_matrix(argv: list[str]) -> int:
    """`zeroday authz-matrix <target|report.json> [--endpoint PATH ...]
    [--owner userA] [--auth-required] [--target BASE] [--yes] [--json]`

    Replays the endpoint/finding request set as anon/userA/userB/admin
    and confirms BOLA/IDOR only on cross-identity exposure. Exit:
    0 no confirmed finding, 1 confirmed, 2 error/approval/usage.
    """
    import argparse as _ap
    from .identities import (MatrixRequest, load_identities,
                             requests_from_endpoints, requests_from_report,
                             run_authz_matrix)
    from .livefeed import print_event
    from .replay import find_latest_report, is_loopback_url, load_report
    ap = _ap.ArgumentParser(prog="zeroday authz-matrix")
    ap.add_argument("source", nargs="?",
                    help="target URL, or a hunt report JSON whose "
                         "endpoint/finding requests are replayed")
    ap.add_argument("--endpoint", action="append", default=[],
                    metavar="PATH",
                    help="endpoint path/URL to replay (repeatable)")
    ap.add_argument("--owner", metavar="NAME",
                    help="identity that owns the endpoint object(s)")
    ap.add_argument("--auth-required", action="store_true",
                    help="treat the endpoint(s) as auth-required "
                         "(anon success then confirms broken access)")
    ap.add_argument("--report", metavar="PATH",
                    help="report JSON to take the request set from")
    ap.add_argument("--target", metavar="BASE",
                    help="target origin (rebase report requests onto it)")
    ap.add_argument("--yes", action="store_true",
                    help="approve replay against a non-loopback target "
                         "(only for targets you are authorized to test)")
    ap.add_argument("--json", action="store_true",
                    help="machine-readable matrix (secrets redacted)")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--limit", type=int, default=200,
                    help="max requests replayed (default 200)")
    args = ap.parse_args(argv)

    report_path = args.report
    target = args.target
    if args.source and (args.source.endswith(".json")
                        or os.path.isfile(args.source)):
        report_path = report_path or args.source
    elif args.source:
        target = target or _validate_target(args.source)
    requests: list = []
    if report_path or (not target and not args.endpoint):
        path = report_path or find_latest_report()
        if not path:
            print("[!] no target/report — usage: zeroday authz-matrix "
                  "<target|report.json> [--endpoint /api/users/1]",
                  file=sys.stderr)
            return 2
        try:
            data = load_report(path)
        except (OSError, ValueError) as e:
            print(f"[!] {e}", file=sys.stderr)
            return 2
        target = target or data.get("target")
        if not target:
            print("[!] report has no target — pass --target BASE",
                  file=sys.stderr)
            return 2
        requests = requests_from_report(data, target_base=args.target,
                                        limit=max(1, args.limit))
    if args.endpoint:
        requests += requests_from_endpoints(
            target, args.endpoint, owner=args.owner,
            auth_required=True if args.auth_required else None)
    if not requests:
        requests = [MatrixRequest(
            method="GET", url=target, owner=args.owner,
            auth_required=True if args.auth_required else None,
            label="target")]
    # Dedupe, preserving order.
    seen, unique = set(), []
    for req in requests:
        if req.key() not in seen:
            seen.add(req.key())
            unique.append(req)
    requests = unique[:max(1, args.limit)]

    approved = bool(args.yes)
    if not approved and not is_loopback_url(target) and sys.stdin.isatty():
        answer = input(
            f"Replay {len(requests)} request(s) as each identity against "
            f"non-loopback {target}? Only if authorized. [y/N] "
        ).strip().lower()
        approved = answer in ("y", "yes")
        if not approved:
            print("[!] authz-matrix not approved — nothing sent")
            return 2
    result = run_authz_matrix(
        target, requests, load_identities(), approved=approved,
        timeout=args.timeout,
        on_event=None if args.json else print_event)
    if args.json:
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(_clean(result.render()))
    if result.error:
        return 2
    return 1 if result.confirmed else 0


def _run_graph_cmd(argv: list[str], kind: str) -> int:
    """`zeroday coverage [target] [--graph-db PATH] [--json]` /
    `zeroday graph [target] [--graph-db PATH] [--json]` — read the
    lite dual graph (asset + exploration) without hunting.
    `zeroday graph export [--format json|dot] [--out FILE]
    [--target URL] [--hunt ID]` exports nodes/edges/coverage (JSON
    for tooling, Graphviz DOT shaded by coverage); stdout when no
    --out. Read-only; the export is already redacted by the graph
    layer."""
    import argparse as _ap
    from .graph import DualGraph, render_coverage, render_graph
    if kind == "graph" and argv and argv[0] == "export":
        ap = _ap.ArgumentParser(prog="zeroday graph export")
        # type=_validate_target: a malformed target is an argparse
        # usage error (exit 2), not an ArgumentTypeError traceback.
        ap.add_argument("target", nargs="?", type=_validate_target,
                        help="target URL/host to filter by "
                             "(default: all)")
        ap.add_argument("--target", dest="target_opt", metavar="URL",
                        type=_validate_target,
                        help="same as the positional target")
        ap.add_argument("--format", choices=("json", "dot"),
                        default="json",
                        help="json (tooling) or dot (Graphviz, "
                             "coverage-shaded); default json")
        ap.add_argument("--out", "-o", metavar="FILE",
                        help="write to FILE instead of stdout")
        ap.add_argument("--hunt", metavar="ID",
                        help="only exploration records from this hunt")
        ap.add_argument("--graph-db", metavar="PATH",
                        help="dual-graph SQLite path (default "
                             "~/.zeroday/graph.db or ZERODAY_GRAPH_DB)")
        args = ap.parse_args(argv[1:])
        target = args.target_opt or args.target
        graph = DualGraph(args.graph_db)
        try:
            if args.out:
                from .graph_export import write_export
                try:
                    written = write_export(graph, args.out,
                                           fmt=args.format,
                                           target=target,
                                           hunt_id=args.hunt)
                except (OSError, ValueError) as e:
                    print(f"[!] graph export: {e}", file=sys.stderr)
                    return 2
                summary = graph.export_graph(target, args.hunt)["summary"]
                print(f"[+] graph export ({args.format}) -> {written} "
                      f"({summary['nodes']} nodes, {summary['edges']} "
                      "edges; secrets redacted)")
            else:
                from .graph_export import export_dot, export_json
                text = (export_dot(graph, target, args.hunt)
                        if args.format == "dot"
                        else export_json(graph, target, args.hunt))
                # JSON/DOT escaping already neutralizes label text;
                # print verbatim so the output stays pipeable.
                sys.stdout.write(text if text.endswith("\n")
                                 else text + "\n")
        finally:
            graph.close()
        return 0
    ap = _ap.ArgumentParser(prog=f"zeroday {kind}")
    ap.add_argument("target", nargs="?",
                    help="target URL/host to filter by (default: all)")
    ap.add_argument("--graph-db", metavar="PATH",
                    help="dual-graph SQLite path (default "
                         "~/.zeroday/graph.db or ZERODAY_GRAPH_DB)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    target = _validate_target(args.target) if args.target else None
    graph = DualGraph(args.graph_db)
    try:
        if kind == "coverage":
            cov = graph.coverage(target)
            print(json.dumps(cov, indent=2) if args.json
                  else _clean(render_coverage(cov)))
        else:
            summary = graph.summary(target)
            print(json.dumps(summary, indent=2, default=str) if args.json
                  else _clean(render_graph(summary)))
    finally:
        graph.close()
    return 0


def _run_trace(argv: list[str]) -> int:
    """`zeroday trace search <query> [--json]` — search past hunt
    transcripts/graph facts/knowledge across all three memories."""
    import argparse as _ap
    ap = _ap.ArgumentParser(prog="zeroday trace")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("search", help="search prior worker/hunt traces")
    s.add_argument("query", nargs="+")
    s.add_argument("--json", action="store_true")
    s.add_argument("--ledger-db", metavar="PATH")
    s.add_argument("--graph-db", metavar="PATH")
    s.add_argument("--knowledge-db", metavar="PATH")
    args = ap.parse_args(argv)
    from .ledger import render_traces, search_all_traces
    query = " ".join(args.query)
    hits = search_all_traces(query, ledger_db=args.ledger_db,
                             graph_db=args.graph_db,
                             knowledge_db=args.knowledge_db)
    print(json.dumps(hits, indent=2, default=str) if args.json
          else render_traces(hits, query))
    return 0


def _run_capabilities(argv: list[str]) -> int:
    """`zeroday capabilities [target] [--json]` / `zeroday ledger` —
    the persisted per-module/per-skill capability+coverage ledger,
    verified grants, and unlocked chains."""
    import argparse as _ap
    ap = _ap.ArgumentParser(prog="zeroday capabilities")
    ap.add_argument("target", nargs="?",
                    help="target URL/host to filter by (default: all)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--ledger-db", metavar="PATH")
    args = ap.parse_args(argv)
    from .ledger import (CapabilityLedger, render_capabilities,
                         unlocked_chains)
    from .skills import SkillLibrary
    target = _validate_target(args.target) if args.target else None
    led = CapabilityLedger(args.ledger_db)
    try:
        cap = led.capabilities(target)
    finally:
        led.close()
    chains = unlocked_chains(cap.get("grants") or [], SkillLibrary().list())
    if args.json:
        print(json.dumps({"capabilities": cap,
                          "unlocked_chains": chains},
                         indent=2, default=str))
    else:
        print(render_capabilities(cap, chains))
    return 0


def _run_intercept(argv: list[str]) -> int:
    """`zeroday intercept rules` / `zeroday intercept check <command>` —
    argv allow/deny/ask rule engine (config: $ZERODAY_INTERCEPT_RULES
    or ~/.zeroday/intercept_rules.json, fail-closed)."""
    import argparse as _ap
    ap = _ap.ArgumentParser(prog="zeroday intercept")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("rules", help="show rules + recent decisions")
    r.add_argument("--rules", metavar="PATH", help="rules config path")
    r.add_argument("--ledger-db", metavar="PATH")
    c = sub.add_parser("check", help="evaluate one command (no execution)")
    c.add_argument("--rules", metavar="PATH", help="rules config path")
    c.add_argument("--target", metavar="URL",
                   help="scope target for out-of-scope fetch checks")
    # The command itself may contain flags (``rm -rf /``) — argparse
    # would eat them as options, so check parses its tail manually:
    # --rules/--target pairs are lifted out, the rest is the command.
    if argv and argv[0] == "check":
        rest, opts = list(argv[1:]), {}
        command_parts = []
        i = 0
        while i < len(rest):
            if rest[i] in ("--rules", "--target") and i + 1 < len(rest):
                opts[rest[i][2:]] = rest[i + 1]
                i += 2
            else:
                command_parts.append(rest[i])
                i += 1
        if not command_parts:
            ap.error("intercept check needs a command")
        from .intercept import InterceptRules
        rules = InterceptRules.load(opts.get("rules"))
        scope = None
        if opts.get("target"):
            from .scope import Scope
            scope = Scope.from_target(_validate_target(opts["target"]))
        decision = rules.evaluate(" ".join(command_parts), scope=scope)
        print(json.dumps(decision.as_dict(), indent=2))
        return 0 if decision.action == "allow" else 1
    args = ap.parse_args(argv)
    from .intercept import InterceptRules
    rules = InterceptRules.load(getattr(args, "rules", None))
    if args.cmd == "rules":
        recent = []
        try:
            from .ledger import CapabilityLedger
            led = CapabilityLedger(args.ledger_db)
            try:
                recent = led.intercept_decisions(limit=10)
            finally:
                led.close()
        except Exception:
            pass
        print(rules.render(recent))
        return 0
    return 2


def _run_schedule(argv: list[str]) -> int:
    """`zeroday schedule add|list|cancel` — 24/7 recurring hunts/retests."""
    import argparse as _ap
    from .scheduler import add_job, add_retest_job, cancel_job, load_jobs
    ap = _ap.ArgumentParser(prog="zeroday schedule")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add", help="Schedule a recurring hunt (or, with "
                       "--retest, a recurring retest of a report)")
    a.add_argument("target", nargs="?",
                   help="hunt target URL (omit with --retest)")
    a.add_argument("--retest", metavar="REPORT",
                   help="schedule a recurring retest of this hunt report "
                        "JSON (all confirmed findings, regression watch)")
    a.add_argument("--target", dest="retest_target", metavar="ORIGIN",
                   help="with --retest: rebase origin (patched/staging)")
    a.add_argument("--every", help="Interval: 30m, 2h, 24h, 1d")
    a.add_argument("--cron", help='Cron expression, e.g. "0 3 * * *" (daily 03:00)')
    a.add_argument("--out", default="./reports/scheduled")
    sub.add_parser("list", help="List scheduled jobs")
    c = sub.add_parser("cancel", help="Cancel a job by id")
    c.add_argument("job_id")
    args = ap.parse_args(argv)
    if args.cmd == "add":
        if not args.every and not args.cron:
            ap.error("schedule add needs --every 2h or --cron '0 3 * * *'")
        if args.retest:
            job = add_retest_job(
                args.retest, args.every, cron=args.cron,
                target=(_validate_target(args.retest_target)
                        if args.retest_target else None),
                out_dir=args.out)
            if not job:
                print("[!] retest report not found or invalid "
                      "interval/cron expression")
                return 2
            when = f"cron {job['cron']}" if job.get("cron") else f"every {job['every_seconds']//60}m"
            print(f"[+] job {job['id']}: retest {job['report']} {when} "
                  f"(target {job['target']}, authorized by operator, "
                  f"reports in {job['out_dir']})")
            print("    run it 24/7 with: zeroday daemon start")
            return 0
        if not args.target:
            ap.error("schedule add needs a target URL or --retest REPORT")
        job = add_job(_validate_target(args.target), args.every,
                      cron=args.cron, out_dir=args.out)
        if not job:
            print("[!] invalid interval/cron expression")
            return 2
        when = f"cron {job['cron']}" if job.get("cron") else f"every {job['every_seconds']//60}m"
        print(f"[+] job {job['id']}: hunt {job['target']} {when} "
              f"(authorized by operator, reports in {job['out_dir']})")
        print("    run it 24/7 with: zeroday daemon start")
        return 0
    if args.cmd == "list":
        jobs = load_jobs()
        if not jobs:
            print("No scheduled jobs. Add one: "
                  "zeroday schedule add http://target --every 2h")
            return 0
        for j in jobs:
            when = f"cron {j['cron']}" if j.get("cron") else f"every {(j.get('every_seconds') or 0)//60}m"
            what = (f"retest {j.get('report')}" if j.get("kind") == "retest"
                    else j["target"])
            print(f"{j.get('id','?')}  {what}  {when}  "
                  f"last: {j.get('last_status','never')}  "
                  f"runs: {len(j.get('history') or [])}")
        return 0
    removed = cancel_job(args.job_id)
    print(f"[-] cancelled {removed['id']} ({removed['target']})" if removed
          else f"[!] no job matching {args.job_id!r}")
    return 0 if removed else 1


def _run_daemon(argv: list[str]) -> int:
    """`zeroday daemon start|stop|status|run` — the 24/7 autonomous mode."""
    from .scheduler import daemon_start, daemon_status, daemon_stop
    cmd = argv[0] if argv else "status"
    if cmd in ("-h", "--help", "help"):
        print("usage: zeroday daemon start|stop|status|run")
        return 0
    if cmd == "run":
        return _main_impl(["--daemon"])
    fn = {"start": daemon_start, "stop": daemon_stop,
          "status": daemon_status}.get(cmd)
    if fn is None:
        print("usage: zeroday daemon start|stop|status|run")
        return 2
    st = fn()
    state = f"running (pid {st['pid']})" if st["running"] else "not running"
    print(f"[*] zeroday daemon: {state} · {st['jobs']} scheduled job(s) · "
          f"log {st['log']}" + (f" · {st['note']}" if st.get("note") else ""))
    return 0

def _main_impl(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    else:
        argv = list(argv)
    # `zeroday setup` re-runs the first-run wizard (name, persona, brain).
    if argv and argv[0] == "setup":
        if len(argv) > 1 and argv[1] in ("-h", "--help", "help"):
            print("usage: zeroday setup  # first-run wizard: name, "
                  "persona, provider, model, API key")
            return 0
        from .config import run_first_run_wizard
        run_first_run_wizard()
        return 0
    # `zeroday chat` — unified agent chat (deck + AgentChat controller);
    # `zeroday chat --pure` keeps the original tool-less conversation.
    if argv and argv[0] == "chat":
        from .chat import main as chat_main
        return chat_main(argv[1:])
    # `zeroday agent-chat [target] [--source DIR] [--session ID]
    #   [--approval-mode MODE] [--yolo] [--message "..."]` — same controller;
    # --message runs one turn headlessly (scripting/tests) and prints it.
    if argv and argv[0] == "agent-chat":
        return _run_agent_chat(argv[1:])
    # `zeroday shell <target>` is an alias for `--interactive <target>`.
    if argv and argv[0] == "shell":
        argv = ["--interactive"] + argv[1:]
    # `zeroday audit <path>` is an alias for `--audit-only --source <path>`.
    if argv and argv[0] == "audit":
        argv = ["--audit-only", "--source"] + argv[1:]
    # `zeroday doctor` is an environment self-check (any OS).
    if argv and argv[0] == "doctor":
        from .doctor import main as doctor_main
        return doctor_main(argv[1:])
    # `zeroday dashboard <report.json>` renders a self-contained ARTEX-style dashboard.
    if argv and argv[0] == "dashboard":
        from .dashboard import main as dashboard_main
        return dashboard_main(argv[1:])
    # `zeroday watch <target> ...` runs the 24/7 autonomous watch daemon.
    if argv and argv[0] == "oast":
        return _run_oast(argv[1:])
    if argv and argv[0] == "proxy":
        return _run_proxy(argv[1:])
    if argv and argv[0] == "traffic":
        return _run_traffic(argv[1:])
    if argv and argv[0] == "har":
        return _run_har(argv[1:])
    if argv and argv[0] == "repeater":
        return _run_repeater(argv[1:])
    if argv and argv[0] == "browser":
        return _run_browser(argv[1:])
    if argv and argv[0] == "ingest":
        return _run_ingest(argv[1:])
    if argv and argv[0] == "mcp":
        return _run_mcp(argv[1:])
    if argv and argv[0] == "console":
        return _run_console(argv[1:])
    if argv and argv[0] == "replay":
        return _run_replay(argv[1:])
    if argv and argv[0] == "retest":
        return _run_retest(argv[1:])
    if argv and argv[0] == "export":
        return _run_export(argv[1:])
    if argv and argv[0] == "benchmark":
        from .benchmark_run import main as benchmark_main
        return benchmark_main(argv[1:])
    if argv and argv[0] == "identities":
        return _run_identities(argv[1:])
    if argv and argv[0] in ("authz-matrix", "identity-diff"):
        return _run_authz_matrix(argv[1:])
    if argv and argv[0] in ("coverage", "graph"):
        return _run_graph_cmd(argv[1:], argv[0])
    if argv and argv[0] == "planner":
        return _run_planner(argv[1:])
    if argv and argv[0] == "trace":
        return _run_trace(argv[1:])
    if argv and argv[0] in ("capabilities", "ledger"):
        return _run_capabilities(argv[1:])
    if argv and argv[0] == "intercept":
        return _run_intercept(argv[1:])
    if argv and argv[0] == "schedule":
        return _run_schedule(argv[1:])
    if argv and argv[0] == "daemon":
        return _run_daemon(argv[1:])
    if argv and argv[0] == "watch":
        argv = ["--watch"] + argv[1:]

    args = build_parser().parse_args(argv)

    # Identity: first run — or an older config that predates the current
    # wizard — configures the agent (name, persona, brain, API key); every
    # later run just loads it. Non-interactive callers get defaults.
    from .config import (apply_llm_config, load_config, needs_setup,
                         provider_key_env, run_first_run_wizard)
    cfg = run_first_run_wizard() if needs_setup() else load_config()
    apply_llm_config(cfg)
    if cfg.get("provider") and not cfg.get("api_key"):
        if not any(os.environ.get(n) for n in provider_key_env(cfg["provider"])):
            print(f"[*] brain '{cfg['provider']}' has no API key — running "
                  "deterministic; add one with `zeroday setup`")

    # Skills: build the library early so `--list-skills` and `--skill` work.
    from .skills import SkillLibrary
    skills = SkillLibrary(skills_dirs=[args.skills_dir] if args.skills_dir else None)

    if args.list_skills:
        print(f"[*] {len(skills.names())} skill(s) available:")
        for s in skills.list():
            stats = s.stats()
            print(f"  {s.name:<32} [{s.created_by}] {s.description}")
            if s.triggers:
                print(f"  {'':<32} triggers: {', '.join(s.triggers)}"
                      f" · modules: {', '.join(s.modules)}"
                      + (f" · runs {stats['runs']}/success "
                         f"{stats['successes']}" if stats["runs"] else ""))
        return 0

    if args.audit_only:
        if not args.source:
            build_parser().error("--audit-only requires a source path (or `zeroday audit <path>`)")
        return _run_audit(args)

    if not args.target:
        if args.daemon:
            # Headless 24/7: the scheduler owns the clock, hunts run as
            # subprocesses — a crashed hunt never kills the daemon.
            from .scheduler import Scheduler
            from .scheduler import load_jobs
            from .banner import startup_banner
            print(startup_banner())
            print("[*] zeroday daemon — 24/7 scheduled hunts "
                  f"({len(load_jobs())} job(s) in ~/.zeroday/jobs.json)")
            print("    add jobs: zeroday schedule add <url> --every 2h "
                  "(or --cron '0 3 * * *'). Ctrl+C to stop.")
            try:
                Scheduler(on_event=lambda ev: print(f"  ⏰ {ev}")).serve_forever()
            except KeyboardInterrupt:
                print("\n[*] daemon stopped")
            return 0
        if not sys.stdin.isatty():
            build_parser().error("a target URL is required (or use --list-skills)")
        # Bare `zeroday` IS the operations deck: chat-driven, hunt from
        # conversation, 24/7 scheduler built in. --classic keeps the shell.
        if not getattr(args, "classic", False):
            try:
                from .tui import Deck
                Deck().run()
                return 0
            except ImportError:
                print("[!] textual not installed — falling back to classic shell")
        args.interactive = True
        name = cfg.get("agent_name") or "zeroday"
        print(f"[*] {name} — autonomous pentest agent "
              f"(talk to me in plain words; /help for commands)")
        while not args.target:
            try:
                entered = input("  what are we hunting? (target URL) ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            try:
                args.target = _validate_target(entered)
            except Exception as e:
                print(f"  {e} — try again (e.g. http://127.0.0.1:3000)")

    if args.ai:
        return _run_ai(args)

    llm = LLM(model=args.model, base_url=args.base_url)
    if args.llm_disable:
        llm = LLM(api_key="", model=args.model, base_url=args.base_url)
    else:
        # Carry every configured brain at once (primary + fallback + extras).
        # The router rotates around dead providers; with one engine it is a
        # transparent pass-through, so ordinary single-LLM setups are unchanged.
        router = configured_router(llm, timeout=args.timeout)
        if len(router.engines) > 1:
            llm = router
    if args.llm_enable and not llm.enabled:
        print("[!] --llm requested but no PENTEST_LLM_API_KEY / OPENAI_API_KEY is set; "
              "falling back to deterministic mode.")

    for name in args.skill:
        s = skills.get(name)
        if s is None:
            print(f"[!] no skill named {name!r} (run --list-skills)")
        else:
            print(f"[*] loaded skill: {s.name}")

    from .governor import parse_duration, parse_rate
    try:
        _spacing, _rps = parse_rate(args.rate)
        _max_time = parse_duration(args.max_time)
    except ValueError:
        build_parser().error(
            f"invalid --rate {args.rate!r} / --max-time {args.max_time!r} "
            "(rate: 0.15 or 10/s; time: 90, 10m, 1h)")
    agent_kwargs = dict(
        # rate_limit stays the spacing shadow of the governor rate so
        # timing probes can still lift throttling by zeroing it.
        rate_limit=(_spacing if _spacing is not None
                    else (1.0 / _rps if _rps else 0.0)),
        rate_rps=_rps,
        burst=args.burst,
        jitter=args.jitter,
        workers=args.workers,
        max_requests=args.max_requests,
        max_time=_max_time,
        max_tokens=args.max_tokens,
        timeout=args.timeout,
        verify_tls=args.verify_tls,
        max_depth=args.depth,
        out_dir=args.out,
        llm=llm,
        use_toolchain=not args.no_toolchain,
        scope_file=args.scope,
        wordlist=args.wordlist,
        enable_smuggling=not args.no_smuggling,
        enable_race=not args.no_race,
        enable_browser=not args.no_browser,
        use_fleet=args.fleet,
        source_dir=args.source,
        max_waves=args.waves,
        skills_dir=args.skills_dir,
        auto_skill=not args.no_auto_skill,
        verify_findings=args.verify_findings,
        enable_learning=args.learning,
        enable_research=args.research,
        enable_exploit=not args.no_exploit,
        focus=args.focus,
        auth_creds=args.auth or os.environ.get("ZERODAY_AUTH_CREDS"),
        graph_db=args.graph_db,
        enable_graph=not args.no_graph,
        resume=args.resume,
        enable_brain=not args.no_brain,
        brain_max_requests=args.brain_requests,
    )

    if args.focus:
        from .taxonomy import TAXONOMY
        from .attack import module_names
        valid = set(TAXONOMY) | set(module_names())
        if args.focus not in valid:
            print(f"error: --focus must be a bug class {sorted(TAXONOMY)} "
                  f"or a module name (got {args.focus!r})", file=sys.stderr)
            return 2

    if args.watch:
        from .daemon import WatchDaemon, parse_interval
        try:
            interval = parse_interval(args.interval)
        except ValueError:
            build_parser().error(f"invalid --interval {args.interval!r} (try 30m, 1h, 24h)")
        fast_check_s = None
        if args.fast_check:
            try:
                fast_check_s = parse_interval(args.fast_check)
            except ValueError:
                build_parser().error(f"invalid --fast-check {args.fast_check!r} (try 5m, 15m)")
        daemon = WatchDaemon(args.target, interval_s=interval,
                             fast_check_s=fast_check_s, **agent_kwargs)
        print(f"[*] 24/7 watch: {args.target} every {args.interval} "
              f"({'forever' if args.cycles is None else f'{args.cycles} cycle(s)'}). "
              + (f"Fast endpoint check every {args.fast_check}. " if args.fast_check else "")
              + "Ctrl-C stops.")
        summary = daemon.run_forever(max_cycles=args.cycles)
        print(f"[*] watch ended ({summary['stopped_by']}): "
              f"{len(summary['cycles'])} cycle(s) completed")
        return 0

    from .livefeed import print_event
    agent_kwargs.setdefault("on_event", print_event)
    agent = PentestAgent(args.target, **agent_kwargs)

    if args.interactive:
        from .agent_shell import AgentShell
        shell = AgentShell(agent, llm, guard_mode=args.guard,
                           agent_name=cfg.get("agent_name") or "zeroday")
        return shell.repl(initial_goal=args.goal)

    from .banner import engagement_brief, startup_banner
    brain = (f"{getattr(llm, 'model', 'llm')} · llm-augmented"
             if llm.enabled else "deterministic (no LLM)")
    engine = (f"depth {args.depth} · rate {args.rate} · "
              f"workers {args.workers} · waves {args.waves} · "
              f"exploitation {'off' if args.no_exploit else 'on'}")
    print(startup_banner(brain=brain, brain_on=bool(llm.enabled)))
    print(engagement_brief(args.target, brain=brain, engine=engine))

    # White-box fusion: audit the source tree first; the findings become
    # black-box hypotheses (endpoints/params to hit) and join the report.
    if args.source:
        from .sast import audit_source, summarize, to_hypotheses
        if not os.path.isdir(args.source):
            build_parser().error(f"--source: no such directory: {args.source}")
        print(f"[*] SAST: auditing {args.source} before the live scan")
        sast_findings = audit_source(args.source)
        hyps = to_hypotheses(sast_findings)
        agent.info["sast"] = {
            "path": os.path.abspath(args.source),
            "findings": len(sast_findings),
            "summary": summarize(sast_findings),
            "hypotheses": hyps,
        }
        # Endpoint guesses from the source are queued for enumeration to merge.
        agent._sast_hypotheses = hyps
        print(f"[*] SAST: {len(sast_findings)} source finding(s), "
              f"{len(hyps)} black-box hypothes(es) queued")

    result = agent.run()
    _print_web_results(result)
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point with the top-level error contract.

    An agent that dies with a traceback looks broken even when it isn't.
    Every unexpected failure lands here: the details go to
    ``~/.zeroday/logs/errors.log``, the user gets one clean line, and
    ``ZERODAY_DEBUG=1`` re-raises for developers. argparse's own SystemExit
    (usage errors, --help) passes straight through.
    """
    try:
        return _main_impl(argv)
    except KeyboardInterrupt:
        print("\n[!] interrupted")
        return 130
    except SystemExit:
        raise
    except Exception as e:
        import os
        import time
        import traceback
        from pathlib import Path
        log_file = Path.home() / ".zeroday" / "logs" / "errors.log"
        try:
            log_file.parent.mkdir(parents=True, exist_ok=True)
            with open(log_file, "a", encoding="utf-8") as fh:
                fh.write(f"\n=== {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n")
                traceback.print_exc(file=fh)
        except OSError:
            pass
        if os.environ.get("ZERODAY_DEBUG"):
            raise
        print(f"[!] zeroday hit an unexpected error: {type(e).__name__}: {e}")
        print(f"    details logged to {log_file} "
              f"(set ZERODAY_DEBUG=1 to raise instead)")
        return 1


if __name__ == "__main__":
    sys.exit(main())
