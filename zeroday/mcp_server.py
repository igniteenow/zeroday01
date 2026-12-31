"""MCP server — zeroday as tools for any MCP client, over stdio.

Phase 9 of the Beat-ARTEX roadmap. ``zeroday mcp`` speaks the Model
Context Protocol (JSON-RPC 2.0, newline-delimited stdio transport —
the standard local transport; Content-Length framing is also accepted
on input). No new dependencies: stdlib ``json`` + the existing engine.

Tools: ``hunt``, ``coverage``, ``graph``, ``findings``, ``replay``,
``retest``, ``identities``, ``authz_matrix``, ``traffic``,
``oast_status``, ``doctor``, ``ingest``. Each carries a documented
JSON-Schema ``inputSchema`` (``additionalProperties: false`` — unknown
arguments are refused, never silently honored).

Safety contract, same as everywhere in zeroday:

* **Dangerous tools** (``hunt`` / ``replay`` / ``retest`` /
  ``authz_matrix`` / ``ingest``) require explicit ``approval: true``
  **and** an explicit scope target in the call. Missing/false approval
  is an error result and *nothing is sent*. The scope is built from
  exactly that target (plus operator-named ``allow_hosts`` on hunt);
  a loopback scope refuses non-loopback ``allow_hosts`` — scope never
  widens, and no tool can widen it implicitly.
* Read tools (coverage/graph/findings/traffic/identities/oast/doctor)
  send nothing and expose only redacted data: credential values,
  Authorization/Cookie material, and identity secrets never leave.
* Findings are precision-gated on the way out (confirmed / lead /
  hardening); scanner ingest through MCP is leads-only like the CLI.
* stdout carries JSON-RPC only; human chatter goes to stderr.

The hunt tool runs the deterministic engine (no LLM, no research
lookups, no external toolchain) so an MCP hunt is reproducible and
its only egress is the declared scope.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

from .findings import redact_text, redact_url

SERVER_NAME = "zeroday"
SERVER_VERSION = "1.0.0"
SUPPORTED_PROTOCOLS = ("2024-11-05", "2025-03-26", "2025-06-18")
DEFAULT_PROTOCOL = "2025-03-26"

INSTRUCTIONS = (
    "zeroday is an autonomous web pentest agent. Read tools "
    "(coverage/graph/findings/traffic/identities/oast_status/doctor) "
    "send nothing. Dangerous tools (hunt/replay/retest/authz_matrix/"
    "ingest) require approval=true and an explicit scope target you "
    "are authorized to test; scope never widens. Only 'confirmed' "
    "findings are vulnerabilities — leads are unverified signals."
)


class ToolError(Exception):
    """A tool-level refusal/failure (returned as isError, not a crash)."""


@dataclass
class McpContext:
    """Server-side configuration (operator-chosen at launch, never by
    the MCP client): where state lives and where reports are written."""

    graph_db: str | None = None
    traffic_db: str | None = None
    report: str | None = None
    out_dir: str = "./reports/mcp"
    retest_state: str | None = None
    hunt_runner: Callable | None = None   # test seam; default = engine
    event_sink: Callable | None = None    # live-feed lines (web console)


# ------------------------------------------------------------ arg validation

def _check_args(args: dict, allowed: set[str], required: set[str],
                tool: str) -> dict:
    if not isinstance(args, dict):
        raise ToolError(f"{tool}: arguments must be an object")
    unknown = sorted(set(args) - allowed)
    if unknown:
        raise ToolError(f"{tool}: unknown argument(s) {unknown} — "
                        "refused (schemas are closed)")
    missing = sorted(r for r in required if args.get(r) is None)
    if missing:
        raise ToolError(f"{tool}: missing required argument(s) {missing}")
    return args


def _str(args: dict, key: str, default: str | None = None) -> str | None:
    val = args.get(key, default)
    if val is None:
        return None
    if not isinstance(val, str) or not val.strip():
        raise ToolError(f"{key} must be a non-empty string")
    return val.strip()


def _bool(args: dict, key: str, default: bool = False) -> bool:
    val = args.get(key, default)
    if not isinstance(val, bool):
        raise ToolError(f"{key} must be a boolean")
    return val


def _int(args: dict, key: str, default: int, lo: int, hi: int) -> int:
    val = args.get(key, default)
    if isinstance(val, bool) or not isinstance(val, int):
        raise ToolError(f"{key} must be an integer")
    if not lo <= val <= hi:
        raise ToolError(f"{key} must be between {lo} and {hi}")
    return val


def _str_list(args: dict, key: str) -> list[str]:
    val = args.get(key) or []
    if not isinstance(val, list) or not all(
            isinstance(v, str) and v.strip() for v in val):
        raise ToolError(f"{key} must be an array of non-empty strings")
    return [v.strip() for v in val]


def _target_url(args: dict, key: str = "target") -> str:
    raw = _str(args, key) or ""
    url = raw if "://" in raw else "http://" + raw
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ToolError(f"{key} must be an http(s) URL, got {raw!r}")
    return url


def _require_approval(args: dict, tool: str) -> None:
    if args.get("approval") is not True:
        raise ToolError(
            f"{tool} is a dangerous tool: it requires explicit "
            "approval=true plus an explicit scope target you are "
            "authorized to test. Nothing was sent.")


def _scrub(obj):
    """Redact secret-shaped strings anywhere in a tool payload."""
    if isinstance(obj, dict):
        return {str(k): _scrub(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_scrub(v) for v in obj]
    if isinstance(obj, str):
        return redact_url(obj) if "://" in obj else redact_text(obj)
    return obj


def _sink_event(ctx: McpContext):
    """on_event adapter forwarding engine feed lines to ctx.event_sink
    (the web console's live feed); None when no sink is attached."""
    if ctx.event_sink is None:
        return None

    def _forward(event):
        text = event.get("text", "") if isinstance(event, dict) \
            else str(event)
        if text:
            try:
                ctx.event_sink(redact_text(text)[:500])
            except Exception:
                pass
    return _forward


# ----------------------------------------------------------------- read tools

def _tool_coverage(ctx: McpContext, args: dict) -> dict:
    _check_args(args, {"target"}, set(), "coverage")
    from .graph import DualGraph
    target = _target_url(args) if args.get("target") else None
    graph = DualGraph(ctx.graph_db)
    try:
        return graph.coverage(target)
    finally:
        graph.close()


def _tool_graph(ctx: McpContext, args: dict) -> dict:
    _check_args(args, {"target"}, set(), "graph")
    from .graph import DualGraph
    target = _target_url(args) if args.get("target") else None
    graph = DualGraph(ctx.graph_db)
    try:
        return graph.summary(target)
    finally:
        graph.close()


def _load_findings(ctx: McpContext, args: dict):
    from .findings import Finding
    from .replay import find_latest_report, load_report
    from .validation import calibrate_all
    path = _str(args, "report") or ctx.report or find_latest_report()
    if not path:
        raise ToolError("no report found — run a hunt first or pass "
                        "report=<path to zeroday-*.json>")
    try:
        data = load_report(path)
    except (OSError, ValueError) as e:
        raise ToolError(str(e)) from e
    findings = [Finding.from_dict(f) for f in data.get("findings") or []]
    calibrate_all(findings)
    return path, data, findings


def _tool_findings(ctx: McpContext, args: dict) -> dict:
    _check_args(args, {"report", "classification", "severity", "limit"},
                set(), "findings")
    from .validation import counts as gate_counts
    path, data, findings = _load_findings(ctx, args)
    classification = _str(args, "classification")
    if classification and classification not in (
            "confirmed", "lead", "hardening"):
        raise ToolError("classification must be confirmed|lead|hardening")
    severity = _str(args, "severity")
    if severity and severity not in (
            "critical", "high", "medium", "low", "info"):
        raise ToolError("severity must be critical|high|medium|low|info")
    limit = _int(args, "limit", 50, 1, 200)
    rows = [f for f in findings
            if (not classification or f.classification == classification)
            and (not severity or f.severity == severity)]
    return {
        "report": path,
        "target": redact_url(data.get("target") or ""),
        "counts": gate_counts(findings),
        "total": len(findings),
        "returned": min(len(rows), limit),
        "findings": [f.as_dict() for f in rows[:limit]],
    }


def _tool_traffic(ctx: McpContext, args: dict) -> dict:
    _check_args(args, {"limit", "host", "source"}, set(), "traffic")
    from .traffic import TrafficStore
    limit = _int(args, "limit", 50, 1, 500)
    store = TrafficStore(ctx.traffic_db)
    try:
        rows = []
        for ex in store.list(limit=limit, host=_str(args, "host"),
                             source=_str(args, "source")):
            row = ex.as_dict()
            # Bodies were redacted at capture; cap them on the way out.
            row["request_body"] = (row.get("request_body") or "")[:2000]
            row["response_body"] = (row.get("response_body") or "")[:2000]
            rows.append(row)
        return {"stats": store.stats(), "exchanges": rows}
    finally:
        store.close()


def _tool_identities(ctx: McpContext, args: dict) -> dict:
    _check_args(args, set(), set(), "identities")
    from .identities import load_identities
    return {"identities": [i.as_dict() for i in load_identities()],
            "note": "names/roles/env-var names only; credential "
                    "values are never exposed"}


def _tool_oast_status(ctx: McpContext, args: dict) -> dict:
    _check_args(args, set(), set(), "oast_status")
    from .oast import (configured_base_url, oast_enabled, read_state,
                       status_text)
    state = read_state()
    return {"enabled": oast_enabled(), "running": bool(state),
            "state": state, "external_base_url": configured_base_url()
            or None, "text": status_text()}


def _tool_doctor(ctx: McpContext, args: dict) -> dict:
    _check_args(args, {"ping"}, set(), "doctor")
    from .doctor import run_checks
    return run_checks(ping=_bool(args, "ping", False))


# ------------------------------------------------------------ dangerous tools

def _default_hunt(ctx: McpContext, target: str, opts: dict) -> dict:
    from .agent import PentestAgent
    from .livefeed import CalmFeed, format_plain
    from .scope import Scope
    from .validation import counts as gate_counts
    feed: list[str] = []

    calm = CalmFeed()

    def on_event(event, label=None):
        # Calm chat only: grouped leads/hardening, collapsed modules.
        lines = []
        try:
            if isinstance(event, dict):
                lines = [format_plain(e) for e in calm.process(event)]
            else:
                lines = [f"{event}: {label or ''}"]
        except Exception:
            lines = [str(event)]
        for line in lines:
            if line and len(feed) < 500:
                feed.append(redact_text(line)[:500])
            if line and ctx.event_sink is not None:
                try:
                    ctx.event_sink(redact_text(line)[:500])
                except Exception:
                    pass

    agent = PentestAgent(
        target, out_dir=ctx.out_dir, llm=None, use_toolchain=False,
        enable_research=False, enable_learning=False, auto_skill=False,
        verify_findings=True, graph_db=ctx.graph_db,
        workers=opts["workers"], max_requests=opts.get("max_requests"),
        max_time=opts.get("max_time_seconds"), max_depth=opts["depth"],
        focus=opts.get("focus"), on_event=on_event)
    # Bind the exact declared scope (target + operator-named hosts).
    agent.scope = Scope.from_target(target,
                                    extra_allowed=opts["allow_hosts"])
    agent.client.scope = agent.scope
    result = agent.run()
    findings = result.get("findings") or []
    return {
        "target": redact_url(target),
        "scope": agent.scope.as_ledger(),
        "counts": gate_counts(findings),
        "findings": [f.as_dict() for f in findings[:100]],
        "reports": result.get("paths") or {},
        "feed": feed[-100:],
    }


def _tool_hunt(ctx: McpContext, args: dict) -> dict:
    _check_args(args, {"target", "approval", "allow_hosts", "focus",
                       "workers", "max_requests", "max_time_seconds",
                       "depth"},
                {"target", "approval"}, "hunt")
    _require_approval(args, "hunt")
    target = _target_url(args)
    allow_hosts = _str_list(args, "allow_hosts")
    from .scope import Scope
    scope = Scope.from_target(target)  # validates; loopback check below
    for host in allow_hosts:
        if "://" in host or "/" in host or " " in host:
            raise ToolError(f"allow_hosts entries are bare hostnames, "
                            f"got {host!r}")
        if scope.target_is_loopback and not Scope.from_target(
                "http://" + host.lstrip("*.")).target_is_loopback:
            raise ToolError(
                f"allow_hosts {host!r} would widen a loopback scope — "
                "refused. Scope never widens.")
    focus = _str(args, "focus")
    if focus:
        from .attack import module_names
        from .taxonomy import TAXONOMY
        if focus not in set(TAXONOMY) | set(module_names()):
            raise ToolError(f"focus must be a bug class {sorted(TAXONOMY)} "
                            "or a module name")
    opts = {
        "allow_hosts": allow_hosts, "focus": focus,
        "workers": _int(args, "workers", 4, 1, 8),
        "max_requests": (_int(args, "max_requests", 0, 1, 100_000)
                         if args.get("max_requests") is not None else None),
        "max_time_seconds": (_int(args, "max_time_seconds", 0, 10, 86_400)
                             if args.get("max_time_seconds") is not None
                             else None),
        "depth": _int(args, "depth", 1, 0, 3),
    }
    runner = ctx.hunt_runner or _default_hunt
    return runner(ctx, target, opts)


def _tool_replay(ctx: McpContext, args: dict) -> dict:
    _check_args(args, {"finding_id", "target", "approval", "report"},
                {"finding_id", "target", "approval"}, "replay")
    _require_approval(args, "replay")
    target = _target_url(args)   # declared scope origin (rebase target)
    from .replay import find_latest_report, replay_from_report
    path = _str(args, "report") or ctx.report or find_latest_report()
    if not path:
        raise ToolError("no report found — pass report=<path>")
    try:
        result, used = replay_from_report(
            _str(args, "finding_id"), path, target_base=target,
            approved=True, on_event=_sink_event(ctx))
    except (FileNotFoundError, LookupError, ValueError, OSError) as e:
        raise ToolError(str(e)) from e
    out = result.as_dict()
    out["report"] = used
    out["scope_target"] = redact_url(target)
    return out


def _tool_retest(ctx: McpContext, args: dict) -> dict:
    _check_args(args, {"target", "approval", "report"},
                {"target", "approval"}, "retest")
    _require_approval(args, "retest")
    target = _target_url(args)
    from .replay import find_latest_report
    from .retest import run_retest
    path = _str(args, "report") or ctx.report or find_latest_report()
    if not path:
        raise ToolError("no report found — pass report=<path>")
    try:
        report = run_retest(path, target_base=target, approved=True,
                            out_dir=f"{ctx.out_dir}/retest",
                            state_path=ctx.retest_state,
                            graph_db=ctx.graph_db,
                            on_event=_sink_event(ctx))
    except (FileNotFoundError, LookupError, ValueError, OSError) as e:
        raise ToolError(str(e)) from e
    out = report.as_dict()
    out["paths"] = report.paths
    out["exit_code"] = report.exit_code
    out["scope_target"] = redact_url(target)
    return out


def _tool_authz_matrix(ctx: McpContext, args: dict) -> dict:
    _check_args(args, {"target", "approval", "endpoints", "report",
                       "owner", "auth_required", "limit"},
                {"target", "approval"}, "authz_matrix")
    _require_approval(args, "authz_matrix")
    target = _target_url(args)
    from .identities import (MatrixRequest, load_identities,
                             requests_from_endpoints, requests_from_report,
                             run_authz_matrix)
    limit = _int(args, "limit", 50, 1, 200)
    requests: list = []
    report_path = _str(args, "report") or ctx.report
    if report_path:
        from .replay import load_report
        try:
            data = load_report(report_path)
        except (OSError, ValueError) as e:
            raise ToolError(str(e)) from e
        requests += requests_from_report(data, target_base=target,
                                         limit=limit)
    endpoints = _str_list(args, "endpoints")
    if endpoints:
        requests += requests_from_endpoints(
            target, endpoints, owner=_str(args, "owner"),
            auth_required=True if _bool(args, "auth_required") else None)
    if not requests:
        requests = [MatrixRequest(
            method="GET", url=target, owner=_str(args, "owner"),
            auth_required=True if _bool(args, "auth_required") else None,
            label="target")]
    seen, unique = set(), []
    for req in requests:
        if req.key() not in seen:
            seen.add(req.key())
            unique.append(req)
    result = run_authz_matrix(target, unique[:limit], load_identities(),
                              approved=True)
    return result.as_dict()


def _tool_ingest(ctx: McpContext, args: dict) -> dict:
    _check_args(args, {"path", "approval", "format", "target"},
                {"path", "approval"}, "ingest")
    _require_approval(args, "ingest")
    from .ingest import FORMATS, ingest_file
    fmt = (_str(args, "format") or "auto").lower()
    if fmt != "auto" and fmt not in FORMATS:
        raise ToolError(f"format must be auto|{'|'.join(FORMATS)}")
    target = _target_url(args) if args.get("target") else None
    try:
        summary = ingest_file(_str(args, "path"), fmt=fmt,
                              graph_db=ctx.graph_db, target=target)
    except (OSError, ValueError) as e:
        raise ToolError(str(e)) from e
    summary.pop("findings_detail", None)
    return summary


# ------------------------------------------------------------------ registry

def _schema(properties: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": properties,
            "required": required, "additionalProperties": False}


_STR = {"type": "string"}
_APPROVAL = {"type": "boolean",
             "description": "Must be true: explicit operator approval "
                            "for this dangerous action."}
_TARGET = {"type": "string",
           "description": "Explicit scope target URL you are "
                          "authorized to test. Scope is built from "
                          "exactly this and never widens."}

TOOLS: list[dict] = [
    {"name": "hunt",
     "description": "DANGEROUS: run a full deterministic hunt (recon, "
                    "enumeration, attack modules, exploitation, "
                    "evidence-bound report) against the declared scope "
                    "target. Requires approval=true. Only confirmed "
                    "findings are vulnerabilities.",
     "inputSchema": _schema({
         "target": _TARGET, "approval": _APPROVAL,
         "allow_hosts": {"type": "array", "items": _STR,
                         "description": "Explicit extra in-scope "
                                        "hostnames (operator-declared; "
                                        "refused if they would widen "
                                        "a loopback scope)."},
         "focus": {"type": "string",
                   "description": "Bug class or module name to "
                                  "concentrate on."},
         "workers": {"type": "integer", "minimum": 1, "maximum": 8},
         "max_requests": {"type": "integer", "minimum": 1},
         "max_time_seconds": {"type": "integer", "minimum": 10},
         "depth": {"type": "integer", "minimum": 0, "maximum": 3}},
         ["target", "approval"]),
     "annotations": {"readOnlyHint": False, "destructiveHint": True,
                     "openWorldHint": True},
     "handler": _tool_hunt},
    {"name": "coverage",
     "description": "Read-only: computed endpoint×module coverage "
                    "from the dual graph (untested surface is UNKNOWN, "
                    "never safe).",
     "inputSchema": _schema({"target": _TARGET}, []),
     "annotations": {"readOnlyHint": True, "openWorldHint": False},
     "handler": _tool_coverage},
    {"name": "graph",
     "description": "Read-only: dual-graph summary (asset + exploration "
                    "nodes, hunts, anchored findings, coverage).",
     "inputSchema": _schema({"target": _TARGET}, []),
     "annotations": {"readOnlyHint": True, "openWorldHint": False},
     "handler": _tool_graph},
    {"name": "findings",
     "description": "Read-only: precision-gated findings from a hunt "
                    "report, with evidence bundles (secrets redacted).",
     "inputSchema": _schema({
         "report": _STR,
         "classification": {"type": "string",
                            "enum": ["confirmed", "lead", "hardening"]},
         "severity": {"type": "string",
                      "enum": ["critical", "high", "medium", "low",
                               "info"]},
         "limit": {"type": "integer", "minimum": 1, "maximum": 200}},
         []),
     "annotations": {"readOnlyHint": True, "openWorldHint": False},
     "handler": _tool_findings},
    {"name": "replay",
     "description": "DANGEROUS: re-send one finding's stored payload "
                    "request (scope-gated to the declared target) and "
                    "verdict still-reproducible/fixed/changed. "
                    "Requires approval=true.",
     "inputSchema": _schema({
         "finding_id": {"type": "string",
                        "description": "Stable ZD- id, numeric id, or "
                                       "1-based position."},
         "target": _TARGET, "approval": _APPROVAL, "report": _STR},
         ["finding_id", "target", "approval"]),
     "annotations": {"readOnlyHint": False, "destructiveHint": True,
                     "openWorldHint": True},
     "handler": _tool_replay},
    {"name": "retest",
     "description": "DANGEROUS: replay ALL confirmed findings in a "
                    "report against the declared target; lifecycle "
                    "confirmed->fixed->regressed. Requires approval=true.",
     "inputSchema": _schema({
         "target": _TARGET, "approval": _APPROVAL, "report": _STR},
         ["target", "approval"]),
     "annotations": {"readOnlyHint": False, "destructiveHint": True,
                     "openWorldHint": True},
     "handler": _tool_retest},
    {"name": "identities",
     "description": "Read-only: configured test identities "
                    "(anon/userA/userB/admin) — names/roles/env-var "
                    "names only, never credential values.",
     "inputSchema": _schema({}, []),
     "annotations": {"readOnlyHint": True, "openWorldHint": False},
     "handler": _tool_identities},
    {"name": "authz_matrix",
     "description": "DANGEROUS: replay endpoints/report requests as "
                    "each configured identity; BOLA/IDOR confirmed "
                    "only on cross-identity exposure. Requires "
                    "approval=true and scope target.",
     "inputSchema": _schema({
         "target": _TARGET, "approval": _APPROVAL,
         "endpoints": {"type": "array", "items": _STR},
         "report": _STR, "owner": _STR,
         "auth_required": {"type": "boolean"},
         "limit": {"type": "integer", "minimum": 1, "maximum": 200}},
         ["target", "approval"]),
     "annotations": {"readOnlyHint": False, "destructiveHint": True,
                     "openWorldHint": True},
     "handler": _tool_authz_matrix},
    {"name": "traffic",
     "description": "Read-only: recorded proxy/HAR/repeater/browser "
                    "exchanges (secrets redacted at capture).",
     "inputSchema": _schema({
         "limit": {"type": "integer", "minimum": 1, "maximum": 500},
         "host": _STR, "source": _STR}, []),
     "annotations": {"readOnlyHint": True, "openWorldHint": False},
     "handler": _tool_traffic},
    {"name": "oast_status",
     "description": "Read-only: OAST canary status (blind SSRF/XXE "
                    "confirm only on token-matched callback).",
     "inputSchema": _schema({}, []),
     "annotations": {"readOnlyHint": True, "openWorldHint": False},
     "handler": _tool_oast_status},
    {"name": "doctor",
     "description": "Read-only: environment self-check (platform, "
                    "tools, graph/traffic/browser, brain configured "
                    "or not — values never shown).",
     "inputSchema": _schema({"ping": {"type": "boolean",
                                      "description": "Live-ping the "
                                                     "configured LLM "
                                                     "(default false)."}},
                            []),
     "annotations": {"readOnlyHint": True, "openWorldHint": False},
     "handler": _tool_doctor},
    {"name": "ingest",
     "description": "DANGEROUS (local file read + graph write; sends "
                    "nothing): ingest nmap XML / nuclei JSONL / httpx "
                    "JSONL / ffuf JSON into the dual graph. Scanner "
                    "findings become leads only, never confirmed. "
                    "Requires approval=true; optional target scopes "
                    "which hosts are graphed.",
     "inputSchema": _schema({
         "path": {"type": "string",
                  "description": "Local scanner output file."},
         "approval": _APPROVAL,
         "format": {"type": "string",
                    "enum": ["auto", "nmap", "nuclei", "httpx", "ffuf"]},
         "target": _TARGET},
         ["path", "approval"]),
     "annotations": {"readOnlyHint": False, "destructiveHint": False,
                     "openWorldHint": False},
     "handler": _tool_ingest},
]

TOOL_NAMES = [t["name"] for t in TOOLS]
_HANDLERS = {t["name"]: t["handler"] for t in TOOLS}


def tools_list() -> list[dict]:
    return [{k: v for k, v in t.items() if k != "handler"} for t in TOOLS]


def call_tool(ctx: McpContext, name: str, args: Any) -> dict:
    """One tools/call. Tool failures are isError results, not crashes."""
    handler = _HANDLERS.get(name)
    if handler is None:
        payload = {"error": f"unknown tool {name!r}; tools: {TOOL_NAMES}"}
        return {"content": [{"type": "text",
                             "text": json.dumps(payload)}],
                "structuredContent": payload, "isError": True}
    try:
        payload = _scrub(handler(ctx, args if isinstance(args, dict)
                                 else {}))
        is_error = False
    except ToolError as e:
        payload, is_error = {"error": str(e)}, True
    except Exception as e:  # a tool bug must not kill the server
        payload = {"error": f"{type(e).__name__}: {redact_text(str(e))}"}
        is_error = True
    return {"content": [{"type": "text",
                         "text": json.dumps(payload, indent=2,
                                            default=str)}],
            "structuredContent": payload, "isError": is_error}


# ------------------------------------------------------------- JSON-RPC core

class McpServer:
    def __init__(self, ctx: McpContext | None = None) -> None:
        self.ctx = ctx or McpContext()
        self.initialized = False
        self.protocol_version = DEFAULT_PROTOCOL

    def handle(self, message) -> dict | list | None:
        """One JSON-RPC message -> response dict, or None (notification)."""
        if isinstance(message, list):  # batch (tolerated, answered in order)
            out = [r for r in (self.handle(m) for m in message)
                   if r is not None]
            return out or None
        if not isinstance(message, dict):
            return self._error(None, -32600, "invalid request: not an object")
        method = message.get("method")
        msg_id = message.get("id")
        params = message.get("params") or {}
        if not isinstance(params, dict):
            return self._error(msg_id, -32602, "params must be an object")
        if method is None:
            return None if msg_id is None else self._error(
                msg_id, -32600, "invalid request: no method")
        if str(method).startswith("notifications/"):
            if method == "notifications/initialized":
                self.initialized = True
            return None
        if method == "initialize":
            requested = str(params.get("protocolVersion") or "")
            self.protocol_version = requested \
                if requested in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
            self.initialized = True
            return self._result(msg_id, {
                "protocolVersion": self.protocol_version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME,
                               "version": SERVER_VERSION},
                "instructions": INSTRUCTIONS,
            })
        if method == "ping":
            return self._result(msg_id, {})
        if method == "tools/list":
            return self._result(msg_id, {"tools": tools_list()})
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not name:
                return self._error(msg_id, -32602,
                                   "tools/call needs params.name")
            return self._result(msg_id, call_tool(
                self.ctx, name, params.get("arguments") or {}))
        return self._error(msg_id, -32601, f"method not found: {method}")

    @staticmethod
    def _result(msg_id, result) -> dict:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _error(msg_id, code: int, text: str) -> dict:
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": code, "message": text}}

    # ------------------------------------------------------------ transport
    def serve_stdio(self, stdin=None, stdout=None) -> int:
        """Newline-delimited JSON-RPC on stdio (MCP local transport).

        Content-Length framed input is accepted too. stdout is
        JSON-RPC only; EOF ends the server cleanly.
        """
        stdin = stdin or sys.stdin
        stdout = stdout or sys.stdout
        buffer = getattr(stdin, "buffer", stdin)
        while True:
            line = buffer.readline()
            if not line:
                return 0
            if isinstance(line, bytes):
                line = line.decode("utf-8", "replace")
            line = line.strip()
            if not line:
                continue
            if line.lower().startswith("content-length:"):
                try:
                    length = int(line.split(":", 1)[1].strip())
                except ValueError:
                    continue
                # Skip remaining headers, then read the body.
                while True:
                    header = buffer.readline()
                    if isinstance(header, bytes):
                        header = header.decode("utf-8", "replace")
                    if not header or not header.strip():
                        break
                body = buffer.read(length)
                if isinstance(body, bytes):
                    body = body.decode("utf-8", "replace")
                line = (body or "").strip()
                if not line:
                    continue
            try:
                message = json.loads(line)
            except ValueError:
                response = self._error(None, -32700, "parse error")
            else:
                response = self.handle(message)
            if response is not None:
                stdout.write(json.dumps(response) + "\n")
                stdout.flush()


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(
        prog="zeroday mcp",
        description="MCP server over stdio (JSON-RPC): hunt/coverage/"
                    "graph/findings/replay/retest/identities/"
                    "authz_matrix/traffic/oast_status/doctor/ingest. "
                    "Dangerous tools require approval=true + scope "
                    "target. stdout is JSON-RPC only.")
    ap.add_argument("--graph-db", metavar="PATH")
    ap.add_argument("--traffic-db", metavar="PATH")
    ap.add_argument("--report", metavar="PATH",
                    help="default hunt report for findings/replay/retest")
    ap.add_argument("--out", "-o", default="./reports/mcp",
                    help="where hunt/retest reports are written")
    args = ap.parse_args(argv)
    print(f"[*] zeroday MCP server on stdio ({len(TOOLS)} tools; "
          "dangerous tools need approval=true + scope target)",
          file=sys.stderr)
    ctx = McpContext(graph_db=args.graph_db, traffic_db=args.traffic_db,
                     report=args.report, out_dir=args.out)
    try:
        return McpServer(ctx).serve_stdio()
    except KeyboardInterrupt:
        return 130
