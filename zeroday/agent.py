"""Pentest engine: reasoning -> decision -> attack -> report.

The three-engine loop:

1. **Recon** — passive fingerprinting, WAF/CDN, optional external toolchain,
   endpoint enumeration, and input-surface extraction (unchanged).
2. **Reasoning** — ``ReasoningEngine`` turns recon into a target model and a set
   of falsifiable hypotheses (rule-based, optionally augmented by the LLM).
3. **Decision** — ``DecisionEngine`` scores the hypotheses and emits an ordered
   attack plan with a rationale per step.
4. **Attack** — ``AttackEngine`` executes the plan through evidence-capturing
   modules, producing ``Finding`` objects with reproducible request/response.
5. **Report** — JSON + Markdown + HTML + transcript, now including the OWASP
   coverage map and the full reasoning/decision trace.

The loop runs to completion without human check-ins; the LLM layer is optional
and fail-closed (deterministic reasoning runs when no key is configured).
"""

from __future__ import annotations

import json
import os
import re
import threading
from dataclasses import asdict
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .attack import AttackContext, AttackEngine
from .browser import Browser
from .engine import DecisionEngine, Hypothesis, ReasoningEngine
from .enumeration import COMMON_PATHS, enumerate_endpoints
from .findings import (Finding, attach_evidence_bundle, build_poc,
                       redact_headers, redact_text, redact_url, sort_findings)
from .http_client import HttpClient
from .knowledge import KnowledgeStore, normalize_endpoint
from .learning import GENERIC_SIG, LearningEngine, stack_signature
from .llm import LLM, LLMRouter
from .raw_http import RawHTTP
from .recon import recon
from .report import to_html, to_json, to_markdown
from .research import ResearchEngine
from .scope import Scope
from .session import Session
from .skills import SkillLibrary
from .toolchain import collect as collect_toolchain
from .waf import detect_waf


def _feed_detail(findings) -> str:
    """Feed wording: confirmed/lead/hardening counted separately —
    a module that produced only leads must not read as 'N findings'
    next to confirmed vulnerabilities."""
    from .validation import classify
    counts = {"confirmed": 0, "lead": 0, "hardening": 0}
    for f in findings or []:
        cls = getattr(f, "classification", None) or classify(f)
        counts[cls if cls in counts else "lead"] += 1
    parts = [f"{counts[k]} {k}" for k in
             ("confirmed", "lead", "hardening") if counts[k]]
    return "finding(s): " + ", ".join(parts) if parts else "no findings"


def _is_ip(host: str) -> bool:
    """True for a dotted-quad IPv4 (and rough IPv6) literal — not a domain."""
    import re as _re
    if _re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return True
    return ":" in host


def _signature(body: str) -> str:
    """A stable, distinctive substring from an evidence body, used to re-match."""
    b = (body or "").strip()
    if not b:
        return ""
    runs = re.findall(r"[A-Za-z0-9_/\.\-]{8,}", b)
    if runs:
        return max(runs, key=len)[:40]
    return b[:40]


def _reproduced(ev, new_status, new_body) -> bool:
    """True when a re-issued request still demonstrates the finding.

    Strict on purpose: an exact status match, or the captured evidence's
    signature substring still present in the new response. No "same status
    class" leniency — that would let a generic SPA 200 pass a dead finding.
    """
    if new_status is None:
        return False
    if ev.status is not None and new_status == ev.status:
        return True
    sig = _signature(getattr(ev, "response_body", "") or "")
    if sig and sig in (new_body or ""):
        return True
    return False


def _skill_for_rows(rows: list[dict]) -> str:
    from .hermes_report import skill_for_rows
    return skill_for_rows(rows)


class PentestAgent:
    def __init__(
        self,
        target: str,
        *,
        rate_limit: float = 0.15,
        timeout: float = 10.0,
        verify_tls: bool = False,
        max_depth: int = 1,
        out_dir: str = ".",
        llm: LLM | LLMRouter | None = None,
        use_toolchain: bool = True,
        scope_file: str | None = None,
        include_subdomains: bool = True,
        extra_allowed_hosts: list[str] | None = None,
        excluded_hosts: list[str] | None = None,
        wordlist: str | None = None,
        enable_smuggling: bool = True,
        enable_race: bool = True,
        enable_browser: bool = True,
        max_waves: int = 2,
        skills_dir: str | None = None,
        skill_state_dir: str | None = None,
        knowledge_db: str | None = None,
        auto_skill: bool = True,
        verify_findings: bool = False,
        enable_learning: bool = True,
        enable_research: bool = True,
        enable_exploit: bool = True,
        focus: str | None = None,
        auth_creds: str | None = None,
        use_fleet: bool = False,
        source_dir: str | None = None,
        on_event=None,
        graph_db: str | None = None,
        enable_graph: bool = True,
        resume: bool = False,
        workers: int = 5,
        rate_rps: float | None = None,
        burst: int | None = None,
        jitter: float = 0.05,
        max_requests: int | None = None,
        max_time: float | None = None,
        max_tokens: int | None = None,
        budget=None,
        governor=None,
        ledger_db: str | None = None,
        enable_ledger: bool = True,
        max_frontier_rounds: int = 10,
        planner_db: str | None = None,
        enable_planner: bool = True,
        max_planner_dispatches: int = 24,
        planner_debounce_s: float = 2.0,
        exact_scope_hosts: list[str] | None = None,
        enable_brain: bool = True,
        brain_approval=None,
        brain_max_requests: int = 220,
    ) -> None:
        self.target = target
        self.rate_limit = rate_limit
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.use_fleet = use_fleet
        self.source_dir = source_dir
        # Optional UI event hook: called as on_event(phase_key, label) from
        # _phase so a TUI can render real engine progress (deck activity tree).
        self.on_event = on_event
        self._emit_lock = threading.Lock()
        # Phase 6: bounded parallelism + noise governor + budgets.
        # workers=1 is the classic serial hunt; default 5 = five specialists
        # latency while the SHARED governor caps total req/s per host, so
        # parallelism never multiplies noise. rate_rps overrides the
        # legacy rate_limit spacing (0.15s -> ~6.7 req/s).
        self.workers = max(1, int(workers or 1))
        from .governor import Budget, NoiseGovernor
        if governor is None:
            rate = rate_rps if rate_rps is not None else (
                1.0 / rate_limit if rate_limit and rate_limit > 0 else None)
            governor = NoiseGovernor(rate, burst=burst, jitter=jitter,
                                     on_event=self._governor_event)
        self.governor = governor
        if budget is None:
            budget = Budget(max_requests=max_requests, max_time=max_time,
                            max_tokens=max_tokens,
                            on_event=self._governor_event)
        elif getattr(budget, "on_event", None) is None:
            budget.on_event = self._governor_event
        self.budget = budget
        self.client = HttpClient(target, rate_limit=rate_limit,
                                 timeout=timeout, verify_tls=verify_tls,
                                 governor=governor, budget=budget)
        self.raw = RawHTTP(target, timeout=timeout, verify_tls=verify_tls,
                           budget=budget)
        if llm is not None:
            setter = getattr(llm, "set_budget", None)
            if callable(setter):
                setter(budget)
            else:
                try:
                    llm.budget = budget
                except Exception:
                    pass
        self.max_depth = max_depth
        self.out_dir = out_dir
        self.llm = llm
        self.use_toolchain = use_toolchain
        self.scope_file = scope_file
        # The engagement scope is built once and bound to the HTTP client, so
        # every request — including LLM-driven ones — is checked against the
        # resolved address at dial time (DNS-rebinding safe), not just matched
        # as a string. A scope file widens the allowed set with extra hosts.
        extra_allowed: list[str] = []
        if scope_file:
            try:
                with open(scope_file, encoding="utf-8") as fh:
                    extra_allowed = [ln.strip() for ln in fh
                                     if ln.strip() and not ln.lstrip().startswith("#")]
            except OSError:
                extra_allowed = []
        # Conversational scope (chat "only microsoft.com, don't touch
        # admin.…") arrives as include_subdomains/extra/excluded and is
        # baked into the one Scope every request/command is checked
        # against. Exact-host scope means subdomains are NOT attacked.
        extra_allowed = extra_allowed + list(extra_allowed_hosts or [])
        self.scope = Scope.from_target(
            target, extra_allowed=extra_allowed,
            include_subdomains=include_subdomains,
            excluded=list(excluded_hosts or []))
        if exact_scope_hosts:
            # Conversational exact-host scope: ONLY these hosts, even
            # loopback aliases (127.0.0.1 != localhost) are refused.
            self.scope.exact_hosts = frozenset(
                str(h).strip().lower() for h in exact_scope_hosts
                if str(h).strip())
        self.client.scope = self.scope
        # Built-in OAST canary: blind SSRF/XXE confirm ONLY on a
        # token-matched callback. Loopback listener; external base via
        # ZERODAY_OAST_BASE_URL for real engagements. Started lazily on
        # first probe (new_probe), callbacks stream to the live feed.
        self.oast = None
        try:
            from .oast import OastServer, oast_enabled
            if oast_enabled():
                self.oast = OastServer(on_callback=self._oast_callback)
        except Exception:
            self.oast = None
        self.wordlist = wordlist
        self.enable_smuggling = enable_smuggling
        self.enable_race = enable_race
        self.enable_browser = enable_browser
        self.max_waves = max_waves
        self.enable_brain = enable_brain
        self.brain_approval = brain_approval
        self.brain_max_requests = brain_max_requests
        self.brain_result = None
        self.auto_skill = auto_skill
        self.verify_findings = verify_findings
        self.enable_learning = enable_learning
        self.enable_research = enable_research
        # Exploitation: escalate confirmed findings to demonstrated impact
        # (SQLi->dump, SSTI->RCE, CMDi->exec, XSS->session theft).
        self.enable_exploit = enable_exploit
        # Deep-target mode: a bug-class key from taxonomy.TAXONOMY or a single
        # module name; when set, the attack plan is restricted to that class.
        self.focus = focus
        # Operator-supplied credentials ("user:pass") — login as a real user
        # instead of relying on self-registration alone.
        self.auth_creds = auth_creds
        self.browser: Browser | None = Browser(target) if enable_browser else None
        self.session: Session | None = None
        self.findings: list[Finding] = []
        # Coverage ledger: per-module execution record so the report can prove
        # what ran, what produced findings, and what was skipped (and why).
        self._module_ledger: dict[str, dict] = {}
        # White-box hypotheses queued by --source (merged in enumerate_phase).
        self._sast_hypotheses: list[dict] = []
        # Self-improvement: a durable skill library + a cross-run knowledge store.
        self.skills = SkillLibrary(
            skills_dirs=[skills_dir] if skills_dir else None,
            state_dir=skill_state_dir,
        )
        self.knowledge = KnowledgeStore(db_path=knowledge_db)
        # Learning engine (cross-engagement memory) and research engine
        # (knows how/when to look things up). Research is built lazily in
        # research_phase() so --no-research costs nothing.
        self.learning = LearningEngine(self.knowledge) if enable_learning else None
        # Lite dual graph (phase 4): asset + exploration graph in SQLite
        # (~/.zeroday/graph.db, ZERODAY_GRAPH_DB / graph_db override,
        # ZERODAY_GRAPH=off disables). Best-effort: a graph failure
        # never fails a hunt. ``resume`` skips already-covered
        # endpoint+module pairs recorded by earlier hunts.
        self.resume = bool(resume)
        self.graph = None
        self.hunt_id: str | None = None
        if enable_graph:
            try:
                from .graph import DualGraph, graph_enabled
                if graph_enabled():
                    self.graph = DualGraph(graph_db)
                    goal = (f"hunt {target}"
                            + (f" focus={focus}" if focus else "")
                            + (" (resume)" if self.resume else ""))
                    self.hunt_id = self.graph.start_hunt(target, goal=goal)
                    self.graph.record_surface(target)
            except Exception:
                self.graph = None
                self.hunt_id = None
        self.research: ResearchEngine | None = None
        # Capability ledger + trace store (persisted; best-effort like the
        # graph — a ledger failure never fails a hunt).
        self.ledger = None
        if enable_ledger:
            try:
                from .ledger import CapabilityLedger
                self.ledger = CapabilityLedger(ledger_db)
            except Exception:
                self.ledger = None
        # Coverage-frontier termination state: cells are
        # (endpoint path × risk module × authenticated?) with states
        # untested|tested|resolved|stalled. The hunt may not terminate
        # while untested cells remain and budget allows dispatch.
        self.max_frontier_rounds = max(1, int(max_frontier_rounds))
        self._frontier_cells: dict[tuple, str] = {}
        self._frontier_modules: list[str] = []
        # Event-driven planner (scorecard #12): persistent todo/intent
        # queue (~/.zeroday/planner.db, ZERODAY_PLANNER_DB / planner_db
        # override, ZERODAY_PLANNER=off disables). Confirmed findings
        # enqueue follow-up intents mid-hunt (SQLi->schema, auth->
        # identity-diff, creds->login, new endpoint->frontier); the
        # planner dispatches them between waves and vetoes termination
        # while non-trivial intents remain. Best-effort like the graph:
        # a planner failure never fails a hunt, and dispatch runs
        # through the same scope-gated paths as every other phase.
        self.planner = None
        self._planner_trace: list[dict] = []
        if enable_planner:
            try:
                from .planner import Planner, TodoStore, planner_enabled
                if planner_enabled():
                    self.planner = Planner(
                        TodoStore(planner_db),
                        self.hunt_id or "",
                        target,
                        debounce_s=planner_debounce_s,
                        max_dispatches=max_planner_dispatches,
                        on_event=self._emit)
                    if not self.hunt_id:
                        self.hunt_id = self.planner.hunt_id
            except Exception:
                self.planner = None
        self._known_paths: set[str] = set()
        # Templated surface identity (/users/1 == /users/2 == the
        # placeholder /users/<id>): frontier cells exist per template,
        # so ID variants and placeholder paths never spawn a fresh
        # round of every risk module (the /users/<id>/{id}/{id}…
        # chain that took the demo hunt to 14k requests).
        self._known_templates: set[str] = set()
        self._frontier_covered_templates: set[tuple] = set()
        self._selected_skills: list[dict] = []
        self._skill_outcomes_recorded = False
        # Cross-worker trace consult: identical module+surface+auth
        # dispatches within one hunt are not repeated.
        self._dispatched_signatures: set[tuple] = set()
        # Dispatch dedupe registry (speed): what each module has
        # already been dispatched against, per actor (authenticated?).
        # (module, auth) -> {(path, method): {params dispatched}}.
        # A later dispatch (pivot/planner/frontier) whose surface is a
        # subset is skipped; a partially-new surface is narrowed to
        # the uncovered rows only. Coverage is recorded only when a
        # module completes without stalling, so an errored module is
        # never counted as having covered its surface.
        self._module_coverage: dict[tuple, dict[tuple, set]] = {}
        # Paths each module actually requested on the wire (transcript
        # truth), used to resolve frontier cells a module already
        # probed via its own hardcoded sweep.
        self._module_requested: dict[str, set[str]] = {}
        self._dedupe_stats: dict[str, int] = {
            "skipped_dispatches": 0,
            "narrowed_dispatches": 0,
            "frontier_cells_resolved_by_coverage": 0,
            "placeholder_paths_ignored": 0,
            "template_variant_paths_ignored": 0,
        }
        self._stack_sig = GENERIC_SIG
        self.info: dict = {
            "tech": [],
            "headers": {},
            "tls": None,
            "waf": [],
            "public_files": [],
            "endpoints": [],
            "surface": [],
            "toolchain": {},
        }

    # ------------------------------------------------------------- graph

    def _graph_write(self, fn) -> None:
        """Best-effort dual-graph write; never breaks a hunt."""
        graph = getattr(self, "graph", None)
        if graph is None:
            return
        try:
            fn(graph)
        except Exception:
            pass

    def _record_graph_surface(self) -> None:
        endpoints = list(self.info.get("endpoints") or [])
        surface = list(self.info.get("surface") or [])
        self._graph_write(lambda g: g.record_surface(
            self.target, endpoints=endpoints, surface=surface))

    def _graph_coverage(self) -> dict | None:
        graph = getattr(self, "graph", None)
        if graph is None:
            return None
        try:
            return graph.coverage(self.target)
        except Exception:
            return None

    def _emit_coverage(self, label: str = "") -> None:
        cov = self._graph_coverage()
        if cov is None:
            return
        self._emit({"type": "coverage",
                    "text": f"🗺 coverage {cov['pct']}% "
                            f"({cov['cells_tested']}/{cov['cells_total']} "
                            f"endpoint×module cells)"
                            + (f" · {label}" if label else ""),
                    "pct": cov["pct"]})

    # ------------------------------------------------- ledger / frontier

    def _ledger_write(self, fn) -> None:
        ledger = getattr(self, "ledger", None)
        if ledger is None:
            return
        try:
            fn(ledger)
        except Exception:
            pass

    def _trace(self, worker: str, kind: str, text: str,
               endpoint: str = "") -> None:
        self._ledger_write(lambda led: led.record_trace(
            worker=worker, kind=kind, text=text, target=self.target,
            hunt_id=self.hunt_id, endpoint=endpoint))

    def _auth_flag(self) -> bool:
        return bool(getattr(getattr(self, "session", None),
                            "authenticated", False))

    def _ensure_dedupe_state(self) -> None:
        """Lazy-init dedupe state (agents built via __new__ in tests
        and partial construction must not crash dispatch)."""
        d = self.__dict__
        d.setdefault("_known_templates", set())
        d.setdefault("_frontier_covered_templates", set())
        d.setdefault("_module_coverage", {})
        d.setdefault("_module_requested", {})
        d.setdefault("_dedupe_stats", {
            "skipped_dispatches": 0,
            "narrowed_dispatches": 0,
            "frontier_cells_resolved_by_coverage": 0,
            "placeholder_paths_ignored": 0,
            "template_variant_paths_ignored": 0,
        })

    @staticmethod
    def _template_path(path: str) -> str:
        """Surface-template identity: ID-like segments collapse.

        ``/api/v1/users/1``, ``/api/v1/users/2`` and the placeholder
        ``/api/v1/users/<id>`` are one surface template — a module run
        against one representative has covered the template (IDOR-style
        modules enumerate IDs inside their own run). Version segments
        (``v1``/``v2``) and ordinary names stay distinct.
        """
        path = (path or "/").rstrip("/") or "/"
        out = []
        for seg in path.split("/"):
            if not seg:
                out.append(seg)
            elif seg.isdigit() or (
                    len(seg) >= 2 and seg[0] in "<{"
                    and seg[-1] in ">}") or re.fullmatch(
                    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", seg) or (
                    len(seg) >= 16
                    and re.fullmatch(r"[0-9a-fA-F]+", seg)):
                out.append("{id}")
            else:
                out.append(seg)
        return "/".join(out) or "/"

    @staticmethod
    def _is_placeholder_path(path: str) -> bool:
        """True for non-concrete paths (``/users/<id>``, ``/x/{id}``).

        A placeholder is a template annotation, not requestable
        surface: seeding frontier cells for it makes modules append
        their own ID segment, minting ``/users/<id>/{id}``, then
        ``/{id}/{id}``… — one fresh 36-module round per round,
        forever. Wave-1 surface is untouched; only frontier seeding
        and late-path discovery ignore placeholders.
        """
        return any(len(seg) >= 2 and seg[0] in "<{"
                   and seg[-1] in ">}"
                   for seg in (path or "").split("/"))

    def _cell_already_covered(self, path: str, module: str) -> str | None:
        """Frontier state if prior module coverage already covers this
        cell, else None. Wire truth first (module actually requested
        the path in an earlier dispatch — e.g. its hardcoded sweep),
        then dispatch coverage (module was dispatched over the path
        and chose its probes; same 'resolved' semantics on_module
        already applies). Actor is not distinguished here: the cell's
        auth flag is a seed-time snapshot, not a distinct identity —
        identity-diff is the auth-differential mechanism."""
        if path in self._module_requested.get(module, ()):
            return "tested"
        for (name, _auth), cov in self._module_coverage.items():
            if name == module and any(p == path for (p, _m) in cov):
                return "resolved"
        return None

    def _frontier_seed(self, paths, modules) -> int:
        """Add untested cells for (path × risk module × actor). Returns
        how many new *untested* cells were created.

        Placeholder paths never seed cells, ID variants of an
        already-seeded template do not re-seed, and cells a module
        already covered (dispatch or wire) seed as tested/resolved —
        the frontier only dispatches genuinely untested surface.
        """
        from .graph import normalize_path
        self._ensure_dedupe_state()
        auth = self._auth_flag()
        added = 0
        for module in modules or []:
            if module not in self._frontier_modules:
                self._frontier_modules.append(module)
        for raw in paths or []:
            path = normalize_path(raw)
            if self._is_placeholder_path(path):
                self._dedupe_stats["placeholder_paths_ignored"] += 1
                continue
            template = self._template_path(path)
            self._known_paths.add(path)
            self._known_templates.add(template)
            for module in self._frontier_modules:
                key = (path, module, auth)
                if key in self._frontier_cells:
                    continue
                tkey = (template, module, auth)
                if tkey in self._frontier_covered_templates:
                    # Another concrete ID of this template already
                    # has (or had) a cell for this module.
                    self._dedupe_stats[
                        "template_variant_paths_ignored"] += 1
                    continue
                self._frontier_covered_templates.add(tkey)
                covered_state = self._cell_already_covered(path, module)
                if covered_state:
                    self._frontier_cells[key] = covered_state
                    self._dedupe_stats[
                        "frontier_cells_resolved_by_coverage"] += 1
                else:
                    self._frontier_cells[key] = "untested"
                    added += 1
        return added

    def frontier_snapshot(self) -> dict:
        cells = getattr(self, "_frontier_cells", {}) or {}
        counts: dict[str, int] = {}
        for state in cells.values():
            counts[state] = counts.get(state, 0) + 1
        return {
            "cells_total": len(cells),
            "untested": counts.get("untested", 0),
            "tested": counts.get("tested", 0),
            "resolved": counts.get("resolved", 0),
            "stalled": counts.get("stalled", 0),
            "known_paths": len(getattr(self, "_known_paths", set()) or set()),
            "risk_modules": list(getattr(self, "_frontier_modules", []) or []),
            "untested_sample": [
                {"path": p, "module": m, "authenticated": a}
                for (p, m, a), s in sorted(cells.items())
                if s == "untested"][:20],
            "dedupe": dict(getattr(self, "_dedupe_stats", {}) or {}),
        }

    def _emit_frontier(self, label: str = "") -> None:
        snap = self.frontier_snapshot()
        self._emit({"type": "frontier",
                    "text": f"🧭 frontier {snap['untested']} untested cell(s) "
                            f"of {snap['cells_total']} "
                            f"({snap['known_paths']} path(s) × "
                            f"{len(snap['risk_modules'])} risk module(s))"
                            + (f" · {label}" if label else ""),
                    "frontier": snap})

    def _discover_new_paths(self, extra_findings=None) -> list[str]:
        """Surface discovered during a wave: finding endpoints and
        endpoints modules added to info. Credible discovery only —
        probed-and-404 paths from the transcript are not surface."""
        from .graph import normalize_path
        self._ensure_dedupe_state()
        info = getattr(self, "info", None) or {}
        candidates = [str(p) for p in (info.get("endpoints") or [])]
        candidates += [str(getattr(f, "endpoint", "") or "")
                       for f in list(getattr(self, "findings", []) or [])
                       + list(extra_findings or [])]
        new = []
        for raw in candidates:
            if not raw:
                continue
            # Only in-scope paths join the frontier.
            if "://" in raw:
                host = urlsplit(raw).hostname or ""
                if host and host != (urlsplit(self.target).hostname or ""):
                    continue
            path = normalize_path(raw)
            # Placeholder templates (/users/<id>) are not concrete
            # surface, and an ID variant of a known template
            # (/users/2 after /users/1) is not new surface either —
            # both used to mint a fresh frontier round per round.
            if self._is_placeholder_path(path):
                self._dedupe_stats["placeholder_paths_ignored"] += 1
                continue
            if path not in self._known_paths and \
                    self._template_path(path) in self._known_templates:
                self._dedupe_stats[
                    "template_variant_paths_ignored"] += 1
                self._known_paths.add(path)
                continue
            if path not in self._known_paths and \
                    not re.search(r"\.(js|css|png|jpe?g|gif|svg|ico|woff2?)$",
                                  path):
                new.append(path)
        new = sorted(set(new))[:25]
        if new:
            for path in new:
                if path not in (info.get("endpoints") or []):
                    info.setdefault("endpoints", []).append(path)
                surface = info.setdefault("surface", [])
                if not any(isinstance(r, dict) and r.get("path") == path
                           for r in surface):
                    surface.append({"method": "GET", "path": path,
                                    "params": []})
            added = self._frontier_seed(new, self._frontier_modules)
            self._decide(
                f"frontier: {len(new)} late-discovered path(s) "
                f"({', '.join(new[:5])}) added {added} untested cell(s) — "
                f"termination vetoed until dispatched or budget spent")
            self._trace("frontier", "frontier",
                        f"late-discovered paths {new} added {added} cells")
            self._emit_frontier("late discovery")
            # Planner: each late path is also a frontier intent, so
            # the replan queue (not just the cell grid) records that
            # termination is vetoed until it is dispatched.
            planner = getattr(self, "planner", None)
            if planner is not None:
                try:
                    for path in new:
                        planner.observe_endpoint(path)
                except Exception:
                    pass
        return new

    def frontier_phase(self, modules: list[str] | None = None) -> dict:
        """Coverage-frontier termination gate.

        Dispatches untested (path × risk-module) cells — grouped by
        module over exactly its untested paths — until the frontier is
        empty, the round cap is hit, or the budget stops the hunt
        (BudgetExceeded propagates to the wrap-up). New surface
        discovered by a frontier wave extends the frontier and the loop
        continues: the hunt ends because the frontier is empty, not
        because a wave happened to add no findings.
        """
        self._ensure_dedupe_state()
        if modules:
            self._frontier_seed(sorted(self._known_paths), modules)
        rounds = 0
        while rounds < self.max_frontier_rounds:
            self._discover_new_paths()
            # Cells already covered by an earlier dispatch (wave /
            # pivot / planner — including a module's own hardcoded
            # sweep hitting the path on the wire) resolve without a
            # re-dispatch: identical module+endpoint probes are not
            # repeated just because the frontier seeded late.
            for key, state in list(self._frontier_cells.items()):
                if state != "untested":
                    continue
                covered_state = self._cell_already_covered(key[0], key[1])
                if covered_state:
                    self._frontier_cells[key] = covered_state
                    self._dedupe_stats[
                        "frontier_cells_resolved_by_coverage"] += 1
            untested: dict[str, list[str]] = {}
            for (path, module, _auth), state in \
                    sorted(self._frontier_cells.items()):
                if state == "untested":
                    untested.setdefault(module, []).append(path)
            if not untested:
                break
            self._raise_if_budget_exhausted()
            rounds += 1
            total = sum(len(v) for v in untested.values())
            self._phase("frontier",
                        f"Frontier round {rounds}: dispatching {total} "
                        f"untested cell(s) across {len(untested)} module(s)")
            self._emit_frontier(f"round {rounds}")
            # ONE dispatch for the whole round: _run_modules
            # parallelizes across workers (timing/browser/raw modules
            # still serialize) and narrows each module's ctx to its
            # own uncovered paths. The old per-module loop ran every
            # frontier round fully serially — 36 modules × ~20s a
            # round on the demo, regardless of worker count.
            paths = sorted({p for ps in untested.values() for p in ps})
            surface = [{"method": "GET", "path": p, "params": []}
                       for p in paths]
            # Preserve known params for these paths where we have them.
            known = {r.get("path"): r for r in
                     (self.info.get("surface") or [])
                     if isinstance(r, dict)}
            surface = [known.get(p, s) for p, s in zip(paths, surface)]
            result = self._run_modules(
                sorted(untested),
                self._make_ctx(surface=surface, endpoints=paths),
                label="frontier")
            existing = {(f.title, f.endpoint) for f in self.findings}
            self.findings.extend(
                f for f in result
                if (f.title, f.endpoint) not in existing)
            self._raise_if_budget_exhausted()
        snap = self.frontier_snapshot()
        snap["rounds"] = rounds
        try:
            from .decider import Decision as _Decision
            if snap["untested"] == 0:
                self._record_decision(_Decision(
                    action="stop", label="stop hunting and report",
                    because=f"surface exhausted: frontier empty "
                            f"({snap['cells_total']} cell(s) resolved); "
                            f"what remains needs a human or new surface",
                    confidence=0.9, expected_value=0.0,
                    alternatives=[{"label": "keep probing resolved cells",
                                   "why": "already tested — re-treading",
                                   "ev": 0.5}],
                    kind="stop",
                    guardrails=["untested = UNKNOWN, never safe",
                                "confirmed = proof only"]))
            else:
                self._record_decision(_Decision(
                    action="report", label="report with UNKNOWNs named",
                    because=f"{snap['untested']} frontier cell(s) remain "
                            f"untested after {rounds} round(s); budget/"
                            f"round cap, not proof of safety",
                    confidence=0.85, expected_value=3.0,
                    alternatives=[{"label": "claim the target clean",
                                   "why": "untested is UNKNOWN, never safe",
                                   "ev": 0.0}],
                    kind="stop",
                    guardrails=["untested = UNKNOWN, never safe"]))
        except Exception:
            pass
        if snap["untested"] == 0:
            self._decide("frontier empty — termination justified "
                         f"({snap['cells_total']} cell(s) resolved)")
            self._trace("frontier", "frontier",
                        f"frontier empty after {rounds} round(s); "
                        f"{snap['cells_total']} cells resolved")
        else:
            self._decide(
                f"frontier NOT empty: {snap['untested']} untested cell(s) "
                f"remain after {rounds} round(s) — untested surface is "
                f"UNKNOWN, never safe")
            self._trace("frontier", "frontier",
                        f"frontier veto unresolved: {snap['untested']} "
                        f"untested cells after {rounds} rounds")
        self._emit_frontier("termination check")
        self.info["frontier"] = snap
        return snap

    # ------------------------------------------------------- planner

    def _planner_observe(self, findings) -> None:
        """Mid-hunt findings enqueue follow-up intents immediately
        (persistent); dispatch waits for the debounced replan gate."""
        planner = getattr(self, "planner", None)
        if planner is None:
            return
        try:
            planner.observe_findings(findings)
        except Exception:
            pass  # planner must never break a hunt

    def planner_snapshot(self) -> dict:
        planner = getattr(self, "planner", None)
        if planner is None:
            return {"enabled": False}
        try:
            snap = planner.snapshot()
        except Exception:
            return {"enabled": False}
        snap["enabled"] = True
        snap["trace"] = list(getattr(self, "_planner_trace", []) or [])
        return snap

    # Steer/kill API: operator control over the intent queue mid-hunt.
    def planner_add_intent(self, kind: str, **kw):
        planner = getattr(self, "planner", None)
        return planner.add_intent(kind, **kw) if planner else None

    def planner_cancel_intent(self, intent_id: int, **kw):
        planner = getattr(self, "planner", None)
        return planner.cancel_intent(intent_id, **kw) if planner else None

    def planner_pause_intent(self, intent_id: int):
        planner = getattr(self, "planner", None)
        return planner.pause_intent(intent_id) if planner else None

    def planner_resume_intent(self, intent_id: int):
        planner = getattr(self, "planner", None)
        return planner.resume_intent(intent_id) if planner else None

    def planner_steer_intent(self, intent_id: int, **kw):
        planner = getattr(self, "planner", None)
        return planner.steer_intent(intent_id, **kw) if planner else None

    def planner_phase(self, force: bool = False) -> dict:
        """Event-driven replan: dispatch queued follow-up intents.

        Debounce/quiet gate first (``force=True`` at the termination
        gate so queued work is never lost to timing), then claim →
        dispatch → done/blocked/failed until the queue drains, the
        planner dispatch budget is spent, or the hunt budget stops
        dispatch (BudgetExceeded propagates to the wrap-up after the
        claimed intent is requeued — never stranded running).
        Findings produced by a dispatch enqueue fresh intents via
        ``_found`` and are dispatched in the same round while budget
        remains; dedupe + caps keep the loop finite.
        """
        planner = getattr(self, "planner", None)
        if planner is None:
            return {"enabled": False}
        try:
            if not planner.should_replan(force=force):
                return self.planner_snapshot()
            planner.begin_replan()
        except Exception:
            return self.planner_snapshot()
        from .governor import BudgetExceeded
        while planner.dispatch_budget_left > 0:
            self._raise_if_budget_exhausted()
            intent = planner.claim_next(owner="agent")
            if intent is None:
                break
            self._emit({
                "type": "planner",
                "text": f"🧭 planner replan: dispatch {intent.kind}"
                        f" intent #{intent.id} → {intent.endpoint}"
                        f" (prio {intent.priority}, attempt"
                        f" {intent.attempts}/{intent.max_attempts},"
                        f" from {intent.source})",
                "intent": intent.as_dict()})
            try:
                status, note, new_findings = \
                    self._dispatch_planner_intent(intent)
            except BudgetExceeded:
                planner.store.requeue(
                    intent.id, "hunt budget exhausted mid-dispatch")
                self.info["planner"] = self.planner_snapshot()
                raise
            except Exception as e:  # dispatch failure != hunt failure
                out = planner.fail(
                    intent.id, f"{type(e).__name__}: {e}")
                status = out.state if out else "failed"
                note = f"{type(e).__name__}: {e}"
                new_findings = []
            else:
                # A kill/pause that landed mid-dispatch wins: complete()
                # is a guarded transition and returns None then.
                if status == "blocked":
                    planner.block(intent.id, note)
                else:
                    planner.complete(intent.id, note)
            self._planner_trace.append({
                "intent_id": intent.id, "kind": intent.kind,
                "endpoint": intent.endpoint, "status": status,
                "note": note, "findings": len(new_findings or [])})
            self._emit({
                "type": "planner",
                "text": f"🧭 planner replan: {intent.kind} intent"
                        f" #{intent.id} {status} — {note}",
                "intent": intent.as_dict()})
            self._trace("planner", "planner",
                        f"{intent.kind} #{intent.id} {status}: {note}",
                        endpoint=intent.endpoint)
            if new_findings:
                existing = {(f.title, f.endpoint)
                            for f in self.findings}
                added = [f for f in new_findings
                         if (f.title, f.endpoint) not in existing]
                self.findings.extend(added)
                self._found(added)
        snap = self.planner_snapshot()
        self.info["planner"] = snap
        if snap.get("termination_veto"):
            self._decide(
                f"planner veto unresolved: {snap['pending']} pending /"
                f" {snap['running']} running non-trivial intent(s)"
                f" remain (dispatch budget"
                f" {snap['dispatches']}/{snap['max_dispatches']}) —"
                " untested follow-ups are UNKNOWN, never safe")
        return snap

    def _dispatch_planner_intent(self, intent):
        """Run one intent through existing scope-gated machinery.

        Returns ``(status, note, findings)`` with status done|blocked.
        Scope gates are unchanged: modules go through the scoped
        client, identity-diff through its own scope+approval gate,
        schema extraction through the exploit escalator on the scoped
        client. The planner queues; it never sends traffic itself.
        """
        kind = intent.kind
        path = intent.endpoint or "/"
        if kind == "schema_extract":
            if not getattr(self, "enable_exploit", True):
                return ("blocked",
                        "exploitation disabled (--no-exploit)", [])
            fid = (intent.payload or {}).get("finding_id")
            targets = [f for f in self.findings
                       if fid and getattr(f, "stable_id", "") == fid]
            if not targets:
                from .planner import path_only as _po
                targets = [f for f in self.findings
                           if _po(getattr(f, "endpoint", "")) == path
                           and getattr(f, "confidence", "")
                           == "confirmed"]
            if not targets:
                return ("blocked",
                        "source SQLi finding no longer present", [])
            from .exploit import exploit_findings
            escalations = exploit_findings(
                self.client, targets, session=self.session,
                browser=self.browser)
            if escalations:
                # Proven here mid-hunt: the fixed exploit phase must
                # not re-dump the same schema later.
                for f in targets:
                    if "planner:schema-proven" not in (f.tags or []):
                        f.tags.append("planner:schema-proven")
            return ("done",
                    f"schema extraction attempted on {path}:"
                    f" {len(escalations)} escalation(s) proven"
                    if escalations else
                    f"schema extraction attempted on {path}: no"
                    " escalation landed (original finding stands)",
                    escalations)
        if kind == "identity_diff":
            from .identities import (load_identities,
                                     requests_from_endpoints,
                                     run_authz_matrix)
            endpoints = [path] + [p for p in
                                  (self.info.get("endpoints") or [])
                                  if p != path][:7]
            requests = requests_from_endpoints(self.target, endpoints)
            result = run_authz_matrix(
                self.target, requests, load_identities(),
                approved=False,
                on_event=lambda ev: self._emit(ev))
            if result.error:
                return ("blocked", f"identity-diff: {result.error}", [])
            return ("done",
                    f"identity-diff replayed {len(requests)} request(s)"
                    f" × {len(result.identities)} identities:"
                    f" {len(result.findings)} finding(s)",
                    list(result.findings))
        if kind == "frontier_expand":
            # Coalesce: one frontier dispatch covers every pending
            # frontier intent's path (cells are seeded together).
            planner = self.planner
            siblings = [i for i in planner.store.list_intents(
                planner.hunt_id, state="pending",
                kind="frontier_expand") if i.id != intent.id]
            paths = sorted({path} | {i.endpoint for i in siblings})
            if self._frontier_modules:
                self._frontier_seed(paths, self._frontier_modules)
            snap = self.frontier_phase()
            for sib in siblings:
                claimed = planner.store.claim(sib.id, owner="agent")
                if claimed is not None:
                    planner.complete(
                        sib.id, f"coalesced into frontier dispatch"
                                f" for intent #{intent.id}")
            return ("done",
                    f"frontier dispatched for {len(paths)} late path(s)"
                    f" ({', '.join(paths[:5])});"
                    f" {snap['untested']} untested cell(s) remain", [])
        if kind == "login_attempt":
            if getattr(getattr(self, "session", None),
                       "authenticated", False):
                return ("done",
                        "already authenticated — discovered-credential"
                        " login not needed", [])
            surface = [{"method": "POST", "path": path, "params": []}]
            result = self._run_modules(
                ["default_credentials", "login_harvest"],
                self._make_ctx(surface=surface, endpoints=[path]),
                label="planner")
            return ("done",
                    f"credential login modules dispatched at {path}:"
                    f" {len(result)} finding(s)", result)
        if kind in ("module", "modules"):
            names = [str(m) for m in
                     (intent.payload or {}).get("modules") or []]
            if not names:
                return ("blocked",
                        "operator module intent names no modules", [])
            surface = [{"method": "GET", "path": path, "params": []}]
            result = self._run_modules(
                names, self._make_ctx(surface=surface, endpoints=[path]),
                label="planner")
            return ("done",
                    f"operator modules {', '.join(names)} dispatched"
                    f" at {path}: {len(result)} finding(s)", result)
        return ("blocked", f"no dispatcher for intent kind {kind!r}", [])

    def _governor_event(self, event: dict) -> None:
        self._emit(event)

    def _budget_snapshot(self) -> dict:
        budget = getattr(self, "budget", None)
        snap = budget.snapshot() if budget is not None else {}
        governor = getattr(self, "governor", None)
        if governor is not None:
            snap["governor"] = governor.snapshot()
        snap["workers"] = getattr(self, "workers", 1)
        return snap

    def _raise_if_budget_exhausted(self) -> None:
        """Between phases: a spent request/time budget stops the hunt
        (wrap-up report), instead of starting another wave. Token
        exhaustion alone does not stop a hunt — the LLM degrades to
        deterministic mode and the engine keeps working."""
        budget = getattr(self, "budget", None)
        if budget is None:
            return
        from .governor import BudgetExceeded
        if budget.max_requests is not None \
                and budget.requests >= budget.max_requests:
            raise BudgetExceeded(
                "requests",
                f"{budget.requests} >= {budget.max_requests} requests")
        budget.check_time()

    def _emit_budget(self, label: str = "") -> None:
        budget = getattr(self, "budget", None)
        if budget is None:
            return
        self._emit({"type": "budget",
                    "text": "💰 " + budget.usage_line()
                            + (f" · {label}" if label else ""),
                    "usage": budget.snapshot()})

    # ------------------------------------------------------------------ run

    def run(self) -> dict:
        """Run the full engagement (the one-shot pipeline).

        The same steps are exposed as granular methods (``recon_phase``,
        ``enumerate_phase``, ``plan_phase``, ``attack_phase``, ``pivot_phase``,
        ``finalize``) so the interactive agent shell can drive them individually
        as tools rather than as a fixed batch.
        """
        import time as _time
        _started = _time.time()
        self._hermes_finalized_key = None
        self.info["decisions"] = []
        from .governor import BudgetExceeded
        governor = getattr(self, 'governor', None)
        if governor is not None:
            self._emit({'type': 'governor', 'text': '🐌 ' + governor.describe()
                        + f" · workers {getattr(self, 'workers', 1)}"})
        self._emit_budget('hunt start')
        try:
            self.recon_phase()
            # Senior-hacker order: before attacking, research what this stack is
            # already known to suffer from (fingerprint CVEs). Research is
            # fail-closed — offline degrades to a note, never a failed run.
            self._stack_sig = stack_signature(self.info, self.target)
            self.research_phase()
            self.enumerate_phase()
            self.brain_phase()
            plan = self.plan_phase()
            self.attack_phase(plan)
            self._raise_if_budget_exhausted()

            # Event-driven replan: confirmed wave-1 findings already
            # queued follow-up intents mid-hunt (SQLi->schema, auth->
            # identity-diff, creds->login, new endpoint->frontier).
            # Dispatch them now, debounced/coalesced, instead of
            # waiting for a fixed later phase to happen to cover them.
            self.planner_phase()
            self._raise_if_budget_exhausted()

            # Iterative loop: turn what wave 1 found into targeted follow-ups and
            # re-attack, until a wave adds no new findings or the budget is spent.
            for wave in range(2, self.max_waves + 1):
                before = len(self.findings)
                self._phase("pivot", f"Pivot: wave {wave} — targeted follow-ups from findings")
                self.pivot_phase()
                # Pivot findings enqueue intents too; replan between
                # waves so a pivot-proven SQLi gets its schema intent
                # dispatched while the hunt is still warm.
                self.planner_phase()
                if len(self.findings) == before:
                    self._log(f"    [pivot] wave {wave}: no new findings — converged")
                    break

            # Planner termination veto: pivot convergence does NOT end
            # the hunt while non-trivial intents remain queued. Force
            # the replan (debounce may delay, never lose) and dispatch
            # before the frontier gate.
            self._raise_if_budget_exhausted()
            self.planner_phase(force=True)

            # Coverage-frontier termination veto: pivot convergence does
            # NOT end the hunt while untested surface×risk cells remain
            # (including paths discovered late by the waves). Dispatch
            # until the frontier is empty or the budget is spent.
            self._raise_if_budget_exhausted()
            self.frontier_phase()

            # Never assume safe: when waves confirm nothing, research deeper
            # instead of writing a clean bill. Also research uncharted techniques
            # for confirmed findings before chaining them.
            self._raise_if_budget_exhausted()
            self.post_research_phase()

            # Exploit chaining: take confirmed findings one authorized step further
            # (bounded impact proofs), then compose multi-bug chains — the tiny
            # bugs that, together, make the big one.
            self._raise_if_budget_exhausted()
            self.chain_phase()
            self._raise_if_budget_exhausted()

            # Exploitation: escalate every confirmed finding to demonstrated
            # impact — dump the schema behind the SQLi, execute code behind the
            # SSTI, prove the session theft behind the XSS. A scanner reports the
            # door is unlocked; a pentester walks through it.
            self.exploit_phase()

            # Chaining/exploitation can reveal new surface too — the
            # frontier gets the last word before the report.
            if self.frontier_snapshot()["untested"] or \
                    self._discover_new_paths():
                self._raise_if_budget_exhausted()
                self.frontier_phase()

            # Final planner gate: chain/exploit/frontier findings may
            # have queued late intents. Dispatch before termination;
            # anything left non-trivial is a recorded veto (UNKNOWN),
            # and trivial/paused/blocked leftovers never hold the
            # hunt open.
            self._raise_if_budget_exhausted()
            self.planner_phase(force=True)
            if self.frontier_snapshot()["untested"]:
                self._raise_if_budget_exhausted()
                self.frontier_phase()

        except BudgetExceeded as e:
            # Graceful wrap-up: stop dispatching, keep every finding so
            # far, and still produce the full report (budget section
            # shows exactly what was spent and what was cut short).
            self.info['budget_wrap_up'] = {
                'kind': e.kind, 'detail': e.detail,
                'note': 'hunt stopped early: budget exhausted; '
                        'untested surface is UNKNOWN, never safe'}
            self._log(f"    [budget] {e} — wrapping up with findings so far")
            self._emit({'type': 'budget',
                        'text': f"⛔ {e} — wrapping up, report next"})
        self.info["duration_s"] = round(_time.time() - _started, 1)
        _budget = getattr(self, "budget", None)
        self.info["requests_made"] = (
            _budget.requests if _budget is not None and _budget.requests
            else len(getattr(self.client, "transcript", []) or []))
        self.info["target"] = self.target
        self.info['budget'] = self._budget_snapshot()
        # Profile evidence: where hunt wall-time actually went, and how
        # much duplicate-GET traffic the probe cache absorbed.
        self.info["module_durations_s"] = {
            name: round(rec.get("duration_s", 0.0), 2)
            for name, rec in sorted(
                (getattr(self, "_module_ledger", {}) or {}).items(),
                key=lambda kv: -kv[1].get("duration_s", 0.0))}
        _cache = getattr(self.client, "probe_cache", None)
        if _cache is not None:
            self.info["probe_cache"] = dict(_cache.stats)
        self._emit_budget('hunt end')
        return self.finalize()

    def brain_phase(self):
        """Human-pentester thinking layer (Ahmi's HackerBrain), wired in.

        Runs after enumeration so it thinks over discovered surface,
        before the module plan so its findings/hypotheses inform the
        attack. Scope/governor/budget are the hunt's own (shared
        client); state-changing pokes go through brain_approval when
        the operator surface supplied one (chat approval modes),
        otherwise the hunt order itself is the authorization for
        in-scope work. Findings already passed the validation gate
        inside the brain; they merge deduped here.
        """
        if not getattr(self, "enable_brain", True):
            return None
        self._phase("brain", "Brain: thinking like a human pentester")
        surface = list(self.info.get("surface") or [])
        if not surface:
            surface = [{"method": "GET", "path": p, "params": []}
                       for p in (self.info.get("endpoints") or [])]
        if not surface:
            surface = [{"method": "GET", "path": "/", "params": []}]
        from .brain import HackerBrain
        from .governor import BudgetExceeded
        approval = self.brain_approval
        brain = HackerBrain(
            self.client, llm=self.llm, knowledge=self.knowledge,
            approval=approval,
            allow_state_changing=approval is None,
            max_requests=max(20, int(self.brain_max_requests or 220)))
        try:
            result = brain.hunt(surface)
        except BudgetExceeded:
            raise
        except Exception as exc:  # brain failure never fails the hunt
            self._log(f"    [brain] stopped early ({exc}); "
                      "untested threads are UNKNOWN, never safe")
            self.info["brain"] = {"error": str(exc), "verdict": "UNKNOWN"}
            return None
        self.brain_result = result
        for line in result.transcript:
            self._emit({"type": "narration", "agent": "brain",
                        "text": line})
            self._log(f"    [brain] {line}")
        existing = {(f.title, f.endpoint) for f in self.findings}
        added = [f for f in result.findings
                 if (f.title, f.endpoint) not in existing]
        self.findings.extend(added)
        if added:
            try:
                self._planner_observe(added)
            except Exception:
                pass
        self.info["brain"] = {
            "verdict": result.verdict, "stats": result.stats,
            "transcript": result.transcript[-80:],
            "notebook": brain.notebook.counts(),
            "findings_added": len(added)}
        self._emit({"type": "agent", "agent": "brain",
                    "text": f"Brain done: {result.verdict} "
                            f"({len(added)} new finding(s))"})
        return result

    # ------------------------------------------------------------ phases
    # Each phase is exposed as a callable step so an agent can interleave
    # planning, observation, and targeted attacks instead of running the
    # whole engagement in one fixed order.

    def recon_phase(self) -> list[Finding]:
        """Recon, WAF/CDN detection, optional toolchain, and OSINT sweep.

        The OSINT sweep (subdomain enumeration, historical URLs, port scan)
        runs against the target's hostname when it is a real domain — the
        attack surface is the whole domain, not one host. It is skipped for
        IP / localhost targets where subdomain enumeration is meaningless.
        """
        self._phase("recon", "Recon & fingerprinting")
        rec_findings, info = recon(self.client)
        self.findings.extend(rec_findings)
        self.info.update(info)
        self._found(rec_findings)
        tech = ", ".join(str(t) for t in (info.get("tech") or [])[:6])
        self._step_ev("Recon fingerprint", "completed",
                      tech or "no stack fingerprint yet")

        self._phase("waf", "WAF/CDN detection")
        self.info["waf"] = detect_waf(self.client)
        self._step_ev("WAF/CDN detection", "completed",
                      ", ".join(self.info["waf"]) or "none detected")
        # Dual graph: host/service assets + fingerprint facts, anchored.
        self._record_graph_surface()
        _tech, _waf = list(info.get("tech") or []), list(self.info["waf"])
        self._graph_write(lambda g: g.record_fact(
            f"fingerprint: {', '.join(str(t) for t in _tech[:8]) or 'unknown'}"
            f" · WAF: {', '.join(_waf) or 'none detected'}",
            anchor=f"host:{urlsplit(self.target).hostname or ''}",
            hunt_id=self.hunt_id,
            detail={"tech": _tech, "waf": _waf},
            dedupe_key=f"fact:fingerprint:{self.hunt_id}"))

        if self.use_toolchain:
            self._phase("toolchain", "External toolchain (nmap/nuclei/ffuf/whatweb)")
            self._run_toolchain()

        self._osint_sweep()
        return rec_findings

    def _osint_sweep(self) -> None:
        """Passive OSINT: subdomains, historical URLs, and a port scan.

        Best-effort and bounded: any source that is down or blocked degrades to
        empty results without failing the engagement.
        """
        host = urlsplit(self.target).hostname or ""
        if not host or _is_ip(host):
            return  # localhost / IP target — subdomain recon does not apply
        try:
            from .recon_tools import collect_urls, port_scan, subdomain_enum
            self._phase("osint", f"OSINT sweep (subdomains, URLs, ports) for {host}")
            self._step_ev("OSINT: subdomain enumeration", "running",
                          "passive sources + external tools, each capped")
            subs = subdomain_enum(host)
            self.info["subdomains"] = subs.get("subdomains", [])
            self.info["subdomain_sources"] = subs.get("sources", {})
            self._log(f"    [osint] subdomains: {subs.get('count', 0)} "
                  f"(sources: {', '.join(subs.get('sources', {})) or 'none'})")
            try:
                self._step_ev("OSINT: historical URLs", "running",
                              "Wayback CDX + external tools, each capped")
                urls = collect_urls(host)
                self.info["historical_urls"] = urls.get("urls", [])
                self._log(f"    [osint] historical URLs: {urls.get('count', 0)}")
            except Exception:
                pass
            self._step_ev("OSINT: port scan", "running",
                          "external scanner capped, native fallback")
            ports = port_scan(host)
            self.info["open_ports"] = ports.get("open_ports", [])
            self._log(f"    [osint] open ports: {ports.get('open_ports', [])}")
        except Exception as e:
            self._log(f"    [osint] skipped ({type(e).__name__})")

    def research_phase(self) -> None:
        """Research before attacking: known weaknesses of the fingerprinted stack.

        The senior-hacker instinct codified — a versioned component has known
        CVEs, and looking them up first is cheaper than rediscovering them
        with payloads. Every trigger records WHY it fired (auditable, never
        vibes). Fail-closed: offline research degrades to notes, not errors.
        """
        if not self.enable_research:
            return
        self._phase("research", "Research: known weaknesses of this stack")
        self.research = ResearchEngine(knowledge=self.knowledge, skills=self.skills)
        before = len(self.research.notes)
        self.research.research_fingerprint(self.info.get("tech") or [])
        for note in self.research.notes[before:]:
            hits = f" — {len(note.hits)} hit(s)" if note.hits else ""
            self._log(f"    [research:{note.trigger}] {note.query} ({note.status}){hits}")
            self._decide(f"researched {note.query} ({note.status}){hits}")

    def post_research_phase(self) -> None:
        """Research after the waves: uncharted techniques + the empty-engagement rule.

        'Never assume safe' made operational: an engagement that confirmed
        nothing triggers MORE research (stack techniques, prior findings on
        similar stacks), not a clean bill of health.
        """
        if not self.enable_research or self.research is None:
            return
        before = len(self.research.notes)
        self.research.research_uncharted(self.findings)
        self.research.research_when_empty(self.findings, self.info)
        for note in self.research.notes[before:]:
            hits = f" — {len(note.hits)} hit(s)" if note.hits else ""
            self._log(f"    [research:{note.trigger}] {note.query} ({note.status}){hits}")

    def enumerate_phase(self) -> tuple[list[Finding], list[str], list[dict]]:
        """Endpoint enumeration + input-surface extraction + best-effort auth."""
        self._phase("enum", "Endpoint enumeration & input surface")
        enum_findings, endpoints, surface = enumerate_endpoints(self.client, max_depth=self.max_depth)
        self.findings.extend(enum_findings)
        self._found(enum_findings)
        self._step_ev("Endpoint enumeration", "completed",
                      f"{len(endpoints)} endpoint(s), {len(surface)} input surface(s)")
        _inputs = sum(1 for r in surface if r.get("params"))
        self._narrate(
            f"🗺 Found {len(endpoints)} endpoint(s) and {_inputs} input "
            f"surface(s) I can send data to"
            + ("." if _inputs else
               " — no inputs yet, so bundle/OpenAPI mining and auth "
               "matter more than spraying payloads."),
            label="enumerate")
        self.info["endpoints"] = endpoints
        self.info["surface"] = surface
        self._surface_mapped = True
        _deferred = int(getattr(self, "_validator_deferred", 0))
        if _deferred:
            self._validator_deferred = 0
            self._emit({"type": "agent", "agent": "validator",
                        "state": "running",
                        "text": "Agent validator: validating and "
                                f"chaining… ({_deferred} proposal(s) "
                                "from recon/surface to confirm or "
                                "kill, now that the surface is mapped)"})

        # White-box fusion: SAST hypotheses queued by --source are merged into
        # the enumerated surface AFTER the crawl (the crawl overwrites these
        # keys, so this must happen here, not at CLI time).
        for h in getattr(self, "_sast_hypotheses", []) or []:
            ep = h.get("endpoint_guess")
            if ep and ep not in endpoints:
                endpoints.append(ep)
                surface.append({"method": "GET", "path": ep,
                                "params": [h["param_guess"]] if h.get("param_guess") else []})
        if getattr(self, "_sast_hypotheses", None):
            self.info["endpoints"] = endpoints
            self.info["surface"] = surface
        # Traffic fusion (phase 7): endpoints/params the operator already
        # captured via the recording proxy / HAR import / browser join the
        # enumerated surface — in-scope rows only, observation not traffic.
        try:
            from .traffic import traffic_surface
            known = {(str(r.get("method") or "GET").upper(),
                      str(r.get("path") or "")) for r in surface}
            merged = 0
            for row in traffic_surface(self.target, scope=self.scope):
                key = (row["method"], row["path"])
                if row["path"] not in endpoints:
                    endpoints.append(row["path"])
                if key not in known:
                    surface.append({"method": row["method"],
                                    "path": row["path"],
                                    "params": list(row["params"])})
                    known.add(key)
                    merged += 1
            if merged:
                self.info["endpoints"] = endpoints
                self.info["surface"] = surface
                self._step_ev("Traffic surface", "completed",
                              f"{merged} captured endpoint(s) merged from "
                              "the traffic store (proxy/HAR/browser)")
        except Exception:
            pass
        # Graph fusion (phase 8): surface recorded earlier by the browser
        # tool (JS endpoints), HAR import, or proxy capture lives in the
        # dual graph; merge it so enumeration attacks what was observed.
        try:
            if getattr(self, "graph", None) is not None:
                known = {(str(r.get("method") or "GET").upper(),
                          str(r.get("path") or "")) for r in surface}
                merged = 0
                for row in self.graph.surface_for(self.target):
                    if row["path"] not in endpoints:
                        endpoints.append(row["path"])
                    key = (row["method"], row["path"])
                    if key not in known:
                        surface.append({"method": row["method"],
                                        "path": row["path"],
                                        "params": list(row["params"])})
                        known.add(key)
                        merged += 1
                if merged:
                    self.info["endpoints"] = endpoints
                    self.info["surface"] = surface
                    self._step_ev("Graph surface", "completed",
                                  f"{merged} endpoint(s) merged from the "
                                  "dual graph (browser/HAR/proxy surface)")
        except Exception:
            pass

        # White-box campaign: read the target's own source (when supplied via
        # --source), feed mined routes into the surface, and verify hidden
        # paths live. Source-only observations stay 'suspected' — zero noise.
        if self.source_dir:
            self._phase("whitebox", f"Source campaign: {self.source_dir}")
            from .whitebox import source_campaign
            wb = source_campaign(self)
            self.findings.extend(wb)
            self._found(wb)
            endpoints = self.info["endpoints"]  # source_campaign feeds it
            confirmed = [f for f in wb if f.confidence == "confirmed"]
            self._log(f"    [whitebox] {len(wb)} lead(s), {len(confirmed)} live-verified")

        # Authenticate best-effort (self-register + login) so auth-gated modules
        # (JWT forging, authenticated IDOR, admin access) have a session to use.
        self._phase("auth", "Authenticated session (self-register + login)")
        self.session = Session(self.client).attempt(surface, endpoints)
        if self.session.authenticated:
            self._step_ev("Authenticated session", "completed",
                          "logged in — auth-gated modules armed")
            self.session.apply_to_client()
            # Stateful auth-retry: any 401/403 from an auth-gated module now
            # auto-retries with the session's Bearer JWT.
            self.client.set_auth_headers(self.session.auth_headers)
            self._log(f"    [auth] authenticated as {self.session.email}"
                  f"{' (JWT held)' if self.session.jwt else ''}")
        else:
            self._decide("no authenticated session — auth modules run "
                         "unauthenticated (UNKNOWN, never assumed safe)")
            self._log("    [auth] no authenticated session (auth modules run unauthenticated)")
        # Operator-supplied credentials (--auth / ZERODAY_AUTH_CREDS): log in as
        # the real user when self-registration didn't get us in.
        if not self.session.authenticated and self.auth_creds:
            from .authn import login_as_user
            user, _, pw = self.auth_creds.partition(":")
            if pw and login_as_user(self.client, self.session, user, pw, endpoints):
                self.session.apply_to_client()
                self.client.set_auth_headers(self.session.auth_headers)
                self._log(f"    [auth] logged in with operator credentials as {user}")
            else:
                self._log("    [auth] operator credentials rejected by every login shape")
        # Re-auth on 401 (token expiry mid-hunt) + plain-English auth
        # guidance in chat: no session must say what to hand over.
        if self.session is not None:
            try:
                self.client.set_reauth_callback(
                    self.session.reauthenticate)
            except Exception:
                pass
        try:
            from .session import auth_guidance, detect_auth_surface
            self.info["auth_surface"] = detect_auth_surface(surface,
                                                            endpoints)
            guidance = auth_guidance(
                self.session, surface, endpoints,
                operator_creds=bool(self.auth_creds))
            self.info["auth_guidance"] = guidance
            self._narrate(guidance, label="auth")
        except Exception:
            pass
        # Planner: an authenticated session arms an identity-diff
        # intent — but only when operator identities are configured
        # to diff against (otherwise it would block every hunt).
        planner = getattr(self, "planner", None)
        if planner is not None and getattr(
                getattr(self, "session", None), "authenticated", False):
            try:
                from .identities import load_identities
                if any(i.configured and i.role != "anon"
                       for i in load_identities()):
                    planner.observe_event(
                        {"kind": "session_authenticated"})
            except Exception:
                pass
        # Dual graph: every enumerated endpoint/param becomes an asset;
        # enumeration itself is a fact anchored to the host.
        self.info["endpoints"] = endpoints
        self.info["surface"] = surface
        self._record_graph_surface()
        _n_ep, _n_surf = len(endpoints), len(surface)
        self._graph_write(lambda g: g.record_fact(
            f"enumerated {_n_ep} endpoint(s), {_n_surf} input surface(s)",
            anchor=f"host:{urlsplit(self.target).hostname or ''}",
            hunt_id=self.hunt_id,
            detail={"endpoints": _n_ep, "surface": _n_surf},
            dedupe_key=f"fact:enumeration:{self.hunt_id}"))
        self._emit_coverage("after enumeration")
        return enum_findings, endpoints, surface

    def plan_phase(self):
        """Reasoning + decision: build hypotheses and emit an ordered attack plan.

        The decision is informed by three memory streams before a single
        request is planned: (1) research-derived hypotheses from the stack's
        known CVEs, (2) learned per-module weights from past engagements on
        this stack, (3) a warm-start recall of prior confirmed wins.
        """
        self._phase("reason", "Reasoning: build target model & hypotheses")
        self._think(f"modeling {self.target} — stack, surface, prior findings")
        reasoner = ReasoningEngine(self.llm)
        reasoning = reasoner.analyze(self.info, self.target, prior=self.findings)
        hypotheses = reasoning["hypotheses"]

        # Research becomes a hunt: CVE hits map to attack modules.
        if self.research is not None:
            known_classes = {h.attack_class for h in hypotheses}
            for h in self.research.derive_hypotheses():
                if h["attack_class"] in known_classes:
                    continue
                known_classes.add(h["attack_class"])
                hypotheses.append(Hypothesis(
                    attack_class=h["attack_class"],
                    confidence=h.get("confidence", "medium"),
                    rationale=h.get("rationale", ""),
                    source="research",
                ))

        # Warm start: what has worked before (on this stack, or in general).
        if self.learning is not None:
            wins = self.learning.recall_wins(limit=3)
            if wins:
                self.info["warm_start"] = [
                    {"title": w.get("title"), "technique": w.get("technique")}
                    for w in wins]
                self._log(f"    [learn] warm start: {len(wins)} prior confirmed win(s) recalled")

        self._decide(f"{len(hypotheses)} hypothesis(es): " +
                     ", ".join(h.attack_class for h in hypotheses[:8]))
        self._phase("decide", "Decision: prioritize attack plan")
        decision = DecisionEngine()
        learned = self.learning.module_weights(self._stack_sig) if self.learning else None
        plan = decision.plan(hypotheses, self.info, learned_weights=learned)
        if learned:
            tuned = [f"{m}x{w}" for m, w in sorted(learned.items()) if w != 1.0]
            if tuned:
                self._log(f"    [learn] history-informed priorities: {', '.join(tuned[:6])}")
        # Deep-target mode: restrict the plan to the focused bug class (or
        # single module). Coverage honesty is preserved — the ledger records
        # every other module as not_run with reason "out of focus".
        if self.focus:
            from .taxonomy import TAXONOMY
            if self.focus in TAXONOMY:
                allowed = set(TAXONOMY[self.focus][1])
            else:
                allowed = {self.focus}
            plan = [s for s in plan if s.module in allowed]
            self._log(f"    [focus] deep-targeting '{self.focus}': "
                  f"{len(plan)} module(s) in scope")
        # Skills engine (decision phase): select skills by observed
        # surface triggers, boost their modules in the plan, and record
        # the selection (feed + ledger + trace + graph) with the matched
        # triggers as the auditable reason. Outcomes are recorded at
        # finalize against the modules each skill drove.
        plan = self._apply_skills(plan)
        # Playbook layer (30-years methodology): hypotheses from what
        # recon proved exists reorder the plan; lessons from prior
        # hunts on this target/tech are recalled into the feed/report.
        plan = self._apply_playbook(plan)
        # Cross-worker trace consult: what prior hunts/workers already
        # did on this host, before a single probe is repeated.
        self._consult_prior_traces()
        # Seed the coverage frontier: enumerated surface × risk modules
        # (hypothesis/always-on plan steps + selected-skill modules).
        risk_modules = [s.module for s in plan if s.priority > 0.5]
        for row in self._selected_skills:
            for module in row["skill"].modules:
                if module not in risk_modules and \
                        any(s.module == module for s in plan):
                    risk_modules.append(module)
        from .graph import endpoint_paths as _ep_paths
        seeded = self._frontier_seed(
            _ep_paths(self.info.get("endpoints"),
                      self.info.get("surface")), risk_modules)
        if seeded:
            self._emit_frontier("seeded at plan")
        self._decide(f"attack plan: {len(plan)} module(s) in order — " +
                     ", ".join(s.module for s in plan[:10]) +
                     ("…" if len(plan) > 10 else ""))
        self._narrate(
            f"🧭 Plan: {len(plan)} focused check(s), starting with "
            f"{', '.join(s.module for s in plan[:4])} — ordered by what "
            "recon proved, each worker budgeted and retired after its "
            "objective.", label="decide")
        # Autonomous decision, visible: top hypothesis by expected
        # value, specialist assignment, skipped alternatives.
        try:
            from .decider import decide_hypotheses
            from .specialists import agent_for as _agent_for
            _obs = {
                "tech": self.info.get("tech") or [],
                "waf": self.info.get("waf") or [],
                "headers": self.info.get("headers") or {},
                "endpoints": self.info.get("endpoints") or [],
                "surface": self.info.get("surface") or [],
                "subdomains": self.info.get("subdomains") or [],
                "findings": list(self.findings or []),
            }
            for _d in decide_hypotheses(_obs, limit=1):
                self._record_decision(_d)
            _by_agent: dict[str, int] = {}
            for _step in plan:
                _a = _agent_for(_step.module)
                _by_agent[_a] = _by_agent.get(_a, 0) + 1
            self._decide("specialists assigned by surface: " + ", ".join(
                f"{a}×{n}" for a, n in sorted(_by_agent.items()))
                + " (validator separate from discovery)")
        except Exception:
            pass  # deciding must never fail a hunt
        self._store_trace(reasoning, hypotheses, plan, decision)
        # Exploration graph: one intent per planned module, anchored to
        # the host, so coverage can later prove intent vs execution.
        _plan = [(s.module, round(s.priority, 2), s.rationale) for s in plan]
        def _intents(g):
            for module, priority, rationale in _plan:
                g.record_intent(
                    f"attack module {module}",
                    anchor=f"host:{urlsplit(self.target).hostname or ''}",
                    hunt_id=self.hunt_id, status="open",
                    detail={"module": module, "priority": priority,
                            "rationale": rationale},
                    dedupe_key=f"intent:{self.hunt_id}:{module}")
        self._graph_write(_intents)
        return plan

    def _apply_playbook(self, plan):
        """Playbook hypotheses boost module priorities (demonstrable
        ordering), chains/UNKNOWNs/lessons land in info + feed.
        Reorders only — coverage sweep still runs every module."""
        try:
            from .playbook import (chain_paths, hypotheses,
                                   recall_lessons, unknown_notes)
            observations = {
                "tech": self.info.get("tech") or [],
                "waf": self.info.get("waf") or [],
                "headers": self.info.get("headers") or {},
                "endpoints": self.info.get("endpoints") or [],
                "surface": self.info.get("surface") or [],
                "subdomains": self.info.get("subdomains") or [],
                "findings": list(self.findings or []),
            }
            hyps = hypotheses(observations)
            lessons = recall_lessons(
                getattr(self, "knowledge", None), target=self.target,
                tech=observations["tech"])
            self.info["playbook"] = {
                "hypotheses": hyps,
                "chains": chain_paths(self.findings or []),
                "unknowns": unknown_notes(observations),
                "lessons_recalled": lessons,
            }
            if lessons:
                self._decide(
                    "lessons recalled: " + "; ".join(
                        str(row.get("lesson", ""))[:90]
                        for row in lessons[:3]))
                self._emit({"type": "decision",
                            "text": "📚 last time on this target/tech: "
                                    + "; ".join(
                                        str(r.get("lesson", ""))[:90]
                                        for r in lessons[:3])})
            boost: dict[str, tuple[int, str]] = {}
            for h in hyps:
                for module in h["modules"]:
                    if h["priority"] > boost.get(module, (0, ""))[0]:
                        boost[module] = (h["priority"], h["surface"])
            for step in plan:
                if step.module in boost:
                    priority, surface = boost[step.module]
                    step.priority = round(
                        step.priority + priority / 100.0, 3)
                    step.rationale += (
                        f" [playbook: {surface} p{priority}]")
            plan = sorted(plan, key=lambda step: -step.priority)
            top = ", ".join(
                f"{h['surface']} (p{h['priority']})" for h in hyps[:4])
            self._decide(f"playbook hypotheses: {top}")
            self._emit({"type": "decision",
                        "text": f"♟ playbook: {top} — modules reordered"})
        except Exception:
            pass  # playbook must never fail a hunt
        return plan

    def _apply_skills(self, plan):
        """Select skills by observed surface; boost their modules.

        Genuine wiring, not decoration: a selected skill's modules move
        up the plan (priority +0.75, stable re-sort), the feed names the
        skill + matched triggers, and the selection is persisted to the
        capability ledger, trace store, knowledge store and dual graph.
        Skill outcomes (success = confirmed finding from its modules)
        are recorded at finalize and persist as success stats.
        """
        import time as _time
        _sel_t0 = _time.monotonic()
        try:
            selected = self.skills.select_for_surface(
                endpoints=self.info.get("endpoints"),
                surface=self.info.get("surface"), info=self.info,
                plan_modules=[s.module for s in plan],
                authenticated=self._auth_flag())
        except Exception:
            selected = []
        self._selected_skills = selected
        if not selected:
            self.info["skills_used"] = []
            return plan
        boost: dict[str, list[str]] = {}
        for row in selected:
            for module in row["skill"].modules:
                boost.setdefault(module, []).append(row["skill"].name)
        for step in plan:
            if step.module in boost:
                step.priority = round(step.priority + 0.75, 3)
                step.rationale += (
                    f" [skill: {', '.join(boost[step.module])}]")
        plan = sorted(plan, key=lambda s: -s.priority)
        self.info["skills_used"] = []
        for row in selected:
            skill = row["skill"]
            matched = row["matched_triggers"]
            self.skills.record_use(skill.name)
            entry = {
                "name": skill.name, "category": skill.category,
                "matched_triggers": matched, "modules": skill.modules,
                "tools": skill.tools,
                "success_criteria": skill.success_criteria,
                "procedure_steps": skill.procedure_steps,
                "stats_before": skill.stats(),
            }
            try:
                from .skills import case_studies, recalled_case_lesson
                entry["case_studies"] = case_studies(skill)
                _lesson = recalled_case_lesson(skill)
                if _lesson:
                    entry["recalled_case_lesson"] = _lesson
                    self._emit({"type": "narration",
                                "text": f"📚 skill {skill.name} case "
                                        f"study recalled — {_lesson}",
                                "label": "lessons"})
                    self._decide(f"skill {skill.name} case study "
                                 f"recalled: {_lesson}")
            except Exception:
                pass
            self.info["skills_used"].append(entry)
            self._emit({"type": "skill", "name": skill.name,
                        "duration_s": round(
                            max(0.1, (_time.monotonic() - _sel_t0)
                                / max(1, len(selected))), 1),
                        "text": f"🧩 skill used: {skill.name} "
                                f"(trigger: {', '.join(matched)}) → "
                                f"modules {', '.join(skill.modules)}"})
            self._decide(f"skill {skill.name} selected by surface "
                         f"trigger(s) {', '.join(matched)}; boosting "
                         f"{', '.join(skill.modules)}")
            self._ledger_write(lambda led, _s=skill, _m=matched:
                               led.record_capability(
                                   kind="skill", name=_s.name,
                                   outcome="selected", target=self.target,
                                   hunt_id=self.hunt_id,
                                   capability=_s.category,
                                   detail={"matched_triggers": _m,
                                           "modules": _s.modules}))
            self._trace(skill.name, "skill",
                        f"skill {skill.name} selected "
                        f"(triggers {matched}) modules {skill.modules}")
            self._graph_write(lambda g, _s=skill, _m=matched:
                              g.record_fact(
                                  f"skill used: {_s.name}",
                                  anchor=f"host:{urlsplit(self.target).hostname or ''}",
                                  hunt_id=self.hunt_id,
                                  detail={"skill": _s.name,
                                          "matched_triggers": _m,
                                          "modules": _s.modules},
                                  dedupe_key=f"fact:skill:{self.hunt_id}:{_s.name}"))
            try:
                self.knowledge.record_technique(
                    f"skill:{skill.name}", description=skill.description,
                    tags=skill.tags)
            except Exception:
                pass
        return plan

    def _consult_prior_traces(self) -> None:
        """Search prior worker/hunt traces for this host before probing.

        Hits land in info["prior_traces"] and the feed; dispatch-level
        dedupe (identical module+surface+auth) and frontier untested-only
        dispatch are where the consult changes behavior.
        """
        host = urlsplit(self.target).hostname or ""
        if not host:
            return
        try:
            from .ledger import search_all_traces
            hits = search_all_traces(
                host,
                ledger_db=str(self.ledger.path) if self.ledger else None,
                graph_db=str(self.graph.path) if self.graph else None,
                knowledge_db=str(self.knowledge.path)
                if getattr(self.knowledge, "path", None) else None,
                limit=20)
        except Exception:
            hits = []
        # Exclude this hunt's own just-recorded traces.
        hits = [h for h in hits if h.get("hunt_id") != self.hunt_id]
        self.info["prior_traces"] = hits[:10]
        if hits:
            self._decide(
                f"prior traces: {len(hits)} hit(s) for {host} from "
                f"sibling workers/prior hunts — identical dispatches "
                f"will not be repeated")
            self._emit({"type": "trace",
                        "text": f"🕘 prior traces consulted: {len(hits)} "
                                f"hit(s) for {host}"})

    def attack_phase(self, plan) -> None:
        """Execute the attack plan (wave 1)."""
        if getattr(self, "use_fleet", False):
            self._phase("attack", "Attack: fleet wave (short-lived workers + coordinator)")
            self._run_fleet_wave()
            return
        self._phase("attack", "Attack: wave 1 (evidence-driven modules)")
        self._run_attack_plan(plan)

    def _run_fleet_wave(self) -> None:
        """XBOW-shaped attack wave via the coordinator (phase 4).

        --fleet used to run a separate fleet engine; it now runs the
        same coordinator+objective-worker wave as the normal attack
        phase (fresh contexts, budgets, retries, alloy, validator,
        coverage/dedupe/graph/ledger), over every registered module.
        """
        from .attack import module_names
        names = module_names()
        if self.enable_race is False:
            names = [n for n in names if n != "race_condition"]
        result = self._run_modules(names, self._make_ctx(), label="fleet")
        self.findings.extend(result)
        self._emit_coverage("after fleet wave")
        self._log(f"    [fleet] coordinator wave: {len(names)} objective(s), "
              f"{len(result)} finding(s)")

    def pivot_phase(self) -> None:
        """Run one pivot wave: findings become targeted follow-ups."""
        self._run_pivot_wave()

    def chain_phase(self, max_steps_per_finding: int = 6) -> list[Finding]:
        """Run impact chains on confirmed findings (bounded, non-destructive).

        A detection says 'injectable'; an impact proof says 'I used it and
        here is what the server did'. Chains fire at the same sink the
        detection used, with marker-canary success conditions only — nothing
        destructive, nothing exfiltrated beyond a marker string. Impact proofs
        that expose an internal version feed back into research (the tiny bug
        points at the big one), and finally multi-bug compositions are drawn
        over everything proven — one suspected link keeps the chain suspected.
        """
        from .chain_graph import compose_chains
        from .chains import run_chains
        self._phase("chain", "Exploit chaining: authorized impact proofs")
        before = len(self.findings)
        impacts = run_chains(self.client, self.findings,
                             max_steps_per_finding=max_steps_per_finding)
        self.findings.extend(impacts)
        self._found(impacts)

        # Impact → research: a version string pulled through a chain is ground
        # truth for a targeted CVE lookup.
        if self.research is not None and impacts:
            n_before = len(self.research.notes)
            self.research.research_impact_versions(impacts)
            for note in self.research.notes[n_before:]:
                hits = f" — {len(note.hits)} hit(s)" if note.hits else ""
                self._log(f"    [research:{note.trigger}] {note.query} ({note.status}){hits}")

        # Composition: chains of small proven findings into big attack paths.
        composed = compose_chains(self.findings)
        self.findings.extend(composed)
        self._found(composed)
        for c in composed:
            self._log(f"    [chain] composed {c.title.split('—')[0].strip()} "
                  f"({len([t for t in c.tags if t.startswith('chain:')])} links, "
                  f"{c.confidence})")

        n = len(self.findings) - before
        if n:
            self._log(f"    [chain] {n} impact proof(s)/composition(s) confirmed")
        else:
            self._log("    [chain] no impact proven beyond detection")
        return impacts + composed

    def exploit_phase(self) -> list[Finding]:
        """Escalate confirmed findings to demonstrated impact.

        This is the difference between a scanner and a pentester: SQLi becomes
        a dumped credential table, SSTI becomes remote code execution, command
        injection becomes proven OS execution (output or timing), auth bypass
        becomes an account takeover with privileged-API proof, and XSS becomes
        a real-browser execution + outbound-callback (session-theft) proof.
        Fail-closed: an escalation is reported only when its impact is actually
        observed; otherwise the original finding stands alone.
        """
        if not self.enable_exploit:
            return []
        self._phase("exploit", "Exploitation: escalate confirmed findings to impact")
        from .exploit import exploit_findings
        self._think("escalating confirmed findings to demonstrated impact")
        escalations = exploit_findings(
            self.client,
            # Planner already proved these schemas mid-hunt; don't
            # re-dump them in the fixed phase.
            [f for f in self.findings
             if "planner:schema-proven" not in (f.tags or [])],
            session=self.session, browser=self.browser,
        )
        self.findings.extend(escalations)
        self._found(escalations)
        for e in escalations:
            self._log(f"    [exploit] {e.title}")
        if not escalations:
            self._log("    [exploit] no escalation landed (original findings stand)")
        return escalations

    def finalize(self) -> dict:
        """Dedupe, attach PoCs, write reports, and return the result dict."""
        _deferred = int(getattr(self, "_validator_deferred", 0))
        if _deferred:
            self._validator_deferred = 0
            self._emit({"type": "agent", "agent": "validator",
                        "state": "running",
                        "text": "Agent validator: validating and "
                                f"chaining… ({_deferred} proposal(s) "
                                "to confirm or kill)"})
        self._phase("report", "Report: dedupe, PoCs, evidence files")
        result = self._finalize()
        from .livefeed import tally_text
        cov = self._graph_coverage()
        budget = getattr(self, "budget", None)
        self._emit({"type": "tally",
                    "text": tally_text(self.findings) +
                            (f" · coverage {cov['pct']}%" if cov else "") +
                            (f" · {budget.usage_line()}" if budget else "") +
                            f" · reports in {self.out_dir}/"})
        return result

    def _run_toolchain(self) -> None:
        split = urlsplit(self.target)
        host = split.hostname or ""
        port = split.port
        wordlist = self.wordlist
        if not wordlist:
            try:
                wl_path = os.path.join(self.out_dir, ".zeroday-wordlist.txt")
                os.makedirs(self.out_dir, exist_ok=True)
                with open(wl_path, "w", encoding="utf-8") as f:
                    for p in COMMON_PATHS:
                        f.write(p.strip("/") + "\n")
                wordlist = wl_path
            except OSError:
                wordlist = None
        def _tool_event(event):
            self._emit(event)
            self._log(f"    [toolchain] {event.get('text', '')}")
            if event.get("status") in ("timeout", "skipped_budget"):
                try:
                    from .decider import decide_abandon_tool
                    self._record_decision(
                        decide_abandon_tool(
                            str(event.get("tool") or "tool"),
                            float(event.get("elapsed_s") or 0),
                            float(event.get("timeout_s") or 0),
                            skipped=event.get("status")
                            == "skipped_budget"),
                        narrate=False)  # toolchain line already said it
                except Exception:
                    pass
        self.info["toolchain"] = collect_toolchain(
            self.target, host, port=port, wordlist=wordlist,
            on_event=_tool_event)

    def _make_ctx(self, surface=None, endpoints=None) -> AttackContext:
        return AttackContext(
            client=self.client,
            surface=surface if surface is not None else self.info.get("surface", []),
            endpoints=endpoints if endpoints is not None else self.info.get("endpoints", []),
            info=self.info,
            raw=self.raw if self.enable_smuggling else None,
            llm=self.llm,
            target=self.target,
            config={"enable_race": self.enable_race},
            browser=self.browser,
            session=self.session,
            oast=self.oast,
        )

    def _oast_callback(self, cb) -> None:
        self._emit({"type": "canary",
                    "text": f"🪤 canary callback received — {cb.label or 'probe'} "
                            f"from {cb.source} at {cb.timestamp} "
                            f"(token matched)"})

    # ------------------------------------------------ dispatch dedupe

    @staticmethod
    def _ctx_surface_map(ctx) -> dict[tuple, set]:
        """{(path, method): {params}} a dispatch would cover.

        Surface rows carry method+params; bare endpoints cover the
        path with no known params (method ""), so a later row naming
        a new param on that path still counts as uncovered.
        """
        from .graph import normalize_path
        out: dict[tuple, set] = {}
        for row in getattr(ctx, "surface", None) or []:
            if not isinstance(row, dict):
                continue
            path = normalize_path(row.get("path") or row.get("url")
                                  or "/")
            method = str(row.get("method") or "GET").upper()
            params = {str(p) for p in (row.get("params") or [])}
            out.setdefault((path, method), set()).update(params)
        for ep in getattr(ctx, "endpoints", None) or []:
            ref = (ep.get("path") or ep.get("url") or "") \
                if isinstance(ep, dict) else str(ep)
            if ref:
                out.setdefault((normalize_path(ref), ""), set())
        return out

    def _uncovered_paths(self, name: str, ctx, auth: bool):
        """(uncovered, covered) path sets for dispatching ``name``
        over ``ctx`` as actor ``auth``, against the coverage registry.

        A path is covered only when every (method, params) row for it
        was already dispatched to this module as this actor — a new
        param or method on a known path is new surface and re-runs.
        """
        surface_map = self._ctx_surface_map(ctx)
        coverage = self._module_coverage.get((name, auth), {})
        uncovered: set[str] = set()
        covered_paths: set[str] = set()
        for (path, method), params in surface_map.items():
            if method == "":
                # Bare endpoint: covered if the module was dispatched
                # over the path in any form.
                done = any(p == path for (p, _m) in coverage)
            else:
                done_params = coverage.get((path, method))
                done = done_params is not None \
                    and params <= done_params
            (covered_paths if done else uncovered).add(path)
        # A path with any uncovered row is uncovered, full stop.
        covered_paths -= uncovered
        return uncovered, covered_paths

    @staticmethod
    def _narrow_ctx(ctx, keep_paths: set):
        """Ctx narrowed to ``keep_paths`` plus auth-context rows.

        Login/register/root rows stay so a module can still establish
        a session before probing the new surface; everything already
        covered is dropped so surface-driven modules do not re-probe
        it. ``ctx.info`` is shared unchanged (global target model).
        """
        from dataclasses import replace as _dc_replace
        from .graph import normalize_path

        def keep(path: str) -> bool:
            p = normalize_path(path)
            return p in keep_paths or p == "/" or bool(re.search(
                r"/(login|register|signup|sign[-_]?in|auth)(/|$)", p))

        surface = [r for r in (ctx.surface or [])
                   if isinstance(r, dict)
                   and keep(r.get("path") or r.get("url") or "/")]
        endpoints = [e for e in (ctx.endpoints or [])
                     if keep((e.get("path") or e.get("url") or "/")
                             if isinstance(e, dict) else str(e))]
        return _dc_replace(ctx, surface=surface, endpoints=endpoints)

    def _record_module_coverage(self, name: str, ctx, auth: bool,
                                requested: set) -> None:
        """Record a completed (non-stalled) dispatch in the registry."""
        coverage = self._module_coverage.setdefault((name, auth), {})
        for key, params in self._ctx_surface_map(ctx).items():
            coverage.setdefault(key, set()).update(params)
        if requested:
            self._module_requested.setdefault(name, set()).update(
                requested)

    def _run_modules(self, names: list[str], ctx: AttackContext, label: str = "attack", plan_meta: dict | None = None) -> list[Finding]:
        self._ensure_dedupe_state()
        engine = AttackEngine()
        if self.enable_race is False:
            names = [n for n in names if n != "race_condition"]

        # Coverage-driven dispatch (dual graph): modules with the most
        # untested surface run first (stable tie-break = plan order),
        # endpoints inside each module's ctx are ordered least-covered
        # first, and --resume narrows each module to its untested
        # endpoint+module pairs — fully covered modules are skipped.
        # No prior coverage in the graph = plan order unchanged.
        from .graph import (endpoint_paths, filter_ctx_surface,
                            normalize_path, order_modules_untested_first,
                            order_surface_untested_first,
                            untested_paths_for)
        paths = endpoint_paths(getattr(ctx, "endpoints", None),
                               getattr(ctx, "surface", None))
        covered: set = set()
        graph = getattr(self, "graph", None)
        if graph is not None:
            try:
                covered = graph.covered_pairs(self.target)
            except Exception:
                covered = set()
        names = order_modules_untested_first(names, paths, covered)
        ctx_by_module: dict[str, AttackContext | None] = {}
        skipped_resume: set[str] = set()
        for name in names:
            if ctx is None:
                ctx_by_module[name] = ctx
                continue
            eps, surf = order_surface_untested_first(
                ctx.endpoints, ctx.surface, covered)
            if getattr(self, "resume", False) and paths:
                # Module-run truth first: a module that completed against
                # a surface covering today's paths is skipped outright
                # (coverage cells alone almost never cover every path,
                # which is why wave 1 used to rerun in full). New paths
                # narrow the rerun to just the new surface.
                keep = None
                if graph is not None:
                    try:
                        prior = graph.module_run(
                            self.target, name, label=label,
                            authenticated=bool(getattr(
                                self.session, "authenticated", False)))
                    except Exception:
                        prior = None
                    if prior and prior.get("status") == "done":
                        keep = set(paths) - set(prior.get("surface") or [])
                if keep is None:
                    keep = set(untested_paths_for(name, paths, covered))
                if not keep:
                    skipped_resume.add(name)
                    continue
                eps, surf = filter_ctx_surface(eps, surf, keep)
            from dataclasses import replace as _dc_replace
            ctx_by_module[name] = _dc_replace(ctx, endpoints=eps,
                                              surface=surf)

        class TargetDown(Exception):
            pass

        from .governor import BudgetExceeded
        state = {"calls": 0, "misses": 0}
        collected: list[Finding] = []  # survives a TargetDown abort
        results_by_name: dict[str, list[Finding]] = {}
        total = len(names)
        started: dict[str, float] = {}
        dispatch_auth: dict[str, bool] = {}
        transcript_at: dict[str, int] = {}
        budget_stopped: list = []
        import time as _t
        _wave_started = _t.monotonic()

        def on_module_start(name: str) -> None:
            started[name] = _t.monotonic()
            transcript_at[name] = len(
                getattr(self.client, "transcript", []) or [])
            idx = names.index(name) + 1 if name in names else None
            self._emit({"type": "module", "name": name, "state": "running",
                        "index": idx, "total": total,
                        "detail": f"{label} vs {self.target}"})

        def on_module(name: str, findings: list[Finding],
                      worker_ctx=None) -> None:
            """Completion handling — always on the main thread, even in
            parallel mode, so findings/graph/feed/ledger stay race-free.
            Worker transcript merges into the main transcript first so
            evidence binding sees the wire records."""
            worker_client = getattr(worker_ctx, "client", None) \
                if worker_ctx is not None else None
            if worker_client is not None and worker_client is not self.client:
                main_transcript = getattr(self.client, "transcript", None)
                if main_transcript is not None:
                    main_transcript.extend(
                        getattr(worker_client, "transcript", []) or [])
                main_hits = getattr(self.client, "deception_hits", None)
                if main_hits is not None:
                    main_hits.extend(
                        getattr(worker_client, "deception_hits", []) or [])
                # Merge worker info/session discoveries back (best effort;
                # parallel order is nondeterministic, so nothing may
                # depend on another module's side effects).
                for key, value in (getattr(worker_ctx, "info", None)
                                   or {}).items():
                    if self.info.get(key) is not value:
                        self.info[key] = value
                wsession = getattr(worker_ctx, "session", None)
                if wsession is not None and getattr(self, "session", None) \
                        is not None and getattr(wsession, "authenticated",
                                                False) \
                        and not getattr(self.session, "authenticated",
                                        False):
                    for attr in ("jwt", "email", "username",
                                 "authenticated", "register_url",
                                 "login_url"):
                        setattr(self.session, attr,
                                getattr(wsession, attr, None))
            dur = _t.monotonic() - started.pop(name, _t.monotonic())
            idx = names.index(name) + 1 if name in names else None
            self._found(findings)
            err = engine.errors.get(name)
            self._emit({"type": "module", "name": name,
                        "state": "failed" if err and not findings else "completed",
                        "index": idx, "total": total, "duration_s": round(dur, 2),
                        "detail": (err[:120] if err and not findings else
                                   _feed_detail(findings) if findings
                                   else "no findings — not proof of safety")})
            n = len(findings)
            collected.extend(findings)
            results_by_name.setdefault(name, []).extend(findings)
            rec = self._module_ledger.setdefault(name, {"runs": 0, "findings": 0})
            rec["runs"] += 1
            rec["findings"] += n
            rec["duration_s"] = rec.get("duration_s", 0.0) + dur
            # Attribute every finding to its producing module — the learning
            # engine credits outcomes by this tag.
            for f in findings:
                if f"module:{name}" not in (f.tags or []):
                    f.tags.append(f"module:{name}")
            sev = sum(1 for f in findings if f.severity in ("critical", "high"))
            if n:
                self._log(f"    [{label}] {name}: {_feed_detail(findings)} "
                      f"({sev} high/critical)")
            else:
                self._log(f"    [{label}] {name}: no findings — "
                      f"not proof of safety")
            # Dual graph coverage: a cell exists only where this module
            # actually sent requests during its run (wire transcript
            # delta ∩ dispatched surface) — never "module ran, so every
            # endpoint counts as tested". Cells dedupe by
            # (endpoint, module); an errored module is a stalled cell,
            # never silently "tested".
            _mctx = ctx_by_module.get(name) or ctx
            _universe = endpoint_paths(getattr(_mctx, "endpoints", None),
                                       getattr(_mctx, "surface", None)) \
                or paths
            _worker_records = (getattr(worker_client, "transcript", [])
                               or []) if worker_client is not None else []
            if _worker_records:
                _records = _worker_records
            else:
                _records = (getattr(self.client, "transcript", []) or [])[
                    transcript_at.get(name, 0):]
            _requested = {normalize_path(getattr(r, "url", ""))
                          for r in _records}
            _mpaths = [p for p in _universe if p in _requested]
            _status = "stalled" if err and not findings else "tested"
            def _coverage(g, _name=name, _mpaths=_mpaths, _status=_status,
                          _findings=list(findings)):
                for _p in _mpaths:
                    g.record_coverage(
                        self.target, _p, _name, hunt_id=self.hunt_id,
                        status=_status, commit=False,
                        findings=sum(
                            1 for f in _findings
                            if normalize_path(f.endpoint) == _p))
                g.commit()
                g.record_module_run(
                    self.target, _name, paths, label=label,
                    authenticated=bool(getattr(
                        self.session, "authenticated", False)),
                    status="stalled" if _status == "stalled" else "done",
                    findings=len(_findings), hunt_id=self.hunt_id)
                g.record_intent(
                    f"attack module {_name}",
                    anchor=f"host:{urlsplit(self.target).hostname or ''}",
                    hunt_id=self.hunt_id,
                    status="stalled" if _status == "stalled" else "done",
                    detail={"module": _name, "findings": len(_findings)},
                    dedupe_key=f"intent:{self.hunt_id}:{_name}")
            self._graph_write(_coverage)
            # Capability ledger + trace + frontier resolution: what this
            # worker tried, where, and what it proved — persisted, so
            # sibling workers and later hunts can search it.
            _confirmed = sum(1 for f in findings
                             if getattr(f, "confidence", "") == "confirmed")
            _outcome = ("stalled" if err and not findings else
                        "confirmed" if _confirmed else
                        "finding" if findings else "tested")
            from .attack import get_module as _get_mod
            _mod = _get_mod(name)
            _capability = ",".join(getattr(_mod, "owasp", []) or []) or \
                getattr(_mod, "category", "")
            _ledger_paths = _mpaths or [""]
            def _ledger_rows(led, _name=name, _paths=list(_ledger_paths),
                             _outcome=_outcome, _n=len(findings),
                             _c=_confirmed, _cap=_capability):
                for _p in _paths:
                    led.record_capability(
                        kind="module", name=_name, outcome=_outcome,
                        target=self.target, hunt_id=self.hunt_id,
                        capability=_cap, endpoint=_p,
                        findings=_n, confirmed=_c,
                        detail={"label": label})
            self._ledger_write(_ledger_rows)
            self._trace(name, "module",
                        f"{name} {_outcome}: {len(findings)} finding(s), "
                        f"{_confirmed} confirmed, paths "
                        f"{', '.join(_mpaths[:6]) or 'none requested'}"
                        + (f", error {err}" if err else ""))
            # Frontier cells: requested paths are tested; dispatched
            # paths the module chose not to probe are resolved (the
            # module had its chance — that is not "untested"); an
            # errored module stalls its cells, never silently tests.
            # Both actor variants resolve: the cell auth flag is a
            # seed-time snapshot, and a session authenticating
            # mid-wave must not leave seeded cells untested forever.
            for _p in _universe:
                for _auth in (True, False):
                    _key = (_p, name, _auth)
                    if _key in self._frontier_cells:
                        self._frontier_cells[_key] = (
                            "stalled" if _status == "stalled" else
                            "tested" if _p in _mpaths else "resolved")
            # Dispatch dedupe registry: only a completed (non-stalled)
            # dispatch counts as coverage — an errored module's
            # surface stays uncovered so a later wave may retry it.
            if _status != "stalled":
                self._record_module_coverage(
                    name, _mctx,
                    dispatch_auth.get(name, self._auth_flag()),
                    _requested)
            state["calls"] += 1
            if state["calls"] % 10 == 0:
                self._emit_budget(f"after {state['calls']} module(s)")
            # Liveness guard (serial only; parallel waves surface a dead
            # target as module errors): if the target died, stop instead
            # of timing out for ages.
            if getattr(self, "workers", 1) <= 1 and state["calls"] % 5 == 0:
                alive = self.client.get(self.target) is not None
                state["misses"] = 0 if alive else state["misses"] + 1
                if state["misses"] >= 2:
                    self._log(f"    [{label}] TARGET DOWN — aborting wave after "
                          f"{name}; findings so far stand")
                    raise TargetDown()

        def _skip_resume(name: str) -> None:
            rec = self._module_ledger.setdefault(
                name, {"runs": 0, "findings": 0})
            rec["skipped_resume"] = rec.get("skipped_resume", 0) + 1
            self._emit({"type": "module", "name": name,
                        "state": "skipped",
                        "index": names.index(name) + 1,
                        "total": total,
                        "detail": "resume: endpoint+module pairs "
                                  "already covered in graph"})
            self._log(f"    [{label}] {name}: skipped (resume — "
                  "already covered)")

        def _skip_duplicate(name: str, reason: str) -> None:
            rec = self._module_ledger.setdefault(
                name, {"runs": 0, "findings": 0})
            rec["skipped_duplicate"] = \
                rec.get("skipped_duplicate", 0) + 1
            self._dedupe_stats["skipped_dispatches"] += 1
            self._emit({"type": "module", "name": name,
                        "state": "skipped",
                        "index": names.index(name) + 1,
                        "total": total,
                        "detail": f"dispatch dedupe: {reason}"})
            self._trace(name, "decision",
                        f"{name} dispatch skipped: {reason}")
            self._ledger_write(lambda led, _n=name: led.record_capability(
                kind="module", name=_n, outcome="skipped",
                target=self.target, hunt_id=self.hunt_id,
                detail={"reason": reason, "label": label}))

        runnable = []
        for name in names:
            if name in skipped_resume:
                _skip_resume(name)
                continue
            _mctx = ctx_by_module.get(name) or ctx
            auth = self._auth_flag()
            dispatch_auth[name] = auth
            # Dispatch dedupe (coverage registry): identical
            # module+endpoint+param+actor probes are not repeated
            # across waves/frontier/planner. A dispatch whose whole
            # surface this module already covered as this actor is
            # skipped; a partially-new surface is narrowed to the
            # uncovered rows (auth-context rows retained) so the
            # module still runs once against every new surface.
            if _mctx is not None:
                uncovered, covered_paths = self._uncovered_paths(
                    name, _mctx, auth)
                if covered_paths and not uncovered:
                    _skip_duplicate(
                        name,
                        f"module+surface+actor already covered "
                        f"({len(covered_paths)} path(s), label={label})")
                    continue
                if covered_paths and uncovered:
                    ctx_by_module[name] = self._narrow_ctx(
                        _mctx, uncovered)
                    _mctx = ctx_by_module[name]
                    self._dedupe_stats["narrowed_dispatches"] += 1
            # Cross-worker trace consult at dispatch (backstop): an
            # identical module+surface+actor dispatch already ran
            # this hunt — e.g. it errored, so no coverage was
            # recorded, but repeating the exact dispatch in the same
            # hunt still re-sends the same probes.
            _sig_paths = tuple(endpoint_paths(
                getattr(_mctx, "endpoints", None),
                getattr(_mctx, "surface", None))) if _mctx else ()
            # Signature carries method+params too: same path with a
            # new param is new surface, not an identical dispatch.
            _sig_surface = tuple(sorted(
                (p, m, tuple(sorted(params)))
                for (p, m), params in
                self._ctx_surface_map(_mctx).items())) if _mctx else ()
            signature = (name, _sig_paths, _sig_surface, auth)
            if _sig_paths and signature in self._dispatched_signatures:
                _skip_duplicate(
                    name,
                    f"identical module+surface+actor already ran "
                    f"({len(_sig_paths)} path(s))")
                continue
            if _sig_paths:
                self._dispatched_signatures.add(signature)
            runnable.append(name)

        workers = max(1, int(getattr(self, "workers", 1) or 1))
        # Timing/browser/raw-socket modules are serialized even in
        # parallel mode: their proof depends on undisturbed timing or a
        # single browser/socket, and parallel noise would corrupt it.
        _SERIAL_ONLY = {"race_condition", "smuggling", "dom_xss",
                        "client_secrets", "client_redirect",
                        "browser_finishers"}
        parallel_names = [n for n in runnable if n not in _SERIAL_ONLY]
        serial_names = [n for n in runnable if n in _SERIAL_ONLY]
        use_parallel = workers > 1 and ctx is not None \
            and len(parallel_names) > 1

        def _worker_ctx(name: str, objective=None, llm=None):
            """Fresh context per objective worker: cloned client (shared
            governor/budget/scope), copied info/session, and ONLY the
            objective + proven facts as extra context. Serial mode keeps
            the shared ctx (session/info side effects persist, as
            before). Findings/graph/feed merge on the main thread."""
            import copy as _copy
            from dataclasses import replace as _dc_replace
            base = ctx_by_module.get(name) or ctx
            if base is None:
                return None
            surface = list(base.surface or [])
            if objective is not None and objective.attempt > 1:
                # Fresh retry, different path: alternate sink order so
                # the retry is not the identical probe sequence.
                surface = list(reversed(surface))
            if objective is not None and llm is not None:
                steered = self._llm_steer(objective, llm, surface)
                if steered is not None:
                    surface = steered
            config = dict(base.config or {})
            if objective is not None:
                config["objective"] = {
                    "module": objective.module,
                    "title": objective.title,
                    "attempt": objective.attempt,
                    "strategy": objective.strategy,
                    "model": objective.model_name,
                    "proven_facts": list(objective.proven_facts),
                    "budget": {"max_steps": objective.budget.max_steps,
                               "max_time_s": objective.budget.max_time_s,
                               "max_requests":
                                   objective.budget.max_requests},
                }
            if not use_parallel:
                return _dc_replace(base, surface=surface, config=config,
                                   llm=llm if llm is not None else base.llm)
            client = self.client.clone() \
                if hasattr(self.client, "clone") else base.client
            session = _copy.copy(base.session) if base.session else None
            if session is not None:
                session.client = client
            return _dc_replace(base, client=client, surface=surface,
                               config=config,
                               llm=llm if llm is not None else base.llm,
                               info=dict(base.info or {}),
                               session=session)

        # -- Coordinator + objective workers (XBOW shape, phase 4) -- #
        # Every runnable module becomes ONE narrow objective with a
        # fresh context and hard budgets; the coordinator prioritises,
        # dispatches bounded workers, retires them, retries failures
        # fresh with proven facts (alloy model swapped), and tracks
        # coverage. Deterministic modules are the worker tools; an LLM
        # worker steers high-priority objectives when a brain exists.
        from .coordinator import Budget as _Budget
        from .coordinator import Coordinator as _Coordinator
        from .coordinator import Objective as _Objective
        from .coordinator import WorkerResult as _WorkerResult
        from .llm import alloy_models as _alloy_models
        _meta = plan_meta or {}
        _proven = tuple(
            f"confirmed: {f.title} at {f.endpoint}"[:200]
            for f in self.findings
            if getattr(f, "confidence", "") == "confirmed")[-8:]
        from .specialists import agent_for as _agent_for
        objectives = []
        for _i, _name in enumerate(runnable):
            _m = _meta.get(_name) or {}
            _paths = tuple(endpoint_paths(
                getattr(ctx_by_module.get(_name) or ctx, "endpoints", None),
                getattr(ctx_by_module.get(_name) or ctx, "surface", None))
                ) if ctx is not None else ()
            objectives.append(_Objective(
                module=_name,
                title=(_m.get("rationale") or
                       f"Prove or rule out {_name} on "
                       f"{len(_paths)} surface path(s)"),
                attack_class=_name,
                surface_paths=_paths,
                # Plan order is the priority tie-break (stable).
                priority=float(_m.get("priority", 0.5)) - _i * 0.001,
                budget=_Budget(),
                proven_facts=_proven, agent=_agent_for(_name),
                serial=_name in _SERIAL_ONLY or not use_parallel))
        try:
            _models = _alloy_models(getattr(self, "llm", None))
        except Exception:
            _models = []
        coordinator = _Coordinator(
            max_workers=workers if use_parallel else 1, max_retries=1,
            models=_models, on_event=self._emit)
        retried: list[str] = []

        def _executor(objective, llm):
            name = objective.module
            if objective.attempt > 1 and name not in retried:
                retried.append(name)
                self._decide(f"module {name} errored — fresh worker "
                             "retrying a different path before marking "
                             "it UNKNOWN")
            on_module_start(name)
            wctx = _worker_ctx(name, objective, llm)
            captured: list[Finding] = []
            budget_exc = None
            try:
                engine.run(wctx, names=[name],
                           on_module=lambda n, f: captured.extend(f))
            except BudgetExceeded as e:
                budget_exc = e
            error = None if budget_exc is not None else \
                engine.errors.get(name)
            requests_used = None
            transcript = getattr(getattr(wctx, "client", None),
                                 "transcript", None)
            if transcript is not None and use_parallel:
                requests_used = len(transcript)
            return _WorkerResult(objective=objective, findings=captured,
                                 error=error, budget_error=budget_exc,
                                 requests_used=requests_used,
                                 context=wctx)

        def _on_result(result):
            on_module(result.objective.module, result.findings,
                      worker_ctx=result.context)
            if result.budget_error is not None:
                budget_stopped.append(result.budget_error)

        try:
            coordinator.run(objectives, _executor, on_result=_on_result,
                            label=label)
        except TargetDown:
            # Findings streamed through on_module stand.
            pass
        try:
            self.info.setdefault("coordinator_waves", []).append({
                "label": label, **coordinator.stats,
                "coverage_cells": len(coordinator.coverage),
                "proven_facts": len(coordinator.proven_facts)})
        except Exception:
            pass

        # Deterministic result ordering: plan order, regardless of which
        # worker finished first. Dedupe in finalize then also sees a
        # stable order (first-wins ties are reproducible).
        result: list[Finding] = []
        for name in names:
            result.extend(results_by_name.get(name, []))

        for name in names:
            rec = self._module_ledger.setdefault(name, {"runs": 0, "findings": 0})
            rec["attempts"] = engine.attempts.get(name, rec["runs"])
            rec["failed_attempts"] = engine.failed_attempts.get(name, 0)
            rec["retried"] = name in retried
            if name in engine.errors:
                rec["error"] = engine.errors[name]
        wave_info = {"label": label, "workers": workers if use_parallel else 1,
                     "modules": len(runnable),
                     "serialized": serial_names if use_parallel else [],
                     "wall_s": round(_t.monotonic() - _wave_started, 2),
                     "budget_stopped": bool(budget_stopped)}
        try:
            self.info.setdefault("parallel_waves", []).append(wave_info)
        except Exception:
            pass
        if budget_stopped:
            exc = budget_stopped[0]
            self.info["budget_wrap_up"] = {
                "kind": exc.kind, "detail": exc.detail,
                "note": "attack wave stopped early: budget exhausted; "
                        "untested surface is UNKNOWN, never safe"}
            self._log(f"    [budget] {exc} — wave stopped, "
                  f"{len(result)} finding(s) stand")
            self._emit_budget("wave stopped")
        self._emit_coverage(f"after {label} wave")
        # Late surface discovery extends the frontier (termination
        # veto); the feed always shows the remaining frontier size.
        if label != "frontier":
            self._discover_new_paths(result)
        if getattr(self, "_frontier_cells", None):
            self._emit_frontier(f"after {label} wave")
        try:
            self.info["dispatch_dedupe"] = dict(self._dedupe_stats)
        except Exception:
            pass
        return result


    def run_modules(
        self,
        names: list[str],
        surface: list[dict] | None = None,
        endpoints: list[str] | None = None,
        label: str = "agent",
    ) -> list[Finding]:
        """Run a named subset of attack modules against a (possibly narrowed)
        surface, extend ``findings``, and return what they produced.

        This is the granular entry point the interactive agent uses to attack
        a specific endpoint/parameter set after observing earlier results.
        """
        ctx = self._make_ctx(surface=surface, endpoints=endpoints)
        result = self._run_modules(names, ctx, label=label)
        self.findings.extend(result)
        return result

    def _run_attack_plan(self, plan) -> None:
        names = [step.module for step in plan]
        meta = {step.module: {"priority": step.priority,
                              "rationale": step.rationale} for step in plan}
        result = self._run_modules(names, self._make_ctx(), label="attack",
                                   plan_meta=meta)
        self.findings.extend(result)
        from .attack import AttackEngine
        self.info["owasp_coverage"] = AttackEngine().owasp_coverage(names)

    def _run_pivot_wave(self) -> None:
        reasoner = ReasoningEngine(self.llm)
        pivots = reasoner.pivot(self.info, self.target, self.findings)
        if not pivots:
            self._decide("pivot: no follow-ups proposed — converged")
            self._log("    [pivot] no follow-ups proposed — converged")
            try:
                from .decider import Decision as _Decision
                self._record_decision(_Decision(
                    action="frontier", label="pivot to the coverage "
                    "frontier instead of re-probing this surface",
                    because="this surface is stuck (no pivot follow-ups "
                            "proposed); untested cells outrank re-treading",
                    confidence=0.8, expected_value=6.0,
                    alternatives=[{"label": "another wave on the same "
                                             "surface",
                                   "why": "stuck — no new evidence",
                                   "ev": 1.0}],
                    specialist="surface", kind="pivot",
                    guardrails=["scope gate enforced in code",
                                "confirmed = proof only"]))
            except Exception:
                pass
            return
        self._decide(f"pivoting on {len(pivots)} lead(s): " +
                     ", ".join(sorted({h.attack_class for h in pivots})[:8]))

        # Build a narrow, targeted context from the pivot sinks so modules aim
        # at exactly the endpoint/parameter the pivot named.
        surface: list[dict] = []
        endpoints: list[str] = []
        for h in pivots:
            if not h.endpoint:
                continue
            path = h.endpoint if h.endpoint.startswith("/") else "/" + h.endpoint
            endpoints.append(path)
            surface.append({"method": "GET", "path": path, "params": [h.param] if h.param else []})

        names: list[str] = []
        seen: set[str] = set()
        for h in pivots:
            if h.attack_class in seen:
                continue
            seen.add(h.attack_class)
            names.append(h.attack_class)

        if not names:
            return

        result = self._run_modules(names, self._make_ctx(surface=surface, endpoints=endpoints), label="pivot")
        # Only keep findings that are genuinely new (by title + endpoint).
        existing = {(f.title, f.endpoint) for f in self.findings}
        added = [f for f in result if (f.title, f.endpoint) not in existing]
        self.findings.extend(added)
        self.info.setdefault("pivot_trace", []).append(
            {"wave": len(self.info.get("pivot_trace", [])) + 1, "pivots": [
                {"class": h.attack_class, "endpoint": h.endpoint, "param": h.param,
                 "rationale": h.rationale, "source": h.source} for h in pivots
            ], "new_findings": len(added)}
        )

    def _store_trace(self, reasoning, hypotheses, plan, decision) -> None:
        self.info["reasoning"] = {
            "analysis": reasoning.get("analysis", ""),
            "hypotheses": [
                {"class": h.attack_class, "confidence": h.confidence, "rationale": h.rationale,
                 "owasp": h.owasp, "source": h.source}
                for h in hypotheses
            ],
            "plan": [
                {"module": s.module, "priority": round(s.priority, 2), "rationale": s.rationale}
                for s in plan
            ],
            "owasp_gaps": decision.owasp_gaps(plan),
        }
        if reasoning.get("analysis") and (self.llm and self.llm.enabled):
            self.info["executive_summary"] = reasoning["analysis"]

    # ------------------------------------------------------------- finalize

    def coverage_ledger(self) -> dict:
        """Prove nothing was missed: every registered module, run or not, why.

        The answer to 'did you miss anything?' is data, not vibes — each
        registered attack module appears here either under ``run`` (with run,
        attempt, and finding counts) or under ``not_run`` with an explicit
        reason. The ``frontier`` view is the ARTEX-style termination gate:
        untested / tested / stalled cells, with stalled modules retried once
        before they are allowed to settle.
        """
        from .attack import module_names
        from .taxonomy import coverage_matrix
        run: dict[str, dict] = {}
        frontier: dict[str, dict] = {}
        for n, rec in sorted(self._module_ledger.items()):
            failed = int(rec.get("failed_attempts") or 0)
            findings = int(rec.get("findings") or 0)
            stalled = bool(rec.get("error")) and findings == 0
            outcome = "stalled" if stalled else ("reported" if findings else "no_issue_found")
            run[n] = {**rec, "outcome": outcome}
            frontier[n] = {
                "state": "stalled" if stalled else "tested",
                "attempts": int(rec.get("attempts") or rec.get("runs") or 0),
                "failed_attempts": failed,
                "findings": findings,
                "outcome": outcome,
            }
            if rec.get("error"):
                frontier[n]["error"] = rec["error"]
        not_run: list[dict] = []
        for name in module_names():
            if name in run:
                continue
            if name == "race_condition" and self.enable_race is False:
                reason = "disabled via --no-race"
                state = "not_applicable"
            elif name == "smuggling" and self.enable_smuggling is False:
                reason = "disabled via --no-smuggling"
                state = "not_applicable"
            elif name in ("dom_xss", "client_secrets", "client_redirect") \
                    and self.enable_browser is False:
                reason = "browser disabled via --no-browser"
                state = "not_applicable"
            else:
                reason = "not executed this engagement"
                state = "untested"
            not_run.append({"module": name, "reason": reason})
            frontier[name] = {"state": state, "reason": reason, "attempts": 0,
                              "failed_attempts": 0, "findings": 0,
                              "outcome": "not_applicable" if state == "not_applicable" else "untested"}
        return {
            "modules_registered": len(module_names()),
            "modules_run": len(run),
            "run": run,
            "not_run": not_run,
            "frontier": frontier,
            "bug_classes": coverage_matrix(
                self._module_ledger,
                enable_browser=self.enable_browser,
                enable_race=self.enable_race,
                enable_smuggling=self.enable_smuggling,
            ),
            "untested_cells": sum(1 for c in frontier.values() if c["state"] == "untested"),
            "stalled_cells": sum(1 for c in frontier.values() if c["state"] == "stalled"),
            "endpoints_enumerated": len(self.info.get("endpoints") or []),
            "surface_inputs": len(self.info.get("surface") or []),
            "surface_frontier": self.frontier_snapshot(),
        }

    def _finalize(self) -> dict:
        if self.browser is not None:
            self.browser.close()
        self.findings = sort_findings(self._dedupe(self.findings))
        # Evidence-bound findings: bind payload/baseline/negative-control
        # request+response from the wire transcript and verify the verbatim
        # quote BEFORE the gate classifies — a quote mismatch downgrades.
        for f in self.findings:
            try:
                attach_evidence_bundle(f, self.client.transcript)
            except Exception:
                pass  # evidence binding must never fail a report
        self.info["evidence"] = {
            "confirmed_with_quote": sum(
                1 for f in self.findings
                if f.confidence == "confirmed" and f.quote_verified),
            "with_baseline": sum(1 for f in self.findings
                                 if f.baseline_evidence is not None),
            "with_negative_control": sum(
                1 for f in self.findings
                if f.negative_control_evidence is not None),
            "quote_mismatches": sum(1 for f in self.findings
                                    if "quote-mismatch" in (f.tags or [])),
        }
        # Coverage ledger: the report must be able to show what ran and what
        # was skipped (and why) — 'no gaps' is a claim we have to prove.
        from .validation import calibrate_all, counts as _gate_counts
        calibrate_all(self.findings)
        self.info["validation"] = _gate_counts(self.findings)
        if self.oast is not None:
            try:
                self.info["oast"] = self.oast.status()
            except Exception:
                pass
        self.info["coverage"] = self.coverage_ledger()
        # Budget + governor + parallelism snapshot for the report.
        try:
            self.info["budget"] = self._budget_snapshot()
        except Exception:
            pass
        # Dual graph summary for the report: hunt id, graph path, and
        # computed endpoint×module coverage (never credentials/evidence).
        if self.graph is not None:
            try:
                for f in self.findings:
                    self.graph.record_finding(
                        f, target=self.target, hunt_id=self.hunt_id)
                self._record_graph_surface()
                cov = self.graph.coverage(self.target)
                self.info["graph"] = {
                    "path": str(self.graph.path),
                    "hunt_id": self.hunt_id,
                    "resume": self.resume,
                    "coverage_pct": cov["pct"],
                    "cells_tested": cov["cells_tested"],
                    "cells_total": cov["cells_total"],
                    "endpoints": cov["endpoints"],
                    "modules": cov["modules"],
                }
                self.graph.finish_hunt(self.hunt_id)
            except Exception:
                pass
        # Deception warnings: any response that smelled like a honeypot fake
        # win lands here so the report can say the target fought back.
        if self.client.deception_hits:
            self.info["deception"] = self.client.deception_hits
        # Engine transparency: when running multi-engine, record each engine's
        # health/rotation state (names/models/base_urls only — never keys).
        status = getattr(self.llm, "status", None)
        if callable(status):
            self.info["llm_engines"] = status()
        # Every finding carries a reproducible PoC: generate one from evidence
        # when the module didn't supply its own.
        for f in self.findings:
            if not f.poc:
                f.poc = build_poc(f.evidence, f.endpoint)
            else:
                f.poc = redact_text(f.poc)

        # Reproduce-before-report: re-issue confirmed findings and downgrade any
        # that no longer demonstrate their effect (opt-in, bounded).
        if self.verify_findings:
            self.info["verification"] = self._verify_findings()

        # Persist to the durable knowledge store (cross-run memory) and, when
        # enabled, auto-create skills from the most valuable new techniques.
        self._learn()
        # Capability ledger + frontier + unlocked chains for the report.
        self.info["frontier"] = self.frontier_snapshot()
        # Planner queue + dispatch trace for the report: what replanned
        # mid-hunt, what dispatched, what is still vetoing/blocked.
        try:
            self.info["planner"] = self.planner_snapshot()
        except Exception:
            pass
        if self.ledger is not None:
            try:
                from .ledger import unlocked_chains
                cap = self.ledger.capabilities(self.target)
                self.info["capabilities"] = cap
                self.info["unlocked_chains"] = unlocked_chains(
                    cap.get("grants") or [], self.skills.list())
            except Exception:
                pass

        # Learning + research transparency: the report shows what the agent
        # knew coming in, what it looked up, and what it learned this run.
        if self.learning is not None:
            try:
                self.info["learning"] = self.learning.stats(self._stack_sig)
            except Exception:
                pass
        if self.research is not None:
            self.info["research"] = self.research.summary()

        os.makedirs(self.out_dir, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        base = os.path.join(self.out_dir, f"zeroday-{stamp}")
        paths = {}
        # Hermes final report: delta vs last session + blocker + ask +
        # self-improvement patch, in the evidence file and the
        # Markdown report. Chat enriches it with session stats.
        try:
            hermes = self._hermes_finalize(base + ".hermes.md")
            if hermes:
                with open(base + ".hermes.md", "w",
                          encoding="utf-8") as f:
                    f.write(hermes["evidence_text"] + "\n")
                paths["hermes"] = base + ".hermes.md"
        except Exception:
            pass  # report quality must never fail the report
        with open(base + ".json", "w", encoding="utf-8") as f:
            f.write(to_json(self.findings, self.info, self.target))
        paths["json"] = base + ".json"
        with open(base + ".md", "w", encoding="utf-8") as f:
            f.write(to_markdown(self.findings, self.info, self.target))
        paths["markdown"] = base + ".md"
        with open(base + ".html", "w", encoding="utf-8") as f:
            f.write(to_html(self.findings, self.info, self.target))
        paths["html"] = base + ".html"
        with open(base + ".transcript.jsonl", "w", encoding="utf-8") as f:
            for rec in self.client.transcript:
                row = asdict(rec)
                row["url"] = redact_url(row.get("url"))
                row["request_headers"] = redact_headers(
                    row.get("request_headers"))
                row["response_headers"] = redact_headers(
                    row.get("response_headers"))
                from .findings import redact_body as _rb
                row["request_body"] = _rb(row.get("request_body"))
                row["response_body"] = redact_text(row.get("response_body"))
                f.write(json.dumps(row, default=str) + "\n")
        paths["transcript"] = base + ".transcript.jsonl"
        # ARTEX-style at-a-glance dashboard: filterable, evidence-hashed,
        # sanitized (no key material, no raw transcript). Always emitted.
        try:
            from .dashboard import render_dashboard
            with open(base + ".dashboard.html", "w", encoding="utf-8", newline="") as f:
                f.write(render_dashboard(json.loads(to_json(self.findings, self.info, self.target))))
            paths["dashboard"] = base + ".dashboard.html"
        except Exception:
            pass  # the dashboard is a bonus view; it must never fail a report
        return {"findings": self.findings, "info": self.info, "paths": paths}

    def _hermes_finalize(self, evidence_path: str) -> dict | None:
        """Build the Hermes final report for this hunt.

        Snapshot delta (diff before capture, findings included),
        blocker/ask from real state, and the self-improvement skill
        patch — guarded so a second finalize (report tool) neither
        re-patches nor diffs against the snapshot it just recorded.
        """
        from .hermes_report import (build_hermes_report,
                                    stats_line_from_info)
        key = (len(self.findings),
               tuple(sorted(getattr(f, "stable_id", "")
                            for f in self.findings)),
               int(self.info.get("requests_made") or 0))
        same = getattr(self, "_hermes_finalized_key", None) == key
        if same and self.info.get("hermes_report"):
            delta = self.info.get("snapshot_delta")
            self_line = (self.info.get("self_improvement") or {}).get(
                "line", "")
        else:
            delta = None
            try:
                from .snapshots import (diff_snapshot, make_artifact,
                                        record_snapshot)
                artifacts = []
                endpoints = sorted(set(self.info.get("endpoints")
                                       or []))
                artifacts.append(make_artifact(
                    "inventory", "endpoints", endpoints=endpoints))
                artifacts.append(make_artifact(
                    "inventory", "findings",
                    finding_ids=[getattr(f, "stable_id", "")
                                 for f in self.findings]))
                for cfg in self.info.get("configs") or []:
                    if isinstance(cfg, dict) and cfg.get("name"):
                        artifacts.append(make_artifact(
                            "config", str(cfg["name"]),
                            cfg.get("content") or ""))
                if self.info.get("graphql_schema"):
                    artifacts.append(make_artifact(
                        "graphql", "schema",
                        schema=self.info["graphql_schema"]))
                delta = diff_snapshot(self.target, artifacts)
                record_snapshot(self.target, artifacts)
            except Exception:
                delta = None
            self.info["snapshot_delta"] = delta
            # Self-improvement: patch the skill this hunt used (or the
            # closest builtin) with lessons + case-study reference.
            self_line = ""
            if getattr(self, "auto_skill", True):
                try:
                    from .hermes_report import choose_blocker, normalize_row
                    from .skills import patch_skill_with_case_study
                    rows = [normalize_row(f) for f in self.findings]
                    blocker = choose_blocker(rows, self.info)
                    confirmed = [r for r in rows
                                 if r.get("classification") == "confirmed"
                                 or r.get("confidence") == "confirmed"]
                    lessons = [
                        f"confirmed: {r['title']} at {r['endpoint']}"
                        for r in confirmed[:3]]
                    if delta and delta.get("new_endpoints"):
                        lessons.append(
                            "new surface since last session: "
                            + ", ".join(delta["new_endpoints"][:6])
                            + " — hunt the delta first")
                    lessons.append(
                        f"blocker: {blocker['question']} Needed: "
                        f"{blocker['needed']}")
                    used = [e.get("name") for e in
                            self.info.get("skills_used") or []
                            if isinstance(e, dict) and e.get("name")]
                    skill_name = used[0] if used else _skill_for_rows(rows)
                    host = urlsplit(self.target).hostname or "target"
                    patched = patch_skill_with_case_study(
                        skill_name,
                        case_title=f"{host} hunt "
                                   f"{datetime.now(timezone.utc):%Y-%m-%d}",
                        lessons=lessons, target=self.target,
                        evidence_path=evidence_path,
                        library=getattr(self, "skills", None))
                    self.info["self_improvement"] = patched
                    self_line = patched["line"]
                    self._emit({"type": "narration", "text": self_line,
                                "label": "self-improvement"})
                except Exception:
                    self_line = ""
            self._hermes_finalized_key = key
        lessons_text = ""
        recalled = (self.info.get("playbook") or {}).get(
            "lessons_recalled") or []
        if recalled:
            lessons_text = "\n".join(
                f"- {r.get('lesson', '')}" for r in recalled[:3]
                if isinstance(r, dict))
        hermes = build_hermes_report(
            kind="Hunt", target=self.target, findings=self.findings,
            info=self.info, delta=delta,
            lessons_recalled=lessons_text,
            evidence_path=evidence_path,
            stats_line=stats_line_from_info(self.info),
            self_improvement_line=self_line,
            decisions=self.info.get("decisions") or [])
        self.info["hermes_report"] = {
            "text": hermes["text"], "blocker": hermes["blocker"],
            "counts": hermes["counts"],
            "evidence_path": evidence_path,
            "generated_at": hermes["generated_at"],
        }
        return hermes


    def _learn(self) -> None:
        """Persist findings/assets to the knowledge store and auto-create skills.

        Cross-run memory (the ARTEX dual-graph analog): every finding is stored
        with its technique + evidence so a later run can recall it, and — when
        ``auto_skill`` is on — the highest-value *new* technique becomes a
        reusable skill. Never raises: learning failure must not fail the report.
        """
        try:
            host = urlsplit(self.target).hostname or ""
            self.knowledge.record_asset("host", host)
            self.knowledge.record_asset("endpoint", normalize_endpoint(self.target))
            for ep in (self.info.get("endpoints") or [])[:200]:
                self.knowledge.record_asset("endpoint", ep)
            for sub in (self.info.get("subdomains") or [])[:200]:
                self.knowledge.record_asset("domain", sub)
            for f in self.findings:
                technique = (f.category or "unknown").replace(" ", "-")
                self.knowledge.record_technique(technique, description=f.title,
                                                tags=f.tags or [])
                self.knowledge.record_finding(
                    f, technique=technique,
                    verified=(f.confidence == "confirmed"),
                    target=self.target,
                )
            # Playbook lessons: what this hunt taught, per target/tech,
            # recalled at the next hunt/task start. Confirmed findings
            # and chains are lessons; a hunt with no proof records the
            # UNKNOWN surfaces instead of a false 'clean' lesson.
            try:
                from .playbook import chain_paths, record_lesson
                tech = self.info.get("tech") or []
                confirmed = [f for f in self.findings
                             if f.confidence == "confirmed"]
                for f in confirmed[:5]:
                    record_lesson(
                        self.knowledge, target=self.target, tech=tech,
                        surface=str(f.category or ""),
                        lesson=f"confirmed: {f.title} at {f.endpoint}",
                        outcome="confirmed")
                for chain in chain_paths(self.findings)[:3]:
                    record_lesson(
                        self.knowledge, target=self.target, tech=tech,
                        lesson=f"chain ({chain['status']}): "
                               f"{chain['path']} -> {chain['impact']}",
                        outcome=chain["status"])
                if not confirmed:
                    unknowns = (self.info.get("playbook") or {}).get(
                        "unknowns") or []
                    record_lesson(
                        self.knowledge, target=self.target, tech=tech,
                        lesson="no confirmed findings; UNKNOWN remains: "
                               + ("; ".join(unknowns[:2])
                                  or "untested surface"),
                        outcome="unknown")
            except Exception:
                pass
            # Bounded memory: after learning, compact so the store keeps only
            # what is worth remembering (precise, important, recent).
            pruned = self.knowledge.compact()
            if pruned.get("pruned_by_age") or pruned.get("pruned_by_cap"):
                self.info["memory_compaction"] = pruned
        except Exception:
            pass

        # Learning engine: record every module's outcome for this stack so the
        # next engagement plans smarter (what worked / what found nothing).
        if self.learning is not None:
            try:
                rows = self.learning.record_engagement(
                    self._stack_sig, self._module_ledger, self.findings,
                    target=self.target)
                self.info["learning_recorded"] = rows
            except Exception:
                pass

        # Skill outcomes: success only when a CONFIRMED finding is
        # attributed to the skill's modules (module:<name> tag). Stats
        # persist in the skill usage sidecar; the outcome + any verified
        # grants land in the capability ledger, graph and trace store.
        # Unverified outcomes grant nothing and start no chain.
        if not self._skill_outcomes_recorded:
            self._skill_outcomes_recorded = True
            for row in getattr(self, "_selected_skills", []) or []:
                skill = row["skill"]
                attributed = [
                    f for f in self.findings
                    if any(f"module:{m}" in (f.tags or [])
                           for m in skill.modules)]
                confirmed = [f for f in attributed
                             if f.confidence == "confirmed"]
                ran = any(self._module_ledger.get(m, {}).get("runs")
                          for m in skill.modules)
                outcome = ("success" if confirmed else
                           "lead" if attributed else
                           "no_finding" if ran else "not_run")
                try:
                    stats = self.skills.record_outcome(
                        skill.name, outcome, findings=len(attributed))
                except Exception:
                    stats = {}
                for entry in self.info.get("skills_used") or []:
                    if entry.get("name") == skill.name:
                        entry["outcome"] = outcome
                        entry["attributed_findings"] = len(attributed)
                        entry["confirmed_findings"] = len(confirmed)
                        entry["stats"] = stats
                self._emit({"type": "skill", "name": skill.name,
                            "text": f"🧩 skill {skill.name} outcome: "
                                    f"{outcome} ({len(confirmed)} "
                                    f"confirmed / {len(attributed)} "
                                    f"attributed finding(s))"})
                self._ledger_write(
                    lambda led, _s=skill, _o=outcome, _a=attributed,
                    _c=confirmed: led.record_capability(
                        kind="skill", name=_s.name, outcome=_o,
                        target=self.target, hunt_id=self.hunt_id,
                        capability=_s.category, findings=len(_a),
                        confirmed=len(_c),
                        detail={"modules": _s.modules}))
                if outcome == "success":
                    for grant in skill.grants:
                        self._ledger_write(
                            lambda led, _g=grant, _s=skill:
                            led.record_grant(
                                capability=_g, source=_s.name,
                                target=self.target, hunt_id=self.hunt_id,
                                verified=True))
                elif attributed:
                    for grant in skill.grants:
                        self._ledger_write(
                            lambda led, _g=grant, _s=skill:
                            led.record_grant(
                                capability=_g, source=_s.name,
                                target=self.target, hunt_id=self.hunt_id,
                                verified=False))
                self._trace(skill.name, "skill",
                            f"skill {skill.name} outcome {outcome}: "
                            f"{len(confirmed)} confirmed, "
                            f"{len(attributed)} attributed")
                self._graph_write(lambda g, _s=skill, _o=outcome:
                                  g.record_fact(
                                      f"skill outcome: {_s.name} {_o}",
                                      anchor=f"host:{urlsplit(self.target).hostname or ''}",
                                      hunt_id=self.hunt_id,
                                      detail={"skill": _s.name,
                                              "outcome": _o},
                                      dedupe_key=f"fact:skill-outcome:{self.hunt_id}:{_s.name}"))

        if not self.auto_skill:
            return
        try:
            self._auto_create_skill()
        except Exception:
            pass

    def _auto_create_skill(self) -> str | None:
        """Draft + save a skill from the top confirmed finding, if genuinely new.

        Returns the saved skill path, or ``None`` when nothing new was worth
        capturing (no confirmed findings, or the technique is already a skill).
        """
        from .skills import draft_skill_from_finding

        candidates = [f for f in self.findings
                      if f.confidence == "confirmed" and f.severity in ("critical", "high", "medium")]
        if not candidates:
            return None
        # Pick the highest-severity finding with a usable PoC.
        order = {"critical": 0, "high": 1, "medium": 2}
        f = sorted(candidates, key=lambda x: order.get(x.severity, 9))[0]

        skill = draft_skill_from_finding(
            self.llm,
            title=f.title,
            severity=f.severity,
            endpoint=f.endpoint,
            description=f.description,
            remediation=f.remediation,
            poc=f.poc or "",
            tags=f.tags or [],
            evidence=f.evidence.as_dict() if f.evidence else None,
        )
        if skill is None:
            return None
        # Don't clobber an existing skill, and don't re-create a near-duplicate.
        if skill.name in self.skills.names():
            return None
        for existing in self.skills.list():
            if existing.relevance(skill.description) > 0.7 and existing.created_by == "agent":
                return None
        path = self.skills.save(skill)
        self.info["created_skill"] = {"name": skill.name, "path": path,
                                      "from_finding": f.title}
        self._log(f"    [learn] auto-created skill: {skill.name} -> {path}")
        return path

    def _verify_findings(self, max_checks: int = 25) -> dict:
        """Re-issue confirmed findings and downgrade any that fail to reproduce.

        The evidence discipline made operational: a finding is only worth
        reporting if the same request still demonstrates the same effect a
        second time. Non-reproducing findings are downgraded to ``suspected``
        and tagged ``failed-recheck`` — never silently deleted.
        """
        import requests as _requests

        # Browser-executed proofs (tag "executed") cannot be re-issued over
        # plain HTTP — their proof medium is the browser. Replaying them as
        # HTTP would falsely downgrade real, executed XSS.
        confirmed = [f for f in self.findings
                     if f.confidence == "confirmed" and "single-use" not in (f.tags or [])
                     and "executed" not in (f.tags or [])]
        checked = 0
        downgraded = 0
        for f in confirmed[:max_checks]:
            ev = f.evidence
            if (ev is None or not ev.url or not ev.method or ev.method == "INTERNAL"
                    or ev.status is None):
                continue
            # Scope re-check before replay: evidence can be authored by an
            # LLM-written module, so reproduce-before-report must never fire a
            # request at a host the engagement is not authorized to touch.
            scope = getattr(self, "scope", None)
            if scope is not None:
                ok_url, reason = scope.check_url(ev.url)
                ok_egress, _ips, eg_reason = scope.egress_resolved_allowed(ev.url)
                if not (ok_url and ok_egress):
                    f.confidence = "suspected"
                    if "scope-recheck-blocked" not in f.tags:
                        f.tags.append("scope-recheck-blocked")
                    self.info.setdefault("scope_blocks", []).append(
                        {"kind": "verify-replay",
                         "detail": f"{ev.url} — {reason if not ok_url else eg_reason}"})
                    checked += 1
                    downgraded += 1
                    continue
            budget = getattr(self, "budget", None)
            if budget is not None:
                try:
                    budget.consume_request()
                except Exception:
                    break  # budget spent: keep findings as-is, wrap up
                governor = getattr(self, "governor", None)
                if governor is not None and self.rate_limit:
                    governor.acquire(ev.url)
            try:
                headers = dict(ev.request_headers or {})
                if ev.request_body and not any(k.lower() == "content-type" for k in headers):
                    try:
                        json.loads(ev.request_body)
                        headers["Content-Type"] = "application/json"
                    except Exception:
                        pass
                r = _requests.request(
                    ev.method, ev.url,
                    headers=headers or None,
                    data=ev.request_body,
                    timeout=min(self.client.timeout, 8.0),
                    verify=self.client.verify_tls,
                    allow_redirects=False,
                )
                ok = _reproduced(ev, r.status_code, r.text)
            except Exception:
                ok = False
            checked += 1
            if not ok:
                f.confidence = "suspected"
                f.tags.append("failed-recheck")
                downgraded += 1
        return {"checked": checked, "downgraded": downgraded}

    @staticmethod
    def _dedupe(findings: list[Finding]) -> list[Finding]:
        """Drop duplicate findings by (title, endpoint), keeping the stronger one.

        A confirmed finding wins over a suspected duplicate of the same thing.
        """
        best: dict[tuple[str, str], Finding] = {}
        for f in findings:
            # Same bug, same path, different payload in the query string is
            # ONE finding — not four SQLi reports for four quote variants.
            key = (f.title, urlsplit(f.endpoint or "").path or f.endpoint)
            if key not in best:
                best[key] = f
            elif f.confidence == "confirmed" and best[key].confidence != "confirmed":
                best[key] = f
        return list(best.values())

    # ------------------------------------------------------------ progress

    def _log(self, *args) -> None:
        """Console detail line — only when no live feed is attached.

        With a UI/headless feed (on_event), chat narration + Activity
        carry this; printing it too was half the flood (every module
        line twice). Benchmark/library runs without a feed keep the
        plain console log."""
        if getattr(self, "on_event", None) is None:
            print(*args)

    def _emit(self, event: dict) -> None:
        """Fine-grained live event -> UI (dict protocol; legacy (key,label)
        callbacks still work for phase events). Never breaks a hunt.
        Thread-safe: parallel workers emit module-start events."""
        cb = getattr(self, "on_event", None)
        if cb is None:
            return
        lock = getattr(self, "_emit_lock", None)
        if lock is None:
            lock = self._emit_lock = threading.Lock()
        with lock:
            try:
                cb(event)
            except TypeError:
                try:
                    cb(event.get("key", event.get("type", "step")),
                       event.get("label") or event.get("name") or "")
                except Exception:
                    pass
            except Exception:
                pass

    def _step_ev(self, name, state, detail="", **kw):
        self._emit({"type": "step", "name": name, "state": state,
                    "detail": detail, **kw})

    def _think(self, text):
        self._emit({"type": "thinking", "text": text})

    def _decide(self, text):
        self._emit({"type": "decision", "text": text})

    def _record_decision(self, decision, *, narrate: bool = True) -> dict:
        """Autonomous decision: narrate it, log it to info/trace/graph
        so 'why did you do that / why stop' answers from the log."""
        try:
            row = decision.as_dict()
        except Exception:
            return {}
        self.info.setdefault("decisions", []).append(row)
        self.info["decisions"] = self.info["decisions"][-50:]
        if narrate:
            self._emit({"type": "narration", "text": row["narration"],
                        "label": "deciding"})
            self._decide(row["narration"])
        self._trace("decider", "decision", row["narration"])
        self._graph_write(lambda g, _r=row: g.record_fact(
            f"decision: {_r['action']} — {_r['label']}",
            anchor=f"host:{urlsplit(self.target).hostname or ''}",
            hunt_id=self.hunt_id,
            detail={"action": _r["action"], "because": _r["because"],
                    "confidence": _r["confidence"],
                    "expected_value": _r["expected_value"],
                    "alternatives": _r["alternatives"],
                    "kind": _r["kind"]},
            dedupe_key=f"fact:decision:{self.hunt_id}:{_r['kind']}:"
                       f"{_r['action']}:{len(self.info['decisions'])}"))
        return row

    def _llm_steer(self, objective, llm, surface):
        """LLM worker steering for one objective, fail-closed.

        The model sees ONLY the objective, proven facts, and the
        in-scope surface (paths+params) — fresh context, no credentials,
        no evidence bodies. It may narrow focus to a subset of that
        surface; anything outside the given surface is discarded
        (scope below the model). The deterministic module still has to
        prove any finding. Only high-priority objectives spend a call.
        Returns a narrowed surface or None (full surface, unchanged).
        """
        if llm is None or not getattr(llm, "enabled", False):
            return None
        if getattr(objective, "priority", 0) < 0.7 or not surface:
            return None
        try:
            rows = [{"path": r.get("path"), "method": r.get("method"),
                     "params": list(r.get("params") or [])}
                    for r in surface[:40] if isinstance(r, dict)]
            out = llm.complete(
                "You are a pentest worker with ONE objective. Reply with "
                "JSON only: {\"focus_paths\": [paths from the list], "
                "\"why\": \"one sentence\"}. Choose at most 8 paths most "
                "likely to prove the objective. Never invent paths.",
                f"Objective: {objective.title}\n"
                f"Module/tool: {objective.module}\n"
                f"Proven facts: {list(objective.proven_facts)}\n"
                f"Surface: {rows}",
                temperature=0.2, max_tokens=300)
            data = llm.parse_json(out) if out else None
            focus = [str(x) for x in (data or {}).get("focus_paths") or []]
            allowed = {r.get("path") for r in surface
                       if isinstance(r, dict)}
            focus = [x for x in focus if x in allowed][:8]
            if not focus:
                return None
            narrowed = [r for r in surface
                        if r.get("path") in focus
                        or re.search(r"/(login|register|signup|auth)(/|$)",
                                     str(r.get("path") or ""))]
            self.info.setdefault("llm_worker_steering", []).append({
                "module": objective.module, "attempt": objective.attempt,
                "model": objective.model_name, "focus_paths": focus,
                "why": str((data or {}).get("why") or "")[:200]})
            return narrowed or None
        except Exception:
            return None

    def _narrate(self, template: str, label: str = "") -> None:
        """Plain-English colleague narration for chat.

        Deterministic template by default; when a brain is configured
        the LLM rephrases the same proven facts in one sentence
        (fail-closed to the template, counts/facts only — never
        credentials or evidence)."""
        text = template
        llm = getattr(self, "llm", None)
        if llm is not None and getattr(llm, "enabled", False):
            try:
                from .livefeed import llm_narrator
                narrator = llm_narrator(llm)
                said = narrator({"phase": label or "hunt",
                                 "label": template,
                                 "confirmed": sum(
                                     1 for f in self.findings
                                     if getattr(f, "confidence", "")
                                     == "confirmed"),
                                 "leads": sum(
                                     1 for f in self.findings
                                     if getattr(f, "classification", "")
                                     == "lead"),
                                 "hardening": sum(
                                     1 for f in self.findings
                                     if getattr(f, "classification", "")
                                     == "hardening")}) \
                    if narrator else None
                if said:
                    text = said
            except Exception:
                text = template
        self._emit({"type": "narration", "text": text})

    def _found(self, findings):
        from .validation import calibrate
        for f in findings or []:
            try:
                attach_evidence_bundle(f, self.client.transcript)
            except Exception:
                pass
            calibrate(f)
            # Exploration graph: finding anchored to its endpoint node
            # (deduped by stable ID; re-recording updates classification).
            self._graph_write(lambda g, _f=f: g.record_finding(
                _f, target=self.target, hunt_id=self.hunt_id))
            self._emit({"type": "finding",
                        "severity": getattr(f, "severity", "info"),
                        "title": getattr(f, "title", "?"),
                        "endpoint": getattr(f, "endpoint", ""),
                        "classification": getattr(f, "classification", "lead"),
                        "stable_id": getattr(f, "stable_id", ""),
                        "confidence": getattr(f, "confidence", "suspected")})
        # Validator stage (explicit, separate from discovery): the gate
        # re-checks every proposed batch and emits its own verdict
        # event (aggregated in chat, full detail in Activity/report).
        if findings:
            try:
                from .coordinator import validate_findings
                # Sequencing (Ahmi photo 2026-12-31): the validator
                # line fired on the first recon batch, before surface
                # mapping, and read out of order. The gate still runs
                # on every batch immediately; only its NARRATION waits
                # until recon/surface are mapped, then announces once
                # with the deferred count. Later batches announce in
                # order.
                if getattr(self, "_surface_mapped", False):
                    self._emit({"type": "agent", "agent": "validator",
                                "state": "running",
                                "text": "Agent validator: validating and "
                                        f"chaining… ({len(findings)} "
                                        "proposal(s) to confirm or kill)"})
                else:
                    self._validator_deferred = int(
                        getattr(self, "_validator_deferred", 0)) \
                        + len(findings)
                validate_findings(list(findings), on_event=self._emit)
            except Exception:
                pass
        # Event-driven planner: confirmed findings enqueue follow-up
        # intents the moment they land, mid-hunt — dispatch is the
        # debounced planner_phase between waves / before termination.
        self._planner_observe(findings)

    def _phase(self, key: str, label: str) -> None:
        self._log(f"\n[=] {label}")
        self._emit({"type": "phase", "key": key, "label": label})
