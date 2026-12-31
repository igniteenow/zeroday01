"""Autonomous decision-making — the agent decides itself what to do.

Given a goal/target or a vague "hunt microsoft.com", the decider picks:
scope interpretation, recon order, which specialists, hypotheses ranked
by expected value, tool install/build, pivot when stuck, chain attempts,
when surface is exhausted, when to stop/report, and what blocker truly
needs a human. No menus, no asking what next.

Every decision is visible and explainable:

    Deciding: mine JS bundles next because the SPA shell has no forms
    and the API surface lives in JS (confidence 0.81, EV 6.5); skipping
    authenticated IDOR because it needs a second test account (human).

Guardrails are code-enforced here, not prompt-enforced: candidates that
leave scope, need dangerous approval, exceed budget, chain from
unconfirmed parents, or need a human are never auto-chosen — they are
recorded as skipped alternatives with the reason. The deterministic
core needs no LLM; hypotheses/specialists come from the existing
playbook + specialists modules, so this wires the brain that exists
instead of duplicating it.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .findings import redact_text

# Actions the chat layer can execute as a self-directed continuation.
# Anything outside this set is advice, never auto-executed.
EXECUTABLE_ACTIONS = {
    "recon_sweep", "subdomain_enum", "live_hosts", "collect_urls",
    "js_extract", "param_discovery", "fingerprint", "fuzz_dirs",
    "attack", "pivot", "exploit", "retest", "browse", "web_research",
    "playbook_next", "identity_diff", "report", "stop",
}

_SEVERITY_IMPACT = {"critical": 10.0, "high": 8.0, "medium": 5.0,
                    "low": 2.5, "info": 1.0}


@dataclass
class Candidate:
    action: str
    label: str
    because: str
    confidence: float = 0.5        # 0..1, grounded in observed surface
    impact: float = 5.0            # 0..10 if it pays off
    cost: float = 1.0              # relative requests/time cost
    specialist: str = ""
    human_only: bool = False       # needs token/account/manual input
    dangerous: bool = False        # needs dangerous-action approval
    in_scope: bool = True
    module: str = ""               # attack module, when action=attack

    @property
    def expected_value(self) -> float:
        ev = (self.impact * max(0.0, min(1.0, self.confidence))
              / max(0.25, self.cost))
        if self.human_only:
            ev *= 0.15             # cannot run now; pivot instead
        if self.dangerous:
            ev *= 0.3              # approval-gated, never silent
        if not self.in_scope:
            ev = 0.0               # scope is absolute
        return round(ev, 2)

    def skip_reason(self) -> str:
        if not self.in_scope:
            return "outside the pinned scope (never widened by deciding)"
        if self.human_only:
            return "needs a human (token/account/manual confirmation)"
        if self.dangerous:
            return "dangerous action — needs your approval first"
        return f"lower expected value (EV {self.expected_value})"


@dataclass
class Decision:
    action: str
    label: str
    because: str
    confidence: float
    expected_value: float
    alternatives: list = field(default_factory=list)  # skipped, w/ why
    specialist: str = ""
    module: str = ""
    human_only: bool = False
    dangerous: bool = False
    guardrails: list = field(default_factory=list)
    ts: float = field(default_factory=time.time)
    kind: str = "next"             # scope|recon|hypothesis|pivot|stop|...

    def narration(self) -> str:
        text = (f"Deciding: {self.label} because {self.because} "
                f"(confidence {self.confidence:.2f}, "
                f"EV {self.expected_value})")
        if self.alternatives:
            alt = self.alternatives[0]
            text += (f"; skipping {alt['label']} because "
                     f"{alt['why']}")
            if len(self.alternatives) > 1:
                text += (f"; also considered "
                         f"{', '.join(a['label'] for a in self.alternatives[1:3])}")
        return redact_text(text) + "."

    def as_dict(self) -> dict:
        return {
            "action": self.action, "label": self.label,
            "because": self.because,
            "confidence": round(self.confidence, 2),
            "expected_value": self.expected_value,
            "alternatives": self.alternatives,
            "specialist": self.specialist, "module": self.module,
            "human_only": self.human_only,
            "dangerous": self.dangerous,
            "guardrails": self.guardrails, "kind": self.kind,
            "ts": self.ts, "narration": self.narration(),
        }


def _decision_from(candidates: list[Candidate], *, kind: str,
                   guardrails: list[str]) -> Decision:
    ranked = sorted(candidates, key=lambda c: -c.expected_value)
    # Auto-choose only what code allows: in scope, no human needed,
    # not dangerous. If everything needs a human/approval, the
    # decision is to report that blocker — not to ask a menu.
    runnable = [c for c in ranked
                if c.in_scope and not c.human_only and not c.dangerous]
    chosen = runnable[0] if runnable else None
    if chosen is None:
        top = ranked[0] if ranked else Candidate(
            "stop", "stop and report", "no candidate surface remains")
        return Decision(
            action="stop", label="stop and report the blocker",
            because=(f"the highest-value remaining work "
                     f"({top.label}) {top.skip_reason()}, and nothing "
                     f"runnable outranks reporting honestly"),
            confidence=0.9, expected_value=top.expected_value,
            alternatives=[{"label": c.label, "why": c.skip_reason(),
                           "ev": c.expected_value}
                          for c in ranked[:3]],
            human_only=top.human_only, dangerous=top.dangerous,
            guardrails=guardrails, kind="stop")
    alternatives = [{"label": c.label, "why": c.skip_reason(),
                     "ev": c.expected_value}
                    for c in ranked if c is not chosen][:3]
    return Decision(
        action=chosen.action, label=chosen.label,
        because=chosen.because, confidence=chosen.confidence,
        expected_value=chosen.expected_value,
        alternatives=alternatives, specialist=chosen.specialist,
        module=chosen.module, guardrails=guardrails, kind=kind)


# --------------------------------------------------------------------------- #
# Scope interpretation for vague orders
# --------------------------------------------------------------------------- #

def decide_scope(text: str, target: str,
                 existing_scope: dict | None = None) -> tuple[dict, Decision]:
    """Interpret scope from a vague order, conservatively.

    An explicit scope statement (already parsed by agent_chat) always
    wins. A bare-domain order ("hunt microsoft.com") starts exact-host:
    deciding must never widen authorization, and subdomain expansion
    is a separate, explicit operator choice. A loopback/lab target is
    exact by construction. Returns (scope_dict, decision).
    """
    existing = dict(existing_scope or {})
    host = (urlsplit(target if "://" in str(target)
                     else "https://" + str(target)).hostname or "")
    if existing.get("hosts") or existing.get("excluded") or \
            existing.get("include_subdomains") is not None:
        scope = existing
        label = (f"keep the pinned scope ({', '.join(scope.get('hosts') or [host])}"
                 + (", subdomains included"
                    if scope.get("include_subdomains") else
                    ", exact host") + ")")
        because = ("you already pinned it; deciding never widens or "
                   "narrows an explicit scope")
        return scope, Decision(
            action="scope", label=label, because=because,
            confidence=0.95, expected_value=9.0,
            alternatives=[{"label": "re-interpret scope from the "
                                     "vague order",
                           "why": "explicit scope beats inference",
                           "ev": 1.0}],
            guardrails=["scope gate enforced in code on every request"],
            kind="scope")
    scope = {"hosts": [host] if host else [],
             "include_subdomains": False, "excluded": [],
             "exact": True, "decided": True}
    return scope, Decision(
        action="scope",
        label=f"scope = {host} exact host first",
        because=("a vague order authorizes the named host, not its "
                 "whole subdomain estate; I recon the host, and "
                 "subdomain expansion stays your explicit call"),
        confidence=0.85, expected_value=8.0,
        alternatives=[{"label": f"hunt *.{host} subdomains too",
                       "why": "deciding never widens authorization",
                       "ev": 0.0}],
        guardrails=["scope gate enforced in code on every request",
                    "passive-only labels for anything out of scope"],
        kind="scope")


# --------------------------------------------------------------------------- #
# Recon order + specialists + hypotheses
# --------------------------------------------------------------------------- #

def decide_recon_order(observations: dict | None = None) -> Decision:
    """Order recon by what is unknown: fingerprint → JS/API surface →
    params → subdomains/live hosts → fuzz. Known surface is skipped,
    with the reason said out loud."""
    obs = observations or {}
    candidates: list[Candidate] = []
    if not obs.get("tech"):
        candidates.append(Candidate(
            "fingerprint", "fingerprint the stack first",
            "tech determines which hypotheses are even plausible",
            confidence=0.9, impact=6, cost=0.5, specialist="recon"))
    if not (obs.get("js_endpoints") or obs.get("endpoints")):
        candidates.append(Candidate(
            "js_extract", "mine JS bundles for endpoints",
            "modern SPAs hide the whole API surface in JS; forms "
            "alone under-map it",
            confidence=0.8, impact=8, cost=1, specialist="surface"))
    if not obs.get("params"):
        candidates.append(Candidate(
            "param_discovery", "discover hidden parameters",
            "injection needs inputs; unmapped params are untested "
            "sinks", confidence=0.7, impact=7, cost=1.5,
            specialist="surface"))
    if not obs.get("subdomains"):
        candidates.append(Candidate(
            "subdomain_enum", "enumerate subdomains (passive first)",
            "sibling hosts are where forgotten surface lives — "
            "labelled passive-only until scope allows probing",
            confidence=0.65, impact=7, cost=1, specialist="recon"))
    if obs.get("subdomains") and not obs.get("live_hosts"):
        candidates.append(Candidate(
            "live_hosts", "probe which discovered hosts are live",
            "a dead host list is not surface; live ones are",
            confidence=0.85, impact=6, cost=0.5, specialist="recon"))
    candidates.append(Candidate(
        "fuzz_dirs", "fuzz directories/content paths",
        "hidden routes (admin, backup, config) only appear when "
        "asked for", confidence=0.55, impact=6, cost=2,
        specialist="surface"))
    candidates.append(Candidate(
        "collect_urls", "collect historical/archived URLs",
        "old URLs reveal retired-but-live endpoints",
        confidence=0.5, impact=5, cost=1, specialist="recon"))
    return _decision_from(candidates, kind="recon", guardrails=[
        "scope gate on every probe", "passive-only out of scope"])


def decide_hypotheses(observations: dict | None = None, *,
                      limit: int = 5) -> list[Decision]:
    """Rank playbook hypotheses by expected value (impact × priority)
    and assign each to its specialist. Returns decisions, best first;
    the first carries the skipped alternatives."""
    obs = observations or {}
    try:
        from .playbook import hypotheses as _hyps
        from .specialists import agent_for
        hyps = _hyps(obs, limit=limit + 3)
    except Exception:
        hyps, agent_for = [], (lambda m: "surface")
    candidates = []
    for h in hyps:
        module = (h.get("modules") or [""])[0]
        candidates.append(Candidate(
            "attack",
            f"test {h.get('surface')} via {module or 'attack modules'}",
            str(h.get("evidence") or "observed surface suggests it"),
            confidence=min(0.95, 0.35 + int(h.get("priority") or 0) / 160),
            impact=float(h.get("impact") or 3) * 2,
            cost=1.5, specialist=agent_for(module) if module else "",
            module=module))
    if not candidates:
        return [decide_recon_order(obs)]
    ranked = sorted(candidates, key=lambda c: -c.expected_value)
    decisions = []
    for i, c in enumerate(ranked[:limit]):
        alts = ([{"label": a.label, "why": a.skip_reason(),
                  "ev": a.expected_value}
                 for a in ranked if a is not c][:3] if i == 0 else [])
        decisions.append(Decision(
            action=c.action, label=c.label, because=c.because,
            confidence=c.confidence, expected_value=c.expected_value,
            alternatives=alts, specialist=c.specialist,
            module=c.module, kind="hypothesis",
            guardrails=["confirmed = proof + negative control",
                        "leads never escalate without proof"]))
    return decisions


# --------------------------------------------------------------------------- #
# Next action: pivot when stuck, chain, tool build/install, stop
# --------------------------------------------------------------------------- #

def _row_class(row: dict) -> str:
    cls = str(row.get("classification") or "").lower()
    if cls in ("confirmed", "lead", "hardening"):
        return cls
    conf = str(row.get("confidence") or "").lower()
    return ("confirmed" if conf == "confirmed" else
            "hardening" if conf == "hardening" else "lead")


def decide_next(state: dict | None = None) -> Decision:
    """The autonomous next step from real hunt/task state.

    State keys (all optional): target, findings (rows), info,
    observations, tried (action names already done this task),
    stuck_waves (waves with no new findings), budget_exhausted,
    blocker (from hermes_report.choose_blocker), missing_tools,
    user_said_stop, continuations_done, max_continuations.
    """
    state = state or {}
    guardrails = ["scope gate enforced in code",
                  "dangerous actions need approval",
                  "budgets cap requests/time/tokens",
                  "confirmed = proof only (precision gate)"]
    if state.get("user_said_stop"):
        return Decision(
            action="stop", label="stop and report",
            because="you said stop; autonomy never overrides that",
            confidence=1.0, expected_value=0.0, guardrails=guardrails,
            kind="stop")
    if int(state.get("continuations_done") or 0) >= \
            int(state.get("max_continuations", 2)):
        return Decision(
            action="stop", label="stop and report",
            because=("self-directed continuation budget for this task "
                     "is spent; reporting beats looping"),
            confidence=0.9, expected_value=0.0, guardrails=guardrails,
            kind="stop")
    if state.get("budget_exhausted"):
        return Decision(
            action="stop", label="stop and report with what we have",
            because=("the hunt budget is exhausted; untested surface "
                     "is UNKNOWN in the report, never claimed safe"),
            confidence=0.95, expected_value=0.0,
            alternatives=[{"label": "keep hunting past budget",
                           "why": "budgets are code-enforced caps",
                           "ev": 0.0}],
            guardrails=guardrails, kind="stop")

    rows = list(state.get("findings") or [])
    info = state.get("info") or {}
    obs = state.get("observations") or {}
    tried = set(state.get("tried") or [])
    stuck = int(state.get("stuck_waves") or 0)
    blocker = state.get("blocker") or {}
    confirmed = [r for r in rows if _row_class(r) == "confirmed"]
    leads = sorted((r for r in rows if _row_class(r) == "lead"),
                   key=lambda r: -_SEVERITY_IMPACT.get(
                       str(r.get("severity") or "info").lower(), 1))
    candidates: list[Candidate] = []

    # Blocker first as a candidate — so skipping it is explained.
    if blocker:
        candidates.append(Candidate(
            "blocker", f"chase the blocker ({blocker.get('lead', '')[:70]})",
            "it is the highest-value untested lead",
            confidence=0.7, impact=9, cost=1,
            human_only=bool(blocker.get("human_only")),
            dangerous=bool(blocker.get("dangerous"))))

    # Chain attempts: only from confirmed parents (precision gate).
    chains = (info.get("playbook") or {}).get("chains") or []
    provable = [c for c in chains
                if str(c.get("status") or "").lower()
                in ("confirmed", "provable", "ready")]
    if len(confirmed) >= 2 and "pivot" not in tried:
        candidates.append(Candidate(
            "pivot", "chain the confirmed findings into impact",
            f"{len(confirmed)} confirmed parents exist; tiny bugs "
            f"compose only from proof",
            confidence=0.75, impact=9, cost=1.5,
            specialist="validator"))
    elif provable and "exploit" not in tried:
        candidates.append(Candidate(
            "exploit", "escalate the provable chain to bounded impact",
            "the chain's parents are confirmed, so impact proof is "
            "legitimate", confidence=0.7, impact=9, cost=1.5,
            specialist="validator"))

    # Verify the top lead ourselves when no human is needed.
    if leads and not blocker.get("human_only") and "attack" not in tried:
        top = leads[0]
        candidates.append(Candidate(
            "attack",
            f"verify the top lead ({str(top.get('title'))[:60]})",
            "a lead is a question, not a finding; a canary + negative "
            "control settles it",
            confidence=0.6,
            impact=_SEVERITY_IMPACT.get(
                str(top.get("severity") or "info").lower(), 3),
            cost=1, specialist="validator"))

    # Stuck surface → pivot to a different surface, don't re-tread.
    recon = decide_recon_order(obs)
    if stuck >= 1 or not rows:
        candidates.append(Candidate(
            recon.action, recon.label,
            ("the current surface is stuck (no new findings), so I "
             "pivot surface instead of re-probing it: "
             + recon.because) if stuck else recon.because,
            confidence=recon.confidence,
            impact=8 if stuck else 7, cost=1,
            specialist=recon.specialist))
    # Fresh-surface options not yet tried.
    for action, label, because, conf, impact, cost, spec in (
            ("js_extract", "mine JS bundles for fresh endpoints",
             "JS-held API surface is the most commonly missed",
             0.75, 8, 1, "surface"),
            ("fuzz_dirs", "fuzz directories for hidden routes",
             "admin/backup/config routes only appear when asked",
             0.55, 6, 2, "surface"),
            ("param_discovery", "discover hidden parameters",
             "unmapped params are untested injection sinks",
             0.65, 7, 1.5, "surface"),
            ("collect_urls", "collect historical URLs",
             "retired-but-live endpoints hide in archives",
             0.5, 5, 1, "recon")):
        if action not in tried:
            candidates.append(Candidate(
                action, label, because, confidence=conf,
                impact=impact, cost=cost, specialist=spec))

    # Tool install/build: only when a hypothesis needs a missing tool.
    for tool in state.get("missing_tools") or []:
        candidates.append(Candidate(
            "install_tool", f"install {tool}",
            f"a ranked hypothesis needs {tool} and it is missing",
            confidence=0.8, impact=6, cost=1, dangerous=True))
    if state.get("needs_custom_probe") and "build_tool" not in tried:
        candidates.append(Candidate(
            "build_tool", "build a custom probe for this sink",
            "no stock module fits the observed sink shape",
            confidence=0.6, impact=7, cost=2, specialist="injection",
            dangerous=True))

    # Hypothesis attack wave (specialist-assigned).
    for d in decide_hypotheses(obs, limit=2):
        if d.action == "attack" and d.module and \
                f"attack:{d.module}" not in tried:
            candidates.append(Candidate(
                "attack", d.label, d.because,
                confidence=d.confidence, impact=8, cost=1.5,
                specialist=d.specialist, module=d.module))

    if confirmed and "retest" not in tried:
        candidates.append(Candidate(
            "retest", "retest the confirmed findings",
            "proof that still reproduces is the report's backbone; "
            "fixed ones must not be claimed live",
            confidence=0.85, impact=5, cost=0.5,
            specialist="validator"))

    # Dedupe by action+module, keep highest EV.
    best: dict[tuple, Candidate] = {}
    for c in candidates:
        key = (c.action, c.module)
        if key not in best or c.expected_value > best[key].expected_value:
            best[key] = c
    candidates = list(best.values())
    # Already-tried actions are skipped alternatives, not re-runs —
    # unless nothing else exists (then stop/report wins below).
    fresh = [c for c in candidates
             if c.action not in tried or c.action == "blocker"]
    if not fresh:
        return Decision(
            action="stop", label="stop and report",
            because=("surface exhausted for this task: every runnable "
                     "next step was already tried, and what remains "
                     "needs a human or more budget"),
            confidence=0.9, expected_value=0.0,
            alternatives=[{"label": c.label,
                           "why": "already tried this task",
                           "ev": c.expected_value}
                          for c in candidates[:3]],
            guardrails=guardrails, kind="stop")
    decision = _decision_from(fresh, kind="pivot" if stuck else "next",
                              guardrails=guardrails)
    # Surface exhausted check: a stop decision from _decision_from
    # means everything left needs a human/approval — say so plainly.
    return decision


# --------------------------------------------------------------------------- #
# Idle / 24-7: decide the next target/task from goals + coverage gaps
# --------------------------------------------------------------------------- #

def decide_abandon_tool(tool: str, elapsed_s: float, cap_s: float,
                        *, skipped: bool = False) -> Decision:
    """Slow external tool: abandon/skip it and move on (never silent,
    never 'clean' — the surface stays UNKNOWN)."""
    if skipped:
        return Decision(
            action=f"skip_tool:{tool}",
            label=f"skipping {tool}",
            because=(f"the external-recon budget is spent "
                     f"({elapsed_s:.0f}s elapsed) and the rest of the "
                     f"hunt is worth more than waiting"),
            confidence=0.9, expected_value=2.0,
            alternatives=[{"label": f"wait for {tool}",
                           "why": "unbounded wait froze the hunt "
                                     "silently (484s in Ahmi's photo)"}],
            specialist="recon", kind="tool_abandon")
    return Decision(
        action=f"abandon_tool:{tool}",
        label=f"abandoning {tool} after {elapsed_s:.0f}s",
        because=(f"it hit its hard cap ({cap_s:.0f}s) and the rest "
                 f"of the hunt is worth more than waiting; its "
                 f"surface stays UNKNOWN, not clean"),
        confidence=0.9, expected_value=2.0,
        alternatives=[{"label": f"keep waiting for {tool}",
                       "why": "unbounded wait froze the hunt "
                                 "silently (484s in Ahmi's photo)"}],
        specialist="recon", kind="tool_abandon")


def decide_idle_next(jobs: list[dict] | None,
                     coverage_gaps: dict | None = None,
                     *, now: float | None = None) -> Decision:
    """Pick the next scheduled job by expected value: overdue first,
    then targets with the biggest coverage gaps / recent failures
    backed off. Never invents a target — only operator-authorized
    jobs are candidates (authorization recorded at schedule time)."""
    now = now if now is not None else time.time()
    gaps = coverage_gaps or {}
    candidates: list[Candidate] = []
    for job in jobs or []:
        if not job.get("enabled", True):
            continue
        target = str(job.get("target") or "")
        if not target:
            continue
        overdue_h = max(0.0, (now - float(job.get("next_run") or now))
                        / 3600)
        gap = float(gaps.get(target) or gaps.get(job.get("id")) or 0)
        fails = int(job.get("fail_count") or 0)
        confidence = 0.9 if overdue_h > 0 else 0.4
        impact = min(10.0, 4 + min(3.0, overdue_h) + min(3.0, gap / 20))
        candidates.append(Candidate(
            "hunt" if job.get("kind", "hunt") == "hunt" else "retest",
            f"run scheduled {job.get('kind', 'hunt')} on {target}",
            (f"it is {overdue_h:.1f}h overdue"
             if overdue_h else "it is the next due job")
            + (f" with {int(gap)} coverage-gap cell(s)" if gap else "")
            + (f"; {fails} recent failure(s) already backed off"
               if fails else ""),
            confidence=confidence, impact=impact,
            cost=1 + fails, specialist="recon"))
    if not candidates:
        return Decision(
            action="stop", label="stay idle",
            because=("no operator-authorized scheduled job is due; "
                     "deciding never invents a target"),
            confidence=0.95, expected_value=0.0,
            guardrails=["only operator-authorized jobs run",
                        "scope never widened by deciding"],
            kind="idle")
    decision = _decision_from(candidates, kind="idle", guardrails=[
        "only operator-authorized jobs run",
        "scope never widened by deciding",
        "budgets cap every run"])
    return decision


def explain_decisions(decisions: list[dict], *, question: str = "") -> str:
    """'Why did you do that / why stop' — answered from the decision
    log, not invented. Latest decision first, alternatives included."""
    rows = [d for d in decisions or [] if isinstance(d, dict)]
    if not rows:
        return ("No autonomous decision is logged yet in this session "
                "— give me a target and I'll decide, act, and log why.")
    lines = []
    if "stop" in (question or ""):
        stops = [d for d in rows if d.get("kind") == "stop"
                 or d.get("action") == "stop"]
        if stops:
            last = stops[-1]
            lines.append(f"Why I stopped: {last.get('because')}.")
    last = rows[-1]
    lines.append(f"Last decision: {last.get('narration') or last.get('label')}")
    if last.get("guardrails"):
        lines.append("Guardrails in force: "
                     + "; ".join(last["guardrails"]) + ".")
    earlier = rows[-4:-1]
    if earlier:
        lines.append("Earlier decisions:")
        for d in earlier:
            lines.append(f"- {d.get('narration') or d.get('label')}")
    return redact_text("\n".join(lines))


def user_said_stop(text: str) -> bool:
    """Explicit stop/report-only instruction inside a work order."""
    low = (text or "").lower()
    return bool(re.search(
        r"\b(then stop|and stop|stop after|report only|just report|"
        r"do not continue|don't continue|no continuation|one pass only|"
        r"single pass)\b", low))
