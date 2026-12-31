"""Reasoning and decision engines — the agent's brain.

Three-engine architecture (the user-facing mental model):

* **ReasoningEngine** — turns passive recon into a structured *target model* and a
  set of falsifiable *hypotheses* ("this param likely reaches a template engine").
  Deterministic rule-based reasoning runs with no LLM; an optional LLM layer adds
  deeper, data-grounded analysis and is always merged (never trusted blindly).

* **DecisionEngine** — scores hypotheses, maps them to concrete attack modules,
  deduplicates, and emits an ordered *attack plan* with a rationale per step. It
  adapts: after each wave of attacks, new evidence re-enters the hypotheses.

* **AttackEngine** (``attack.py``) — executes the plan; the modules do the work.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from .attack import get_module, module_names
from .llm import LLM, LLMRouter

# Module name -> (default weight, owasp label used in rationale). The weight
# reflects expected severity/impact; the decision engine multiplies by confidence.
SEVERITY_WEIGHT = {"critical": 5.0, "high": 4.0, "medium": 3.0, "low": 2.0, "info": 1.0}
CONFIDENCE_WEIGHT = {"high": 1.0, "medium": 0.7, "low": 0.4}

# Always-on modules: cheap, universal, run regardless of hypotheses.
ALWAYS_ON = [
    "security_headers", "cookie_flags", "http_methods", "verbose_errors",
    "tls_config", "outdated_components", "host_header", "cors",
]


@dataclass
class Hypothesis:
    attack_class: str
    confidence: str
    rationale: str
    owasp: list[str] = field(default_factory=list)
    endpoint: str = ""
    param: str = ""
    source: str = "deterministic"


@dataclass
class PlanStep:
    module: str
    priority: float
    rationale: str
    owasp: list[str] = field(default_factory=list)


@dataclass
class TargetModel:
    tech: list[str] = field(default_factory=list)
    waf: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    surface: list[dict] = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    os: str | None = None

    @classmethod
    def from_info(cls, info: dict) -> "TargetModel":
        return cls(
            tech=list(info.get("tech") or []),
            waf=list(info.get("waf") or []),
            endpoints=list(info.get("endpoints") or []),
            surface=list(info.get("surface") or []),
            headers=dict(info.get("headers") or {}),
            os=info.get("os"),
        )


class ReasoningEngine:
    """Produces hypotheses about the target from recon data (+ optional LLM)."""

    def __init__(self, llm: LLM | LLMRouter | None = None) -> None:
        self.llm = llm

    # ------------------------------------------------------------------ API

    def analyze(self, info: dict, target: str, prior: list = None) -> dict:
        """Return {"analysis": str, "hypotheses": list[Hypothesis]}."""
        model = TargetModel.from_info(info)
        det = self._deterministic(model)
        llm_hyp: list[Hypothesis] = []
        analysis = "Deterministic rule-based analysis."
        if self.llm and self.llm.enabled:
            llm_result = self._llm_analyze(info, target, prior or [])
            if llm_result:
                analysis = llm_result.get("analysis") or analysis
                llm_hyp = llm_result.get("hypotheses") or []
        # Merge: LLM hypotheses first (higher trust), then deterministic de-duped.
        merged: dict[str, Hypothesis] = {}
        for h in llm_hyp + det:
            if h.attack_class in merged:
                continue
            merged[h.attack_class] = h
        return {"analysis": analysis, "hypotheses": list(merged.values())}

    # ----------------------------------------------------------- deterministic

    def _deterministic(self, m: TargetModel) -> list[Hypothesis]:
        hyp: list[Hypothesis] = []

        def add(cls: str, conf: str, why: str, owasp: list[str] | None = None) -> None:
            mod = get_module(cls)
            hyp.append(Hypothesis(
                attack_class=cls,
                confidence=conf,
                rationale=why,
                owasp=owasp or (mod.owasp if mod else []),
            ))

        params = [p for s in m.surface for p in s.get("params", [])]
        pl = {p.lower() for p in params}
        tech_l = " ".join(m.tech).lower()

        # Input surface implies injection-class risks.
        if params:
            add("reflected_xss", "medium", "User-controlled parameters are reflected into responses.")
            add("sqli", "medium", "Query parameters may reach a database query.")
            add("ssti", "low", "Template-rendered parameters may reach a template engine.")
            add("command_injection", "low", "Parameters may reach a shell command (ping/host/import style).")
            add("path_traversal", "medium", "File/path parameters may reach filesystem access.")
        # URL-accepting params imply SSRF.
        if pl & {"url", "uri", "image", "src", "file", "path", "endpoint", "target"}:
            add("ssrf", "medium", "URL-accepting parameter observed; may reach a server-side fetcher.")
        if pl & {"url", "next", "redirect", "return", "returnurl", "returnto", "r", "goto", "callback", "dest"}:
            add("open_redirect", "medium", "Redirect-style parameter observed.")
        if pl & {"price", "amount", "cost", "quantity", "qty", "discount"}:
            add("logic_flaws", "medium", "Price/quantity parameters present; client-side totals may be trusted.")
        # Numeric resource endpoints imply IDOR.
        numeric = any(e.rstrip("/").rsplit("/", 1)[-1].isdigit() for e in m.endpoints)
        if numeric:
            add("idor", "medium", "Numeric resource identifiers observed; authorization may be per-object.")
        # Auth surface.
        has_login = any("login" in (s.get("path") or "").lower() for s in m.surface) or any(
            "login" in e.lower() for e in m.endpoints)
        if has_login or any("form" in (s.get("path") or "").lower() for s in m.surface):
            add("default_credentials", "low", "Login form present; default/weak credentials may be accepted.")
        # Tech-specific hypotheses.
        if "django" in tech_l or "jinja" in tech_l:
            add("ssti", "medium", "Django/Jinja fingerprint suggests template-injection reachability.")
        if "wordpress" in tech_l:
            add("sqli", "low", "WordPress fingerprint: plugin/parameter injection surface.")
        if "spring" in tech_l or "actuator" in " ".join(m.endpoints).lower():
            add("deserialization", "low", "Java/Spring surface may accept serialized objects.")
        if ".net" in tech_l or "asp.net" in tech_l:
            add("deserialization", "low", "ASP.NET surface may accept serialized view state.")
        if "php" in tech_l:
            add("xxe", "low", "PHP/XML surface may expand external entities.")
        # Stack-aware hunting: the fingerprint dictates the threat model
        # (Java -> deserialization, PHP -> LFI/wrappers, Node -> prototype
        # pollution, Python -> SSTI/pickle, IIS -> Windows paths/ViewState).
        # One hypothesis per module, highest-priority rationale wins.
        from .stackmap import stack_hypotheses
        existing = {h.attack_class for h in hyp}
        for mod_name, why in stack_hypotheses(m.tech):
            if mod_name not in existing:
                add(mod_name, "medium", why)
                existing.add(mod_name)
        if pl & {"cmd", "host", "ip", "ping"}:
            add("command_injection", "medium", "Command-like parameter observed.")
        # CORS / JWT / smuggling are cheap and always worth a look.
        add("cors", "low", "CORS policy may reflect arbitrary origins.")
        add("jwt", "low", "JWT-bearing cookies/headers may be weakly signed.")
        add("smuggling", "low", "A reverse proxy may be vulnerable to request smuggling (raw-socket probe).")
        # State-changing endpoints imply race conditions.
        race_hints = ("coupon", "redeem", "transfer", "buy", "vote", "order", "checkout", "claim")
        if any(h in " ".join(m.endpoints).lower() for h in race_hints):
            add("race_condition", "low", "State-changing endpoint observed; TOCTOU window may exist.")
        return hyp

    # ------------------------------------------------------------------- LLM

    def _llm_analyze(self, info: dict, target: str, prior: list) -> dict | None:
        known = set(module_names())
        ctx = {
            "target": target,
            "tech": info.get("tech", []),
            "waf": info.get("waf", []),
            "endpoints": (info.get("endpoints") or [])[:80],
            "input_surface": info.get("surface", []),
            "prior_findings": [str(f) for f in (prior or [])][:20],
        }
        system = (
            "You are a senior web application penetration tester reasoning about a target "
            "before attacking it. Produce a JSON object with two keys:\n"
            '  "analysis": a 3-6 sentence assessment of the target stack and its most likely weaknesses,\n'
            '  "hypotheses": a list of at most 10 attack hypotheses. Each is {"attack_class", '
            '"endpoint", "param", "confidence", "rationale"}. "attack_class" MUST be one of: '
            + ", ".join(sorted(known))
            + '.\n"confidence" is low/medium/high. "rationale" is one sentence grounded in the supplied data.'
        )
        text = self.llm.complete(system, json.dumps(ctx, indent=2), temperature=0.2, max_tokens=1400)
        data = self.llm.parse_json(text)
        if not data:
            return None
        hyp: list[Hypothesis] = []
        for h in data.get("hypotheses", []):
            cls = h.get("attack_class", "")
            if cls not in known:
                continue
            hyp.append(Hypothesis(
                attack_class=cls,
                confidence=h.get("confidence", "medium"),
                rationale=h.get("rationale", ""),
                endpoint=h.get("endpoint", ""),
                param=h.get("param", ""),
                source="llm",
            ))
        return {"analysis": data.get("analysis", ""), "hypotheses": hyp}

    # ------------------------------------------------------------------- pivot

    def pivot(self, info: dict, target: str, findings: list) -> list[Hypothesis]:
        """After a wave of attacks, propose targeted follow-ups grounded in findings.

        This is the adaptive half of the loop: the first pass runs a broad plan,
        and this method turns *what was actually found* into specific next checks
        (endpoint + parameter), so the agent iterates rather than re-scanning the
        same checklist. LLM-driven when available, otherwise a deterministic
        derivation from the findings.
        """
        if self.llm and self.llm.enabled:
            llm = self._llm_pivot(info, target, findings)
            if llm:
                return llm
        return self._deterministic_pivots(info, findings)

    def _deterministic_pivots(self, info: dict, findings: list) -> list[Hypothesis]:
        hyp: list[Hypothesis] = []
        surface = info.get("surface", []) or []
        endpoints = info.get("endpoints", []) or []
        titles = " ".join(f.title.lower() for f in findings)

        # Auth surface -> targeted injection on the login/username field.
        auth_sinks: set[tuple[str, str]] = set()
        for s in surface:
            path = s.get("path") or ""
            if re.search(r"login|signin|auth", path, re.I):
                for p in s.get("params", []):
                    if re.search(r"user|name|email|login|account", p, re.I):
                        auth_sinks.add((path, p))
        for path, param in list(auth_sinks)[:3]:
            hyp.append(Hypothesis("sqli", "medium",
                                  f"Login parameter `{param}` may reach a SQL auth query.",
                                  ["A03"], endpoint=path, param=param, source="pivot"))
            hyp.append(Hypothesis("nosql_injection", "low",
                                  f"Login parameter `{param}` may reach a NoSQL auth query.",
                                  ["A03"], endpoint=path, param=param, source="pivot"))

        # Numeric resource endpoints (IDOR surface) -> wider enumeration.
        numeric = [e for e in endpoints if re.search(r"/\d+/?$", e)]
        if numeric:
            hyp.append(Hypothesis("idor", "medium",
                                  "Numeric resource identifiers observed; enumerate a wider id range.",
                                  ["A01"], endpoint=numeric[0], param="", source="pivot"))

        # Admin surface reachable -> probe the admin subtree.
        if "admin" in titles or any("admin" in e.lower() for e in endpoints):
            hyp.append(Hypothesis("admin_access", "low",
                                  "Administrative surface reachable; probe admin subpaths.",
                                  ["A01"], endpoint="/admin", param="", source="pivot"))

        return hyp

    def _llm_pivot(self, info: dict, target: str, findings: list) -> list[Hypothesis] | None:
        known = set(module_names())
        ctx = {
            "target": target,
            "findings": [
                {"title": f.title, "severity": f.severity, "endpoint": f.endpoint,
                 "category": f.category,
                 "classification": getattr(f, "classification", "lead")}
                for f in (findings or [])[:30]
            ],
            "endpoints": (info.get("endpoints") or [])[:80],
            "input_surface": info.get("surface", []),
        }
        system = (
            "You are a senior penetration tester who just finished a first wave of attacks. "
            "Propose the next, most valuable targeted checks grounded in the findings below. "
            "Return a JSON object with a single key \"pivots\": a list of at most 8 objects, "
            "each {\"attack_class\", \"endpoint\", \"param\", \"confidence\", \"rationale\"}. "
            "\"attack_class\" MUST be one of: " + ", ".join(sorted(known)) + ". "
            "Each pivot must name a SPECIFIC endpoint (and a parameter where relevant) "
            "suggested by a finding — do not restate broad hypotheses. "
            "Findings classified lead/hardening are NOT vulnerabilities; "
            "pivot to verify or dismiss them, never to escalate them as proven."
        )
        text = self.llm.complete(system, json.dumps(ctx, indent=2), temperature=0.2, max_tokens=1200)
        data = self.llm.parse_json(text)
        if not data:
            return None
        hyp: list[Hypothesis] = []
        for p in data.get("pivots", []):
            cls = p.get("attack_class", "")
            if cls not in known:
                continue
            hyp.append(Hypothesis(
                attack_class=cls,
                confidence=p.get("confidence", "medium"),
                rationale=p.get("rationale", ""),
                endpoint=p.get("endpoint", ""),
                param=p.get("param", ""),
                source="llm-pivot",
            ))
        return hyp


class DecisionEngine:
    """Scores hypotheses and emits an ordered attack plan."""

    def plan(self, hypotheses: list[Hypothesis], info: dict | None = None,
             max_modules: int = 200,
             learned_weights: dict[str, float] | None = None) -> list[PlanStep]:
        steps: dict[str, PlanStep] = {}
        weights = learned_weights or {}

        def _learned(name: str, base: float) -> tuple[float, str]:
            """Apply the learning engine's multiplier, bounded and annotated."""
            w = weights.get(name, 1.0)
            if w == 1.0:
                return base, ""
            return base * w, f" [learned x{w:.2f} on this stack]"

        # Always-on modules first (cheap, universal) at a modest priority.
        for name in ALWAYS_ON:
            mod = get_module(name)
            if mod:
                steps[name] = PlanStep(name, 1.0, "Always-on baseline check.", list(mod.owasp))

        for h in hypotheses:
            mod = get_module(h.attack_class)
            if mod is None:
                continue
            sev_w = SEVERITY_WEIGHT.get(mod.default_severity, 3.0)
            conf_w = CONFIDENCE_WEIGHT.get(h.confidence, 0.7)
            boost = 0.3 if h.source == "llm" else 0.0
            priority, note = _learned(h.attack_class, sev_w * conf_w + boost)
            rationale = h.rationale + note
            # Highest-confidence rationale wins; otherwise keep the richer one.
            if h.attack_class not in steps:
                steps[h.attack_class] = PlanStep(h.attack_class, priority, rationale, list(mod.owasp))
            elif priority > steps[h.attack_class].priority:
                steps[h.attack_class] = PlanStep(h.attack_class, priority, rationale, list(mod.owasp))

        ordered = sorted(steps.values(), key=lambda s: -s.priority)

        # Coverage sweep: every registered module runs, even when no hypothesis
        # fired for it. A cheap detection canary (XXE, NoSQL, CRLF, admin access,
        # etc.) must not be skipped because a tech fingerprint failed to match.
        # Hypothesized modules keep their high priority and run first; the rest
        # are appended at a base priority so nothing is silently dropped.
        ranked = {s.module: i for i, s in enumerate(ordered)}
        remainder: list[PlanStep] = []
        for name in module_names():
            if name in steps or name in ranked:
                continue
            mod = get_module(name)
            if mod is None:
                continue
            remainder.append(
                PlanStep(name, 0.5, "Coverage sweep (no hypothesis triggered; cheap detection canary).", list(mod.owasp))
            )
        # Interleave the sweep after the high-priority hypotheses rather than
        # strictly at the tail, keeping the always-on baseline first.
        ordered = ordered + sorted(remainder, key=lambda s: s.module)
        return ordered[:max_modules]

    def owasp_gaps(self, plan: list[PlanStep]) -> list[str]:
        covered = {c for s in plan for c in s.owasp}
        return [c for c in ("A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10") if c not in covered]
