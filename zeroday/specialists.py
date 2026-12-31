"""Five specialized worker agents under one coordinator (Ahmi formula).

Not parallel modules renamed: each agent has a name, an objective, a
tool subset, a fresh context (only proven facts + its surface slice),
its own narration lines, and a hard budget. The coordinator assigns
objectives from hypotheses/surface, the five run CONCURRENTLY, results
merge on the main thread, and the validator/chainer agent — separate
from discovery — confirms (gate + negative control) and proposes
chains. Discovery never validates its own findings silently.

Agents:
  recon      map hosts/endpoints/tech; confirm in-scope surface
  surface    API/JS/params/fuzz; find the surface recon missed
  auth       session/JWT/access-control; probe identity boundaries
  injection  injection/XSS/file/SSRF; prove sinks with canaries
  validator  re-check every proposal, negative control, chain tiny bugs
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

SPECIALISTS: dict[str, dict] = {
    "recon": {
        "objective": "map hosts, endpoints and tech; confirm the "
                     "in-scope surface before anyone attacks it",
        "tools": ("recon_sweep", "subdomain_enum", "live_hosts",
                  "port_scan", "fingerprint", "collect_urls",
                  "hidden_routes", "obscure_files", "tls_config",
                  "outdated_components", "security_headers",
                  "cookie_flags", "http_methods", "verbose_errors",
                  "subdomain_takeover", "content_disclosures",
                  "policy_surface"),
        "verb": "mapping surface",
    },
    "surface": {
        "objective": "mine JS/APIs/params and fuzz directories; "
                     "surface recon missed is where bugs hide",
        "tools": ("js_extract", "param_discovery", "fuzz_dirs",
                  "graphql", "websocket", "cache_poisoning",
                  "host_header", "cors", "jsonp_email_leak",
                  "endpoint_behavior", "client_secrets",
                  "client_redirect", "js_secret_scan",
                  "sensitive_data", "error_response_intel",
                  "hidden_paywall", "hidden_seasonal_product",
                  "token_sale_pixel", "feedback_rigging",
                  "coupon_minting", "business_logic", "logic_flaws",
                  "race_condition", "smuggling", "waf_bypass"),
        "verb": "mining API surface",
    },
    "auth": {
        "objective": "probe session handling, JWT, access control "
                     "and identity boundaries",
        "tools": ("identity_diff", "idor", "idor_auth",
                  "admin_access", "mass_assignment", "csrf",
                  "open_redirect", "redirect_allowlist", "jwt",
                  "session_security", "broken_authentication",
                  "default_credentials", "registration_abuse",
                  "registration_abuse_extra", "password_reset",
                  "captcha_bypass", "captcha_reuse",
                  "credential_lore", "security_question_reset",
                  "lore_reset_extended", "password_change_no_current",
                  "oauth_derived_password", "twofactor_theft",
                  "source_informed_logins", "cloud_admin_jwt",
                  "csrf_profile_proof", "feedback_forgery",
                  "data_export_theft", "ephemeral_accountant",
                  "nft_unlock", "username_csp_xss"),
        "verb": "probing session handling",
    },
    "injection": {
        "objective": "prove injection/XSS/file/SSRF sinks with "
                     "canaries and negative controls",
        "tools": ("sqli", "blind_sqli", "json_sqli",
                  "nosql_injection", "nosql_body",
                  "command_injection", "blind_command_injection",
                  "ssti", "ssti_auth", "xxe", "xxe_upload",
                  "reflected_xss", "reflected_xss_html", "dom_xss",
                  "header_xss", "api_xss", "api_only_xss",
                  "video_xss_subtitle", "ssrf", "path_traversal",
                  "forbidden_file_retrieval", "decode_and_follow",
                  "file_upload_rce", "upload_abuse", "zip_slip",
                  "zip_slip_legal", "deserialization",
                  "prototype_pollution", "login_harvest",
                  "log_credential_harvest", "data_export_injection",
                  "iac_key_extraction", "leaked_api_key_disclosure",
                  "padding_oracle", "yaml_bomb", "cross_site_imaging",
                  "nested_rot13"),
        "verb": "proving sinks with canaries",
    },
    "validator": {
        "objective": "confirm or kill every proposal (gate + "
                     "negative control + replay) and chain tiny "
                     "confirmed bugs into impact",
        "tools": ("retest", "repeater", "graph"),
        "verb": "validating and chaining",
    },
}

_TOOL_TO_AGENT = {tool: agent for agent, spec in SPECIALISTS.items()
                  for tool in spec["tools"]}


def agent_for(module: str) -> str:
    """Specialist owning a module/tool; unknown surface work goes to
    surface (never silently unassigned)."""
    if module in _TOOL_TO_AGENT:
        return _TOOL_TO_AGENT[module]
    m = module.lower()
    if any(k in m for k in ("xss", "sqli", "inject", "ssti", "xxe",
                            "ssrf", "traversal", "upload")):
        return "injection"
    if any(k in m for k in ("auth", "jwt", "session", "idor",
                            "login", "password", "oauth", "csrf")):
        return "auth"
    if any(k in m for k in ("recon", "subdomain", "port", "tls",
                            "header", "cookie")):
        return "recon"
    return "surface"


@dataclass
class AgentBudget:
    max_steps: int = 60
    max_time_s: float = 600.0
    max_requests: int = 2000


@dataclass
class AgentResult:
    agent: str
    objective: str
    findings: list = field(default_factory=list)
    tasks_done: int = 0
    tasks_failed: int = 0
    duration_s: float = 0.0
    status: str = "done"          # done|budget|error
    narration: list = field(default_factory=list)


def run_specialists(tasks: dict[str, list], executor, *,
                    proven_facts: tuple = (), surface: tuple = (),
                    budgets: dict | None = None, on_event=None,
                    validator=None) -> dict:
    """Run the five agents concurrently.

    ``tasks``: {agent: [task, ...]} (missing agents get an empty
    queue and still report). ``executor(agent, task, context)`` runs
    in that agent's thread with a FRESH context (objective, tools,
    proven facts, surface slice — nothing else crosses over) and
    returns findings (list) or a dict with findings/narration.
    ``validator(findings) -> summary dict`` runs as the validator
    agent after discovery merges. Returns merged findings, per-agent
    results, wall time and the validator summary.
    """
    budgets = budgets or {}
    lock = threading.Lock()
    merged: list = []

    def emit(ev):
        if on_event is not None:
            try:
                on_event(ev)
            except Exception:
                pass

    def run_agent(agent: str) -> AgentResult:
        spec = SPECIALISTS[agent]
        budget = budgets.get(agent) or AgentBudget()
        queue = list(tasks.get(agent) or [])
        result = AgentResult(agent=agent, objective=spec["objective"])
        context = {"agent": agent, "objective": spec["objective"],
                   "tools": spec["tools"],
                   "proven_facts": tuple(proven_facts),
                   "surface": tuple(surface), "budget": budget}
        started = time.monotonic()
        # Start narration is emitted by run_specialists in canonical
        # order (recon -> surface -> auth -> injection) before the
        # pool starts; per-thread emits read out of order.
        for task in queue:
            if result.tasks_done + result.tasks_failed >= budget.max_steps \
                    or time.monotonic() - started > budget.max_time_s:
                result.status = "budget"
                emit({"type": "agent", "agent": agent,
                      "state": "budget",
                      "text": f"Agent {agent}: budget spent — rest "
                              "UNKNOWN, never safe"})
                break
            try:
                out = executor(agent, task, dict(context))
                findings = []
                if isinstance(out, dict):
                    findings = list(out.get("findings") or [])
                    note = out.get("narration")
                    if note:
                        result.narration.append(str(note))
                        emit({"type": "narration",
                              "text": f"Agent {agent}: {note}"})
                elif out:
                    findings = list(out)
                result.findings.extend(findings)
                result.tasks_done += 1
            except Exception as e:  # one agent dies alone
                result.tasks_failed += 1
                emit({"type": "agent", "agent": agent,
                      "state": "error",
                      "text": f"Agent {agent}: task failed "
                              f"({type(e).__name__}) — continuing"})
        result.duration_s = round(time.monotonic() - started, 3)
        emit({"type": "agent", "agent": agent, "state": result.status,
              "duration_s": result.duration_s,
              "text": f"Agent {agent}: {result.tasks_done} task(s) "
                      f"done, {len(result.findings)} finding(s) "
                      f"proposed · {result.duration_s:.1f}s"})
        return result

    started = time.monotonic()
    discovery = [a for a in SPECIALISTS if a != "validator"]
    # Sequence the narration sensibly even though discovery runs in
    # parallel: recon/surface first, validator last (after discovery
    # merges). Labelled parallel so nobody reads it as serial order.
    for agent in discovery:
        spec = SPECIALISTS[agent]
        emit({"type": "agent", "agent": agent, "state": "running",
              "objective": spec["objective"],
              "text": f"Agent {agent}: {spec['verb']}… "
                      f"({len(tasks.get(agent) or [])} task(s); "
                      f"{spec['objective']}) [parallel discovery]"})
    results: dict[str, AgentResult] = {}
    with ThreadPoolExecutor(max_workers=5,
                            thread_name_prefix="zeroday-agent") as pool:
        futures = {pool.submit(run_agent, a): a for a in discovery}
        for fut in as_completed(futures):
            res = fut.result()
            results[res.agent] = res
            with lock:
                merged.extend(res.findings)
    # Validator/chainer: fifth agent, separate from discovery.
    val_result = AgentResult(
        agent="validator", objective=SPECIALISTS["validator"]["objective"])
    v_started = time.monotonic()
    emit({"type": "agent", "agent": "validator", "state": "running",
          "objective": val_result.objective,
          "text": f"Agent validator: {SPECIALISTS['validator']['verb']}"
                  f"… ({len(merged)} proposal(s) to confirm or kill) "
                  "[after discovery]"})
    summary: dict = {}
    if validator is not None:
        try:
            summary = validator(list(merged)) or {}
        except Exception as e:
            summary = {"error": f"{type(e).__name__}: {e}"}
    else:
        from .coordinator import validate_findings
        summary = validate_findings(list(merged), on_event=on_event)
    chains = _chain_hints(merged)
    val_result.tasks_done = 1
    val_result.duration_s = round(time.monotonic() - v_started, 3)
    val_result.narration.append(
        f"{summary.get('confirmed', 0)} confirmed, "
        f"{summary.get('leads', 0)} lead(s)"
        + (f"; chains: {'; '.join(chains)}" if chains else ""))
    emit({"type": "agent", "agent": "validator", "state": "done",
          "duration_s": val_result.duration_s,
          "text": f"Agent validator: {val_result.narration[-1]} "
                  f"· {val_result.duration_s:.1f}s"})
    results["validator"] = val_result
    return {"findings": merged, "agents": results,
            "validator": summary, "chains": chains,
            "wall_s": round(time.monotonic() - started, 3),
            "concurrent_agents": 5}


def _chain_hints(findings) -> list[str]:
    """Tiny-bug chaining hints from CONFIRMED classes only."""
    classes = {str(getattr(f, "vuln_class", "") or
                   getattr(f, "title", "")).lower()
               for f in findings or []
               if getattr(f, "classification", "") == "confirmed"
               or getattr(f, "confidence", "") == "confirmed"}
    hints = []
    joined = " ".join(classes)
    if "xss" in joined and ("auth" in joined or "session" in joined
                            or "idor" in joined):
        hints.append("XSS + weak session/access → account takeover path")
    if "ssrf" in joined and ("secret" in joined or "key" in joined):
        hints.append("SSRF + exposed secret → internal service access")
    if "redirect" in joined and "oauth" in joined:
        hints.append("open redirect + OAuth → token theft path")
    if "sqli" in joined or "injection" in joined:
        hints.append("injection confirmed → data-impact proof next")
    return hints
