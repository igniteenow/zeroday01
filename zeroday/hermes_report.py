"""Hermes-structure final report + real session stats.

The final report a senior colleague gives, tight and evidence-backed:

    Hunt done. Here's the state, tight and evidence-backed.
    WHAT I DID / CONFIRMED (live, right now) numbered with IDs+dates /
    NEW SINCE LAST SESSION (the real delta) / THE ONE BLOCKER (highest-
    value untested lead, exact question, what's needed) / full evidence
    + delta file path / one clear ask with (a)/(b) options.
    Self-improvement review: Skill '<name>' patched (references/<case>.md)
    Session: edited 1 file · read 3 skills · ran 38 commands · ...

Rules enforced here, not by prompt:

* Confirmed = proof only. A row is confirmed when the precision gate
  classified it ``confirmed`` (or, for rows that never passed the gate
  object, confidence ``confirmed`` with no contradicting classification).
  Leads/hardening are aggregated counts only — never a flood.
* Stats are real counters wired into tool execution (see
  :class:`SessionStats.record_tool`). Unknown = omitted, never invented:
  a category with no counted activity does not appear in the line.
* The delta is honest: first session says so; no recorded delta says
  that instead of claiming first session.
"""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .findings import redact_text, redact_url

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3,
                  "info": 4}
CHAT_CONFIRMED_CAP = 15


# --------------------------------------------------------------------------- #
# Session stats — real counters, wired into tool execution paths
# --------------------------------------------------------------------------- #

# Plain-English action labels for WHAT I DID (tool name -> label).
ACTION_LABELS = {
    "hunt": "ran the full hunt (recon → enumerate → attack → pivot → "
            "chain → exploit → report)",
    "recon": "fingerprinted the target (tech/WAF/TLS)",
    "enumerate": "enumerated endpoints and input surface",
    "attack": "ran an attack wave",
    "exploit": "escalated confirmed findings to bounded impact proof",
    "pivot": "pivoted on findings into targeted follow-ups",
    "recon_sweep": "ran a recon sweep (subdomains, live hosts, URLs, "
                   "JS, params, fingerprint)",
    "subdomain_enum": "enumerated subdomains",
    "live_hosts": "probed which hosts are live",
    "port_scan": "port-scanned the host",
    "collect_urls": "collected historical/archived URLs",
    "js_extract": "mined JS bundles for endpoints",
    "param_discovery": "discovered hidden parameters",
    "fingerprint": "fingerprinted the stack",
    "fuzz_dirs": "fuzzed directories/content paths",
    "browse": "browsed the target in a real browser (DOM/JS surface)",
    "visit": "visited a page and summarized it",
    "visit_url": "visited a page and summarized it",
    "download": "downloaded and parsed a file (never executed)",
    "download_url": "downloaded and parsed a file (never executed)",
    "har_import": "imported a HAR capture into the surface/graph",
    "read_code": "read source code",
    "read_file": "read a file",
    "list_source": "listed the source tree",
    "audit_source": "audited source statically (suspected until proven)",
    "write_file": "wrote a file",
    "edit_file": "edited a file",
    "run_code": "ran code in the sandbox",
    "run_command": "ran a shell command in the sandbox",
    "create_tool": "built and ran a custom probe tool",
    "install_tool": "installed a tool",
    "web_research": "searched the web for technique research",
    "dork": "ran search-engine dorks",
    "load_skill": "loaded a skill",
    "send_request": "sent a hand-crafted request",
    "repeater": "replayed a captured request with edits",
    "retest": "retested prior confirmed findings",
    "replay": "replayed a finding's proving request",
    "identity_diff": "diffed responses across identities (BOLA/IDOR)",
    "report": "wrote the evidence report files",
    "playbook_next": "ranked next hypotheses from the playbook",
    "surface_show": "reviewed the known surface",
    "task_plan": "executed a multi-step plan",
}


@dataclass
class SessionStats:
    """Cumulative session counters + per-task actions/elapsed.

    Counters only move when a tool actually ran (``record_tool`` is
    called from the chat tool-execution wrapper with the real result).
    Blocked/refused tools do not count as run; a command that ran and
    exited non-zero does. Report/evidence files the agent writes for
    itself are not "edited files" — that counter is operator workspace
    files written/edited/built through tools.
    """

    files_edited: set = field(default_factory=set)
    files_read: set = field(default_factory=set)
    files_read_extra: int = 0          # counted reads without a path set
    skills_loaded: set = field(default_factory=set)
    commands_run: int = 0
    web_searches: int = 0
    requests: int = 0
    requests_known: bool = False       # an exact request count was seen
    started_at: float = field(default_factory=time.monotonic)
    task_started_at: float | None = None
    actions: list = field(default_factory=list)   # this task, plain English
    _agent_requests_seen: dict = field(default_factory=dict)

    # ------------------------------------------------------------- task
    def begin_task(self) -> None:
        self.task_started_at = time.monotonic()
        self.actions = []

    def task_elapsed_s(self) -> float | None:
        if self.task_started_at is None:
            return None
        return max(0.0, time.monotonic() - self.task_started_at)

    def note_action(self, label: str) -> None:
        label = str(label or "").strip()
        if label and (not self.actions or self.actions[-1] != label):
            self.actions.append(label)

    # ---------------------------------------------------------- counters
    def record_hunt_info(self, info: dict | None, *, agent_key=None) -> None:
        """Fold a hunt's real numbers in: requests (delta per agent, so
        a reused agent never double-counts), skills actually selected."""
        info = info or {}
        for entry in info.get("skills_used") or []:
            name = entry.get("name") if isinstance(entry, dict) else entry
            if name:
                self.skills_loaded.add(str(name))
        total = None
        budget = info.get("budget") or {}
        if isinstance(budget, dict) and budget.get("requests_used") is not None:
            total = int(budget["requests_used"])
        elif info.get("requests_made") is not None:
            total = int(info["requests_made"])
        if total is not None:
            key = agent_key if agent_key is not None else "hunt"
            seen = int(self._agent_requests_seen.get(key, 0))
            if total >= seen:
                self.requests += total - seen
            else:                      # fresh agent, counter restarted
                self.requests += total
            self._agent_requests_seen[key] = total
            self.requests_known = True

    def record_tool(self, name: str, args: dict | None,
                    result: dict | None) -> None:
        args = args or {}
        result = result if isinstance(result, dict) else {}
        blocked = bool(result.get("blocked"))
        error = result.get("error")
        ok = not blocked and not error
        # A hand-sent request that errored on the wire still went out;
        # a blocked one never did. Same for a web search that came
        # back empty/offline: the search was still run.
        if name in ACTION_LABELS and not blocked:
            self.note_action(ACTION_LABELS[name])
        if name in ("write_file", "edit_file") and ok:
            path = result.get("path") or args.get("path")
            if path:
                self.files_edited.add(str(path))
        elif name == "create_tool" and not blocked and result.get("tool"):
            self.files_edited.add(str(result["tool"]))
            self.commands_run += 1
        elif name == "create_skill" and ok and result.get("path"):
            self.files_edited.add(str(result["path"]))
        elif name in ("read_code", "read_file") and ok:
            path = result.get("path") or args.get("path")
            if path:
                self.files_read.add(str(path))
        elif name == "har_import" and ok:
            if args.get("path"):
                self.files_read.add(str(args["path"]))
            else:
                self.files_read_extra += 1
        elif name == "load_skill" and ok:
            skill = result.get("name") or args.get("name")
            if skill:
                self.skills_loaded.add(str(skill))
        elif name in ("run_command", "run_code", "run_tool") and not blocked:
            # Refused-before-exec results carry blocked/error from the
            # gates; a real run carries an exit code (even non-zero).
            if "exit" in result or ok:
                self.commands_run += 1
        elif name == "install_tool" and ok and result.get("outputs"):
            self.commands_run += len(result["outputs"])
        elif name == "web_research" and not blocked and args.get("query"):
            self.web_searches += 1
        elif name == "dork" and not blocked and ok:
            engines = [k for k in ("github", "google") if k in result]
            self.web_searches += max(1, len(engines))
        # Requests: only exact, known counts.
        if name in ("send_request", "repeater") and not blocked:
            self.requests += 1
            self.requests_known = True
        elif name in ("visit", "visit_url", "download", "download_url") \
                and ok:
            self.requests += 1 + len(result.get("redirects") or [])
            self.requests_known = True
        elif name == "browse" and ok:
            self.requests += 1
            self.requests_known = True
        elif name == "fuzz_dirs" and ok and result.get("probed") is not None:
            self.requests += int(result["probed"])
            self.requests_known = True
        elif name == "live_hosts" and ok:
            probed = sum(1 for h in result.get("hosts") or []
                         if isinstance(h, dict) and h.get("probed"))
            if probed:
                self.requests += probed
                self.requests_known = True
        elif name == "hunt" and ok:
            # Requests/skills are folded in by _tool_hunt via
            # record_hunt_info before the report renders; do not
            # double-count here.
            pass

    # ------------------------------------------------------------- render
    def snapshot(self, elapsed_s: float | None = None) -> dict:
        if elapsed_s is None:
            elapsed_s = self.task_elapsed_s()
        return {
            "files_edited": len(self.files_edited),
            "files_read": len(self.files_read) + self.files_read_extra,
            "skills_loaded": len(self.skills_loaded),
            "skills": sorted(self.skills_loaded),
            "commands_run": self.commands_run,
            "web_searches": self.web_searches,
            "requests": self.requests if self.requests_known else None,
            "elapsed_s": (round(elapsed_s, 1)
                          if elapsed_s is not None else None),
        }

    def line(self, elapsed_s: float | None = None) -> str:
        snap = self.snapshot(elapsed_s)
        parts: list[str] = []
        if snap["files_edited"]:
            n = snap["files_edited"]
            parts.append(f"edited {n} file" + ("s" if n != 1 else ""))
        if snap["files_read"]:
            n = snap["files_read"]
            parts.append(f"read {n} file" + ("s" if n != 1 else ""))
        if snap["skills_loaded"]:
            n = snap["skills_loaded"]
            parts.append(f"read {n} skill" + ("s" if n != 1 else ""))
        if snap["commands_run"]:
            n = snap["commands_run"]
            parts.append(f"ran {n} command" + ("s" if n != 1 else ""))
        if snap["web_searches"]:
            n = snap["web_searches"]
            parts.append(f"searched web {n} time" + ("s" if n != 1 else ""))
        if snap["requests"] is not None:
            parts.append(f"{snap['requests']:,} requests")
        if snap["elapsed_s"] is not None:
            parts.append(f"task {_fmt_elapsed(snap['elapsed_s'])}")
        return "Session: " + " · ".join(parts) if parts else ""


def _fmt_elapsed(seconds: float) -> str:
    s = int(round(seconds))
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m {s % 60:02d}s"
    return f"{s // 3600}h {(s % 3600) // 60:02d}m"


def stats_line_from_info(info: dict | None) -> str:
    """Stats line for a bare CLI hunt (no chat session): only numbers
    the hunt itself recorded. Unknown categories are omitted."""
    info = info or {}
    parts: list[str] = []
    created = info.get("created_tools") or []
    if created:
        parts.append(f"edited {len(created)} file"
                     + ("s" if len(created) != 1 else ""))
    skills = [e.get("name") for e in info.get("skills_used") or []
              if isinstance(e, dict) and e.get("name")]
    if skills:
        parts.append(f"read {len(set(skills))} skill"
                     + ("s" if len(set(skills)) != 1 else ""))
    commands = info.get("commands") or []
    if commands:
        parts.append(f"ran {len(commands)} command"
                     + ("s" if len(commands) != 1 else ""))
    lookups = (info.get("research") or {}).get("lookups")
    if lookups:
        parts.append(f"searched web {int(lookups)} time"
                     + ("s" if int(lookups) != 1 else ""))
    requests = None
    budget = info.get("budget") or {}
    if isinstance(budget, dict) and budget.get("requests_used") is not None:
        requests = int(budget["requests_used"])
    elif info.get("requests_made") is not None:
        requests = int(info["requests_made"])
    if requests is not None:
        parts.append(f"{requests:,} requests")
    if info.get("duration_s") is not None:
        parts.append(f"task {_fmt_elapsed(float(info['duration_s']))}")
    return "Session: " + " · ".join(parts) if parts else ""


# --------------------------------------------------------------------------- #
# Finding rows: normalize Finding objects and chat summary dicts alike
# --------------------------------------------------------------------------- #

def normalize_row(f) -> dict:
    if isinstance(f, dict):
        row = dict(f)
    else:
        ev = getattr(f, "evidence", None)
        row = {
            "stable_id": getattr(f, "stable_id", ""),
            "severity": getattr(f, "severity", "info"),
            "title": getattr(f, "title", "?"),
            "endpoint": getattr(f, "endpoint", ""),
            "category": getattr(f, "category", ""),
            "confidence": getattr(f, "confidence", "suspected"),
            "classification": getattr(f, "classification", ""),
            "description": getattr(f, "description", ""),
            "tags": list(getattr(f, "tags", []) or []),
            "evidence_quote": getattr(f, "evidence_quote", ""),
            "quote_verified": bool(getattr(f, "quote_verified", False)),
            "evidence": {
                "method": getattr(ev, "method", "") if ev else "",
                "url": getattr(ev, "url", "") if ev else "",
                "status": getattr(ev, "status", None) if ev else None,
                "sha256": (ev.sha256() if ev is not None
                           and hasattr(ev, "sha256") else ""),
            },
        }
    row["severity"] = str(row.get("severity") or "info").lower()
    row["title"] = redact_text(str(row.get("title") or "?"))
    row["endpoint"] = redact_url(str(row.get("endpoint") or ""))
    return row


def row_class(row: dict) -> str:
    cls = str(row.get("classification") or "").lower()
    if cls in ("confirmed", "lead", "hardening"):
        return cls
    conf = str(row.get("confidence") or "").lower()
    if conf == "confirmed":
        return "confirmed"
    if conf == "hardening":
        return "hardening"
    return "lead"


def _date_str(ts) -> str:
    try:
        return datetime.fromtimestamp(
            float(ts), tz=timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, OSError):
        return str(ts or "")[:10]


def _age_days(ts, now: float) -> int | None:
    try:
        return max(0, int((now - float(ts)) / 86400))
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- #
# THE ONE BLOCKER — highest-value untested lead, exact question, what's needed
# --------------------------------------------------------------------------- #

def _needed_for_lead(row: dict) -> tuple[str, str]:
    """(needed, needed_short) for verifying one lead."""
    hay = " ".join(str(row.get(k) or "") for k in
                   ("title", "category", "endpoint")).lower()
    tags = " ".join(str(t) for t in row.get("tags") or []).lower()
    hay = hay + " " + tags
    if any(k in hay for k in ("idor", "bola", "access control",
                              "authorization", "privilege", "admin")):
        return ("a second test account (different user/role) so I can "
                "prove cross-identity exposure, not just reachability",
                "a second test account")
    if any(k in hay for k in ("jwt", "auth", "session", "login",
                              "password", "reset", "token", "oauth",
                              "csrf", "cookie")):
        return ("test account credentials, an auth token, or a HAR of a "
                "logged-in session",
                "a test account / auth token")
    if "upload" in hay:
        return ("a test account plus approval to upload a harmless "
                "marker file", "a test account + upload approval")
    if any(k in hay for k in ("ssrf", "xxe", "oob", "callback",
                              "request forgery")):
        return ("approval for an out-of-band canary callback (blind "
                "proof needs the callback to land)",
                "canary-callback approval")
    if "graphql" in hay:
        return ("an auth token (introspection/schema may be auth-gated)",
                "an auth token")
    if "race" in hay:
        return ("a test account plus approval for a bounded parallel "
                "burst", "a test account + burst approval")
    if any(k in hay for k in ("sqli", "injection", "xss", "ssti",
                              "rce", "command", "traversal", "deserial")):
        return ("approval for a deeper active probe with a computed "
                "canary + negative control (and an auth token if that "
                "surface is login-gated)",
                "deeper-probe approval")
    return ("manual confirmation or an authenticated session to test "
            "it properly", "manual confirmation / a session")


def choose_blocker(rows: list[dict], info: dict | None = None) -> dict:
    """Pick THE ONE BLOCKER from real state, highest value first:
    top lead → untested frontier → stalled/not-run module → playbook
    UNKNOWN → auth-gated surface → budget wrap-up → retest/fixes.
    Returns {lead, question, needed, needed_short, human_only, kind}.
    """
    info = info or {}
    leads = sorted((r for r in rows if row_class(r) == "lead"),
                   key=lambda r: SEVERITY_ORDER.get(r["severity"], 9))
    if leads:
        top = leads[0]
        needed, short = _needed_for_lead(top)
        return {
            "kind": "lead",
            "lead": f"[{top['severity'].upper()}] {top['title']} at "
                    f"`{top['endpoint']}` — unverified lead, not proof",
            "question": f"Is '{top['title']}' at {top['endpoint']} "
                        f"actually exploitable (proof marker + negative "
                        f"control), or a false lead?",
            "needed": needed, "needed_short": short,
            "human_only": any(k in needed for k in
                              ("account", "token", "HAR", "credentials",
                               "manual")),
            "row": top,
        }
    frontier = info.get("frontier") or {}
    cov_frontier = (info.get("coverage") or {}).get("surface_frontier") \
        or {}
    untested = int(frontier.get("untested")
                   or cov_frontier.get("untested") or 0)
    sample = (frontier.get("untested_sample")
              or cov_frontier.get("untested_sample") or [])
    if untested:
        cell = sample[0] if sample else {}
        where = (f"{cell.get('module')} on {cell.get('path')}"
                 if cell else "untested surface×module cells")
        auth = bool(cell.get("authenticated")) if cell else False
        return {
            "kind": "frontier",
            "lead": f"{untested} untested frontier cell(s), first: "
                    f"{where} — UNKNOWN, never safe",
            "question": f"Does {where} hide a provable bug, or is that "
                        f"surface clean?",
            "needed": ("an auth token / test account for the "
                       "authenticated cells" if auth else
                       "more hunt budget (requests/time) to dispatch "
                       "the remaining cells"),
            "needed_short": ("an auth token" if auth
                             else "more hunt budget"),
            "human_only": auth,
        }
    coverage = info.get("coverage") or {}
    not_run = [r for r in coverage.get("not_run") or []
               if "not executed" in str(r.get("reason") or "")]
    stalled = [name for name, rec in (coverage.get("run") or {}).items()
               if isinstance(rec, dict)
               and rec.get("outcome") == "stalled"]
    if stalled or not_run:
        name = stalled[0] if stalled else not_run[0].get("module")
        state = "stalled (module error)" if stalled else "never ran"
        return {
            "kind": "coverage",
            "lead": f"module `{name}` {state} — that bug class is "
                    f"UNKNOWN on this target",
            "question": f"Does the {name} bug class exist here, or was "
                        f"it simply never tested?",
            "needed": "a retry with fresh worker/budget (I can do this "
                      "myself) or the missing tool installed",
            "needed_short": "a fresh retry",
            "human_only": False,
            "module": name,
        }
    wrap = info.get("budget_wrap_up") or {}
    if wrap:
        return {
            "kind": "budget",
            "lead": f"hunt stopped early: {wrap.get('kind')} budget "
                    f"exhausted ({wrap.get('detail')}) — untested "
                    f"surface is UNKNOWN",
            "question": "What is in the surface the budget cut off?",
            "needed": "a bigger request/time budget for a continuation "
                      "run", "needed_short": "a bigger budget",
            "human_only": False,
        }
    unknowns = (info.get("playbook") or {}).get("unknowns") or []
    if unknowns:
        return {
            "kind": "unknown",
            "lead": str(unknowns[0]),
            "question": "What does that UNKNOWN surface actually "
                        "contain?",
            "needed": "recon/auth to map it (test account if it is "
                      "login-gated)",
            "needed_short": "recon/auth to map it",
            "human_only": False,
        }
    guidance = str(info.get("auth_guidance") or "")
    if "Hand me" in guidance:
        return {
            "kind": "auth",
            "lead": "auth-gated surface is UNKNOWN — no session held",
            "question": "What bugs live behind the login (IDOR, "
                        "privilege, session flaws)?",
            "needed": "test credentials (--auth user:pass), an auth "
                      "token, or a HAR of a logged-in session",
            "needed_short": "a test account / auth token",
            "human_only": True,
        }
    confirmed = [r for r in rows if row_class(r) == "confirmed"]
    if confirmed:
        return {
            "kind": "retest",
            "lead": "no untested lead is blocking — the open question "
                    "is whether the confirmed bugs get fixed",
            "question": "Did the fixes land, and do the confirmed "
                        "findings still reproduce?",
            "needed": "a patched build / retest window (or say "
                      "**retest** and I replay the proofs now)",
            "needed_short": "a retest window",
            "human_only": False,
        }
    return {
        "kind": "none",
        "lead": "no untested lead is blocking and nothing confirmed — "
                "absence of proof is not proof of absence",
        "question": "Is the authenticated / deeper surface clean too?",
        "needed": "a test account for an authenticated hunt, or a "
                  "deeper budget",
        "needed_short": "a test account / deeper budget",
        "human_only": True,
    }


# --------------------------------------------------------------------------- #
# Delta rendering
# --------------------------------------------------------------------------- #

def _delta_lines(delta: dict | None, rows: list[dict],
                 prior_findings: list[dict] | None,
                 revalidation: dict | None, *, full: bool,
                 now: float) -> list[str]:
    if delta is None and not prior_findings and not revalidation:
        return ["- No prior-session delta was recorded for this run — "
                "I am not claiming this is the first session."]
    delta = delta or {}
    prior = [normalize_row(r) for r in prior_findings or []]
    has_prior = bool(delta.get("has_prior")) or bool(prior) \
        or bool(revalidation)
    if not has_prior:
        return ["- First session on this target — no delta. Everything "
                "above is new surface, and this run is now the "
                "baseline the next session diffs against."]
    lines: list[str] = []
    prior_ts = delta.get("prior_ts")
    if prior_ts:
        age = _age_days(prior_ts, now)
        lines.append(f"- Compared against the last session "
                     f"({_date_str(prior_ts)}"
                     + (f", {age}d ago" if age else "") + ").")
    cap = 50 if full else 8

    def _list(label, items, fmt=str):
        items = list(items or [])
        if not items:
            return
        shown = ", ".join(fmt(x) for x in items[:cap])
        more = (f" …and {len(items) - cap} more in the evidence file"
                if len(items) > cap else "")
        lines.append(f"- {label}: {shown}{more}")

    _list("New endpoints", delta.get("new_endpoints"),
          lambda p: f"`{p}`")
    _list("Endpoints gone", delta.get("removed_endpoints"),
          lambda p: f"`{p}`")
    for change in delta.get("config_changes") or []:
        seg = (f"- Config `{change.get('name')}` changed "
               f"({change.get('old_size')} → {change.get('new_size')} B)")
        if change.get("added_keys"):
            seg += (", new keys "
                    + ", ".join(change["added_keys"][:cap]))
        if change.get("removed_keys"):
            seg += (", dropped keys "
                    + ", ".join(change["removed_keys"][:cap]))
        lines.append(seg + ".")
    for key, value in (delta.get("new_api_roots") or {}).items():
        lines.append(f"- New API root `{key}` = {redact_url(str(value))} "
                     f"— fresh surface.")
    for type_name, change in (delta.get("schema_changes") or {}).items():
        if change.get("new_type"):
            lines.append(f"- GraphQL: new type `{type_name}`"
                         + (f" ({', '.join(change['added_fields'][:cap])})"
                            if change.get("added_fields") else "") + ".")
        elif change.get("added_fields"):
            lines.append(f"- GraphQL `{type_name}` gained field(s) "
                         f"{', '.join(change['added_fields'][:cap])}.")
    # Findings delta: snapshot finding IDs + prior-report rows.
    prior_ids = {r.get("stable_id") for r in prior if r.get("stable_id")}
    cur_by_id = {r.get("stable_id"): r for r in rows
                 if r.get("stable_id")}
    new_ids = [i for i in (delta.get("new_findings") or [])
               if i in cur_by_id]
    if prior_ids:
        new_ids = sorted(set(new_ids)
                         | {i for i in cur_by_id if i not in prior_ids})
    if new_ids:
        titles = []
        for fid in new_ids[:cap]:
            r = cur_by_id[fid]
            titles.append(f"[{r['severity'].upper()}] {r['title']} "
                          f"`{fid}` ({row_class(r)})")
        lines.append("- New findings since last session: "
                     + "; ".join(titles)
                     + (f" …and {len(new_ids) - cap} more"
                        if len(new_ids) > cap else "") + ".")
    gone_ids = [i for i in (delta.get("removed_findings") or [])]
    if prior_ids:
        gone_ids = sorted(set(gone_ids)
                          | {i for i in prior_ids if i not in cur_by_id})
    if gone_ids and not revalidation:
        lines.append(f"- {len(gone_ids)} prior finding(s) not seen this "
                     f"run — not proof of a fix until retested.")
    if revalidation:
        total = sum(int(v or 0) for v in revalidation.values())
        if total:
            lines.append(
                f"- Revalidated {total} prior confirmed finding(s): "
                f"{revalidation.get('still-vulnerable', 0)} still live, "
                f"{revalidation.get('fixed', 0)} fixed"
                + (f", {revalidation.get('changed', 0)} changed"
                   if revalidation.get("changed") else "") + ".")
    if len(lines) <= (1 if prior_ts else 0):
        lines.append("- Nothing material changed — same config, same "
                     "endpoints, same schema, same findings. The delta "
                     "is empty; the blocker below is the real next step.")
    return lines


# --------------------------------------------------------------------------- #
# The report builder
# --------------------------------------------------------------------------- #

def _what_i_did(kind: str, target: str, info: dict,
                actions: list[str], facts: list[str],
                lessons_recalled: str) -> list[str]:
    lines: list[str] = []
    for fact in facts or []:
        if fact and fact not in lines:
            lines.append(str(fact))
    tech = sorted(set(info.get("tech") or []))
    waf = sorted(set(info.get("waf") or []))
    if tech or waf:
        lines.append("Fingerprinted the stack: "
                     + (", ".join(tech) if tech else "tech UNKNOWN")
                     + (f"; WAF/CDN: {', '.join(waf)}" if waf else "")
                     + ".")
    endpoints = info.get("endpoints") or []
    surface = info.get("surface") or []
    if endpoints or surface:
        lines.append(f"Mapped {len(endpoints)} endpoint(s) and "
                     f"{len(surface)} input surface(s), then attacked "
                     f"what recon proved exists.")
    coverage = info.get("coverage") or {}
    if coverage.get("modules_run") is not None:
        lines.append(
            f"Ran {coverage['modules_run']} of "
            f"{coverage.get('modules_registered', '?')} attack modules "
            f"(coverage ledger in the evidence file; untested cells "
            f"stay UNKNOWN, never safe).")
    skills = [e for e in info.get("skills_used") or []
              if isinstance(e, dict) and e.get("name")]
    if skills:
        names = ", ".join(
            f"{e['name']}" + (f" (trigger: "
                              f"{', '.join(e.get('matched_triggers') or [])})"
                              if e.get("matched_triggers") else "")
            for e in skills[:5])
        lines.append(f"Loaded skill(s) by observed surface: {names}.")
    chains = (info.get("playbook") or {}).get("chains") or \
        info.get("unlocked_chains") or []
    if chains:
        lines.append(f"Checked {len(chains)} tiny-vuln chain(s) — "
                     f"low+low composed into impact only from "
                     f"confirmed parents.")
    if lessons_recalled:
        candidates = []
        for ln in str(lessons_recalled).splitlines():
            ln = ln.strip().lstrip("- ").strip()
            if ln and "Lessons recalled" not in ln:
                candidates.append(ln)
        first = next((c for c in candidates
                      if "confirmed:" in c), candidates[0]
                     if candidates else "")
        if first:
            lines.append(f"Recalled last time's lesson and used it: "
                         f"{first[:220]}")
    for action in actions or []:
        label = action[0].upper() + action[1:] if action else action
        if label and not any(label.lower()[:40] in ln.lower()
                             for ln in lines):
            lines.append(label.rstrip(".") + ".")
    if not lines:
        lines.append(f"Ran the {kind.lower()} against {target} and "
                     f"collected findings with evidence.")
    return lines[:10]


def build_hermes_report(*, kind: str = "Hunt", target: str = "",
                        findings=None, info: dict | None = None,
                        actions: list[str] | None = None,
                        facts: list[str] | None = None,
                        delta: dict | None = None,
                        prior_findings: list | None = None,
                        revalidation: dict | None = None,
                        lessons_recalled: str = "",
                        evidence_path: str = "",
                        report_paths: dict | None = None,
                        stats_line: str = "",
                        self_improvement_line: str = "",
                        decisions: list | None = None,
                        now: float | None = None) -> dict:
    """Build the Hermes final report (chat text + full evidence text).

    Pure rendering over real state — every number/name comes from the
    inputs. Returns {text, evidence_text, blocker, ask, counts}.
    """
    info = info or {}
    now = now if now is not None else time.time()
    rows = [normalize_row(f) for f in findings or []]
    confirmed = sorted((r for r in rows if row_class(r) == "confirmed"),
                       key=lambda r: SEVERITY_ORDER.get(r["severity"], 9))
    leads = [r for r in rows if row_class(r) == "lead"]
    hardening = [r for r in rows if row_class(r) == "hardening"]
    blocker = choose_blocker(rows, info)
    prior_by_id = {}
    for p in prior_findings or []:
        pr = normalize_row(p)
        if pr.get("stable_id"):
            prior_by_id[pr["stable_id"]] = pr

    def render(full: bool) -> str:
        out: list[str] = []
        out.append(f"{kind} done. Here's the state, tight and "
                   f"evidence-backed."
                   + (f" ({target})" if target else ""))
        out.append("")
        out.append("WHAT I DID")
        for ln in _what_i_did(kind, target, info, actions or [],
                              facts or [], lessons_recalled):
            out.append(f"- {ln}")
        if decisions:
            latest = decisions[-3:] if full else decisions[-2:]
            for d in latest:
                text = d.get("narration") if isinstance(d, dict) else str(d)
                if text:
                    out.append(f"- {redact_text(str(text))[:300]}")
        out.append("")
        out.append("CONFIRMED (live, right now)")
        if not confirmed:
            out.append("None confirmed — no proof, no claim. Untested "
                       "surface stays UNKNOWN, never safe.")
        cap = len(confirmed) if full else CHAT_CONFIRMED_CAP
        for i, r in enumerate(confirmed[:cap], 1):
            sid = r.get("stable_id") or "no-id"
            first_seen = ""
            prior = prior_by_id.get(r.get("stable_id"))
            seen_ts = (r.get("first_seen_at")
                       or (prior or {}).get("first_seen_at")
                       or (prior or {}).get("generated_at"))
            if seen_ts:
                age = _age_days(seen_ts, now)
                first_seen = (f" (first seen {_date_str(seen_ts)}"
                              + (f", {age}d ago" if age else "") + ")")
            out.append(
                f"{i}. [{r['severity'].upper()}] {r['title']} — "
                f"`{sid}` · `{r['endpoint']}` · confirmed live "
                f"{_date_str(now)}{first_seen}")
            ev = r.get("evidence") or {}
            bits = []
            if ev.get("method") or ev.get("url"):
                bits.append(f"{ev.get('method') or 'GET'} "
                            f"{redact_url(str(ev.get('url') or r['endpoint']))}"
                            + (f" → {ev['status']}"
                               if ev.get("status") is not None else ""))
            if r.get("evidence_quote"):
                bits.append(
                    f"quote \"{redact_text(str(r['evidence_quote']))[:160]}\""
                    + (" (verified verbatim)"
                       if r.get("quote_verified") else ""))
            if ev.get("sha256"):
                bits.append(f"evidence sha256 {str(ev['sha256'])[:12]}…")
            if r.get("category"):
                bits.append(f"class {r['category']}")
            if bits:
                out.append("   evidence: " + " · ".join(bits))
        if len(confirmed) > cap:
            out.append(f"…and {len(confirmed) - cap} more confirmed in "
                       f"the evidence file (numbered there in full).")
        lead_sev = Counter(r["severity"] for r in leads)
        lead_detail = (", ".join(f"{lead_sev[s]} {s}" for s in
                                 ("critical", "high", "medium", "low",
                                  "info") if lead_sev.get(s)))
        out.append(
            f"Leads/hardening (aggregated counts only): "
            f"{len(leads)} unverified lead(s)"
            + (f" ({lead_detail})" if lead_detail else "")
            + f" · {len(hardening)} hardening observation(s). "
              f"Leads are not vulnerabilities until proven.")
        out.append("")
        out.append("NEW SINCE LAST SESSION")
        out.extend(_delta_lines(delta, rows, prior_findings,
                                revalidation, full=full, now=now))
        out.append("")
        out.append("THE ONE BLOCKER")
        out.append(f"{blocker['lead']}.")
        out.append(f"Exact question: {blocker['question']}")
        out.append(f"What's needed: {blocker['needed']}.")
        out.append("")
        if evidence_path:
            out.append(f"Full evidence + delta: `{evidence_path}`")
        paths = {k: v for k, v in (report_paths or {}).items()
                 if v and v != evidence_path}
        if paths:
            out.append("Reports: " + ", ".join(
                f"`{p}`" for p in paths.values()))
        # One clear ask, (a)/(b) — never a menu.
        if blocker["kind"] in ("retest", "none"):
            ask_a = (f"say **retest** and I replay the confirmed "
                     f"proofs now" if confirmed else
                     f"give me {blocker['needed_short']} and I hunt "
                     f"the authenticated surface")
            ask_b = ("I package the confirmed findings for disclosure"
                     if confirmed else
                     "I pivot to the next-best unauthenticated surface "
                     "myself")
        elif blocker["human_only"]:
            ask_a = (f"give me {blocker['needed_short']} and I test "
                     f"the blocker now")
            ask_b = ("skip it — I pivot myself to the next-best "
                     "surface that needs no human input")
        else:
            ask_a = (f"say **go** and I chase the blocker "
                     f"({blocker['needed_short']}) now")
            ask_b = ("skip it — I pivot myself to the next-best "
                     "surface / package what we have")
        out.append(f"One ask: (a) {ask_a}, or (b) {ask_b}?")
        if self_improvement_line:
            out.append(self_improvement_line)
        if stats_line:
            out.append(stats_line)
        return redact_text("\n".join(out))

    return {
        "text": render(full=False),
        "evidence_text": render(full=True),
        "blocker": {k: v for k, v in blocker.items() if k != "row"},
        "counts": {"confirmed": len(confirmed), "leads": len(leads),
                   "hardening": len(hardening)},
        "generated_at": now,
    }


def skill_for_rows(rows: list[dict]) -> str:
    """Closest builtin skill for findings (self-improvement patch
    target when no skill was selected by surface)."""
    hay = " ".join(str(r.get(k) or "") for r in rows or []
                   for k in ("title", "category", "endpoint")).lower()
    for needle, skill in (
            ("jwt", "jwt-attacks"), ("graphql", "graphql-introspection"),
            ("idor", "idor-hunting"), ("bola", "idor-hunting"),
            ("access control", "access-control-matrix"),
            ("sqli", "sqli-error-based"),
            ("sql injection", "sqli-error-based"),
            ("xss", "xss-context-proof"), ("ssrf", "ssrf-canary-proof"),
            ("upload", "file-upload-traversal"),
            ("cors", "cors-csrf-checks"), ("csrf", "cors-csrf-checks"),
            ("redirect", "open-redirect-proof"),
            ("password reset", "password-reset-flow"),
            ("race", "race-condition-proof"),
            ("nosql", "nosql-operator-injection"),
            ("xxe", "xxe-ssti-template"), ("ssti", "xxe-ssti-template"),
            ("secret", "secrets-in-client"),
            ("header", "security-headers-tls"),
            ("auth", "auth-session-hardening"),
            ("session", "auth-session-hardening"),
            ("api", "api-endpoint-discovery")):
        if needle in hay:
            return skill
    return "bug-bounty-recon"
