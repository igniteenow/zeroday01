"""24/7 autonomous watch mode: zeroday as a standing agent, not a one-shot.

``zeroday watch <target> --interval 30m`` runs the full engagement pipeline
on a schedule, forever, and diffs every cycle against the previous one. The
daemon answers the question a one-shot scan cannot: *what changed?*

* **New findings** — a vulnerability that appeared since the last cycle
  (a deploy introduced a regression, a new endpoint went live).
* **Resolved findings** — a finding from the last cycle that no longer
  reproduces (a fix shipped).
* **Surface drift** — endpoints added/removed between cycles.

State is durable (``~/.zeroday/watch/<slug>/state.json``) so a daemon restart
resumes diffing from the last completed cycle. A crashed cycle never kills
the daemon — the error is recorded and the next cycle runs on schedule.
Everything is stdlib: no cron, no service manager, any OS.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import time
from pathlib import Path

from .agent import PentestAgent

_INTERVAL_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_interval(text: str) -> float:
    """Parse '30m' / '1h' / '24h' / '90' into seconds. Raises ValueError."""
    t = str(text).strip().lower()
    if t == "daily":
        return 86400.0
    if t[-1:] in _INTERVAL_UNITS:
        return float(t[:-1]) * _INTERVAL_UNITS[t[-1]]
    return float(t)


def _slug(target: str) -> str:
    return hashlib.sha256(target.encode()).hexdigest()[:16]


def _signature(findings: list) -> dict[str, str]:
    """Reduce findings to a {key: severity} map for diffing."""
    out: dict[str, str] = {}
    for f in findings:
        key = f"{f.title} :: {f.endpoint}"
        # Keep the stronger severity when deduping.
        if key not in out or f.severity in ("critical", "high"):
            out[key] = f.severity
    return out


def diff_cycles(prev_findings: dict[str, str], cur_findings: dict[str, str],
                prev_endpoints: list[str], cur_endpoints: list[str]) -> dict:
    """Diff two cycles: what appeared, what resolved, what drifted."""
    new = [{"finding": k, "severity": v}
           for k, v in sorted(cur_findings.items()) if k not in prev_findings]
    resolved = [{"finding": k, "severity": v}
                for k, v in sorted(prev_findings.items()) if k not in cur_findings]
    pe, ce = set(prev_endpoints), set(cur_endpoints)
    return {
        "new_findings": new,
        "resolved_findings": resolved,
        "endpoints_added": sorted(ce - pe),
        "endpoints_removed": sorted(pe - ce),
        "counts": {
            "new": len(new), "resolved": len(resolved),
            "unchanged": len(set(cur_findings) & set(prev_findings)),
        },
    }


class WatchDaemon:
    """Runs an engagement every ``interval_s`` seconds, forever, and diffs."""

    def __init__(self, target: str, interval_s: float = 3600.0,
                 state_dir: str | None = None, fast_check_s: float | None = None,
                 **agent_kwargs) -> None:
        self.target = target
        self.interval_s = interval_s
        # Fast check: between full cycles, poll the endpoint inventory cheaply;
        # the moment a NEW endpoint drops, the full hunt starts immediately —
        # the agent never waits for the next scheduled cycle while fresh
        # attack surface sits unexamined.
        self.fast_check_s = fast_check_s
        self.agent_kwargs = agent_kwargs
        root = Path(state_dir) if state_dir else (Path.home() / ".zeroday" / "watch")
        self.state_dir = root / _slug(target)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_path = self.state_dir / "state.json"
        self._stop = False
        self.cycles_completed = 0

    # ------------------------------------------------------------------ state

    def _load_state(self) -> dict:
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"cycles": 0, "findings": {}, "endpoints": [], "last_run": None}

    def _save_state(self, state: dict) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        os.replace(tmp, self.state_path)  # atomic on POSIX + Windows

    # ------------------------------------------------------- watch triggers

    def _quick_endpoints(self) -> list[str] | None:
        """Cheap endpoint inventory for between-cycle drift detection.
        Returns None on any failure — a network blip must never trigger a hunt."""
        try:
            from .enumeration import enumerate_endpoints
            from .http_client import HttpClient
            client = HttpClient(self.target)
            _findings, endpoints, _surface = enumerate_endpoints(client, max_depth=0)
            return sorted(set(endpoints))
        except Exception:
            return None

    def _cve_watch(self, tech: list[str], state: dict) -> list[dict]:
        """New CVEs published for the target's stack since the last cycle.
        Fail-closed: offline/error simply means no CVE news this cycle."""
        try:
            from .research import ResearchEngine
            engine = ResearchEngine()
            known = set(state.get("known_cves") or [])
            found: list[dict] = []
            for note in engine.recent_cves(tech):
                for hit in note.hits:
                    if hit["id"] not in known:
                        found.append({"cve": hit["id"], "product": note.query,
                                      "published": hit.get("published", ""),
                                      "description": hit.get("description", "")})
            state["known_cves"] = sorted(known | {f["cve"] for f in found})
            return found
        except Exception:
            return []

    # ------------------------------------------------------------------- loop

    def request_stop(self, *_args) -> None:
        self._stop = True

    def run_cycle(self) -> dict:
        """One full engagement + diff. Never raises: errors become records."""
        state = self._load_state()
        cycle = state["cycles"] + 1
        started = time.time()
        try:
            from .livefeed import print_event
            kwargs = dict(self.agent_kwargs)
            kwargs.setdefault("on_event", print_event)
            agent = PentestAgent(self.target, **kwargs)
            result = agent.run()
            cur_sig = _signature(result["findings"])
            cur_endpoints = list(result["info"].get("endpoints") or [])
            diff = diff_cycles(state["findings"], cur_sig,
                               state["endpoints"], cur_endpoints)
            # CVE-drop watch: anything published for this stack since the last
            # cycle becomes a hunt target on the spot.
            tech = list(result["info"].get("tech") or [])
            new_cves = self._cve_watch(tech, state)
            if new_cves:
                diff["new_cves"] = new_cves
            if tech:
                state["tech"] = tech
            try:
                from .decider import Decision as _Decision
                if diff["counts"]["new"] or diff["endpoints_added"]:
                    _dec = _Decision(
                        action="hunt", label="hunt the new surface now",
                        because=f"{diff['counts']['new']} new finding(s) "
                                f"and {len(diff['endpoints_added'])} new "
                                f"endpoint(s) since last cycle — fresh "
                                f"surface outranks waiting",
                        confidence=0.9, expected_value=8.0,
                        kind="idle",
                        guardrails=["only the authorized watch target",
                                    "budgets cap every run"])
                else:
                    _dec = _Decision(
                        action="stop", label="wait for the next cycle",
                        because="nothing changed since last cycle; "
                                "re-hunting identical surface wastes "
                                "budget — drift/CVE checks stay armed",
                        confidence=0.85, expected_value=2.0,
                        alternatives=[{"label": "hunt again immediately",
                                       "why": "no delta to hunt",
                                       "ev": 1.0}],
                        kind="idle",
                        guardrails=["only the authorized watch target"])
                state["last_decision"] = _dec.as_dict()
                print(f"[watch] {_dec.narration()}")
            except Exception:
                pass
            state.update({
                "cycles": cycle,
                "findings": cur_sig,
                "endpoints": cur_endpoints,
                "last_run": time.time(),
                "last_diff": diff,
                "last_paths": result.get("paths", {}),
            })
            self._save_state(state)
            self.cycles_completed = cycle
            return {
                "cycle": cycle, "ok": True,
                "duration_s": round(time.time() - started, 1),
                "findings": len(cur_sig), "diff": diff,
                "paths": result.get("paths", {}),
            }
        except Exception as e:  # a crashed cycle must never kill the daemon
            err = {"cycle": cycle, "ok": False,
                   "error": f"{type(e).__name__}: {e}"}
            state["cycles"] = cycle
            state["last_error"] = err
            state["last_run"] = time.time()
            self._save_state(state)
            return err

    def run_forever(self, max_cycles: int | None = None,
                    on_cycle=None) -> dict:
        """The 24/7 loop. Sleeps between cycles; stops on request_stop() or
        max_cycles. Returns a summary of the whole watch."""
        signal.signal(signal.SIGINT, self.request_stop)
        try:
            signal.signal(signal.SIGTERM, self.request_stop)
        except (ValueError, AttributeError, OSError):
            pass  # some platforms/contexts can't set SIGTERM
        summary = {"cycles": [], "stopped_by": "max_cycles"}
        while not self._stop:
            if max_cycles is not None and len(summary["cycles"]) >= max_cycles:
                break
            outcome = self.run_cycle()
            summary["cycles"].append(outcome)
            if on_cycle:
                on_cycle(outcome)
            if outcome.get("ok"):
                d = outcome["diff"]["counts"]
                print(f"[watch] cycle {outcome['cycle']}: "
                      f"{outcome['findings']} findings "
                      f"(+{d['new']} new, -{d['resolved']} resolved) "
                      f"in {outcome['duration_s']}s")
                new_cves = outcome["diff"].get("new_cves") or []
                if new_cves:
                    print(f"[watch] NEW CVE(s) for this stack: "
                          + ", ".join(c["cve"] for c in new_cves[:8]))
                added = outcome["diff"].get("endpoints_added") or []
                if added:
                    print(f"[watch] NEW ENDPOINTS hunted: "
                          + ", ".join(added[:8]))
            else:
                print(f"[watch] cycle {outcome['cycle']} FAILED: "
                      f"{outcome.get('error')} — next cycle on schedule")
            if max_cycles is not None and len(summary["cycles"]) >= max_cycles:
                break
            # Sleep in small slices so SIGINT stops us promptly; when a fast
            # check is armed, poll the endpoint inventory and run the full
            # hunt the moment a new endpoint drops.
            deadline = time.time() + self.interval_s
            fast_s = self.fast_check_s
            next_fast = (time.time() + fast_s) if fast_s else None
            while time.time() < deadline and not self._stop:
                time.sleep(min(1.0, deadline - time.time()))
                if next_fast and fast_s and time.time() >= next_fast:
                    next_fast = time.time() + fast_s
                    current = self._quick_endpoints()
                    if current is None:
                        continue
                    prev = set(self._load_state().get("endpoints") or [])
                    drift = sorted(set(current) - prev)
                    if drift:
                        print(f"[watch] NEW ENDPOINTS dropped: "
                              f"{', '.join(drift[:8])}"
                              f"{' ...' if len(drift) > 8 else ''} — hunting now")
                        deadline = time.time()  # full cycle immediately
        if self._stop:
            summary["stopped_by"] = "signal"
        return summary
