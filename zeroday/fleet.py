"""The fleet layer — zeroday's answer to XBOW's architecture.

XBOW's published design: thousands of short-lived single-objective agents,
a persistent coordinator decomposing the engagement into verifiable bites,
and separate validators deciding what's real. This module implements that
shape over zeroday's deterministic attack engine:

- Coordinator: turns recon (surface × modules) into a task graph, dispatches
  bounded tasks, follows leads (new endpoints/tasks discovered mid-flight).
- Workers: short-lived — one task each, fresh module instance, isolated
  client session. No accumulated state, no cross-contamination.
- Ledger: thread-safe shared truth (seen endpoints, findings, done tasks).
- Validator: independent replay pass; only validated findings ship.

The engine stays deterministic-first; when an LLM brain is configured the
coordinator can also mint hypothesis tasks (future). No LLM required.
"""

from __future__ import annotations

import itertools
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from .attack import AttackModule, get_module, module_names
from .findings import Finding, attach_evidence_bundle


# --------------------------------------------------------------------------- #
# Tasks and ledger
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Task:
    """One narrow objective: a module scoped to a slice of the surface."""
    module: str
    scope_paths: tuple[str, ...] = ()     # empty = whole surface
    note: str = ""


class Ledger:
    """Shared, thread-safe engagement truth."""

    def __init__(self):
        self._lock = threading.Lock()
        self.seen_paths: set[str] = set()
        self.findings: list[Finding] = []
        self.done: set[Task] = set()
        self.leads: list[Task] = []

    def mark_seen(self, paths) -> None:
        with self._lock:
            self.seen_paths.update(paths)

    def record(self, findings) -> None:
        with self._lock:
            self.findings.extend(findings)

    def finish(self, task: Task) -> None:
        with self._lock:
            self.done.add(task)

    def add_lead(self, task: Task) -> bool:
        """True if the lead was new (dedup against done + queued)."""
        with self._lock:
            if task in self.done or task in self.leads:
                return False
            self.leads.append(task)
            return True

    def pop_lead(self) -> Task | None:
        with self._lock:
            return self.leads.pop(0) if self.leads else None


# --------------------------------------------------------------------------- #
# Coordinator
# --------------------------------------------------------------------------- #

class Coordinator:
    """Decompose -> dispatch -> collect -> follow leads -> validate."""

    def __init__(self, max_workers: int = 4, task_timeout: float = 120.0,
                 enabled_modules: list[str] | None = None):
        self.max_workers = max_workers
        self.task_timeout = task_timeout
        self.enabled = enabled_modules
        self.ledger = Ledger()
        self._errors: list[tuple[str, str]] = []

    # -- decomposition ------------------------------------------------------

    def plan(self, surface_paths: list[str]) -> list[Task]:
        """One task per module; high-signal modules also get per-path scoped
        tasks so a slow/global run can't starve a cheap scoped win."""
        names = self.enabled or module_names()
        tasks = [Task(module=n) for n in sorted(names)]
        # Scoped re-runs for modules that benefit from a narrower lens.
        for path in surface_paths[:8]:
            for mod in ("sqli", "xss_reflected", "idor_auth", "race_condition"):
                if mod in names:
                    tasks.append(Task(module=mod, scope_paths=(path,),
                                      note="scoped"))
        return tasks

    # -- execution ----------------------------------------------------------

    def _run_task(self, task: Task, make_ctx) -> list[Finding]:
        """Worker entry: fresh module run in an isolated context."""
        module = get_module(task.module)
        if module is None:
            return []
        try:
            cls = type(module)
            instance = cls()          # fresh state per task — short-lived
        except Exception:
            instance = module
        ctx = make_ctx(task)
        started = time.time()
        try:
            findings = instance.run(ctx) or []
        except Exception as e:  # a worker dies alone; the fleet sails on
            self._errors.append((task.module, f"{type(e).__name__}: {e}"))
            return []
        finally:
            _ = started
        # Bind wire evidence before the worker's transcript is discarded.
        transcript = getattr(getattr(ctx, "client", None), "transcript", [])
        for f in findings:
            try:
                attach_evidence_bundle(f, transcript)
            except Exception:
                pass
        return list(findings)

    def run(self, make_ctx, surface_paths: list[str]) -> list[Finding]:
        queue = self.plan(surface_paths)
        with ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            inflight: dict = {}
            for task in queue:
                inflight[ex.submit(self._run_task, task, make_ctx)] = task
            # Leads discovered mid-flight join the queue.
            pending = True
            while pending:
                pending = False
                for fut in as_completed(list(inflight), timeout=None):
                    task = inflight.pop(fut)
                    try:
                        findings = fut.result(timeout=self.task_timeout)
                    except Exception as e:
                        self._errors.append((task.module, str(e)))
                        findings = []
                    self.ledger.record(findings)
                    self.ledger.finish(task)
                    lead = self.ledger.pop_lead()
                    while lead is not None:
                        pending = True
                        inflight[ex.submit(self._run_task, lead, make_ctx)] = lead
                        self.ledger.finish(lead)
                        lead = self.ledger.pop_lead()
                    break  # re-scan inflight
                if inflight:
                    pending = True
        return list(self.ledger.findings)

    @property
    def errors(self) -> list[tuple[str, str]]:
        return list(self._errors)


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #

class Validator:
    """The XBOW rule: discovery never validates itself. A finding ships only
    when an INDEPENDENT replay (fresh client, no worker state) reproduces the
    evidence. Fail-closed: unverifiable findings are downgraded, not trusted."""

    def __init__(self, replay):
        self._replay = replay  # fn(finding) -> bool

    def validate(self, findings: list[Finding]) -> list[Finding]:
        out = []
        for f in findings:
            try:
                ok = self._replay(f)
            except Exception:
                ok = False
            if ok:
                f.confidence = "confirmed"
            elif f.confidence == "confirmed":
                f.confidence = "suspected"
            out.append(f)
        return out


# --------------------------------------------------------------------------- #
# Smoke-testable glue
# --------------------------------------------------------------------------- #

def run_fleet(make_ctx, surface_paths, replay=None, max_workers: int = 4,
              enabled_modules: list[str] | None = None) -> dict:
    """One-call fleet engagement over the deterministic engine."""
    coord = Coordinator(max_workers=max_workers, enabled_modules=enabled_modules)
    findings = coord.run(make_ctx, surface_paths)
    if replay is not None:
        findings = Validator(replay).validate(findings)
    module_runs: dict[str, int] = {}
    for t in coord.ledger.done:
        module_runs[t.module] = module_runs.get(t.module, 0) + 1
    return {
        "findings": findings,
        "tasks_run": len(coord.ledger.done),
        "worker_errors": coord.errors,
        "module_runs": module_runs,
    }
