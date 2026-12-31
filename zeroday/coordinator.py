"""Coordinator + short-lived objective workers (XBOW shape, phase 4).

XBOW's published model: a persistent coordinator decomposes the
engagement into narrow, verifiable objectives; thousands of short-lived
agents each take ONE objective with a fresh context and a hard budget,
then retire; a failed objective is retried by a FRESH worker carrying
only the proven facts; validators are separate from discovery; two
models can alloy — alternating objectives while the coordinator
transfers proven-facts context between them.

This module is that shape over zeroday's deterministic modules:

* ``Objective`` — one narrow mission: a bug class/module, a surface
  slice, a priority, step/time/request budgets, and the proven facts
  the worker is allowed to know. Nothing else crosses into the worker:
  fresh context by construction.
* ``Coordinator.run`` — prioritises objectives, dispatches bounded
  parallel workers, retires each on completion/budget/error, retries
  failures fresh (different path, proven facts attached, alloy model
  swapped when two are configured), and reports coverage. Results go
  to the caller's ``on_result`` on the main thread (graph/ledger/feed
  stay race-free).
* ``validate_findings`` — the explicit validator stage: discovery
  proposes, the gate (classification + negative-control/quote rules in
  ``validation.calibrate``) plus optional independent replay decides.
  Emits separate validator events; never validates its own discovery
  silently.

Scope stays below the model: workers receive only in-scope surface
the coordinator was given, and the HTTP client's scope gate checks
every request at dial time regardless of what any worker/LLM asks.
"""
from __future__ import annotations

import itertools
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace


@dataclass(frozen=True)
class Budget:
    """Hard per-worker budgets. Exceeding one retires the worker."""
    max_steps: int = 40
    max_time_s: float = 180.0
    max_requests: int = 400


@dataclass
class Objective:
    """One narrow, verifiable mission for one short-lived worker."""
    module: str                       # deterministic tool the worker drives
    title: str = ""                   # plain-English objective
    attack_class: str = ""
    surface_paths: tuple = ()         # in-scope slice (empty = caller's full)
    priority: float = 0.5
    budget: Budget = field(default_factory=Budget)
    proven_facts: tuple = ()          # ONLY context a fresh worker gets
    attempt: int = 1
    strategy: str = "primary"         # retry changes path/strategy
    model_name: str = ""              # alloy slot assigned by coordinator
    serial: bool = False              # timing/browser/raw: never parallel
    agent: str = ""                   # specialist owner (specialists.py)
    index: int = -1                   # dispatch order (alloy slot)

    @property
    def key(self) -> str:
        return f"{self.module}#{self.attempt}"


@dataclass
class WorkerResult:
    objective: Objective
    findings: list = field(default_factory=list)
    error: str | None = None
    budget_error: object | None = None   # governor BudgetExceeded, if any
    duration_s: float = 0.0
    requests_used: int | None = None
    retired: str = "done"                # done|error|budget|time-budget
    context: object | None = None        # worker ctx, for main-thread merge


class Coordinator:
    """Assign -> run bounded fresh workers -> retire -> retry -> cover."""

    def __init__(self, max_workers: int = 5, max_retries: int = 1,
                 models: list | None = None, on_event=None):
        """``models``: [(name, llm)] alloy roster. Two enabled models
        alternate objectives (retry swaps model); one model is the
        unchanged single-brain path; none is deterministic."""
        self.max_workers = max(1, int(max_workers or 1))
        self.max_retries = max(0, int(max_retries))
        self.models = [(str(n), m) for n, m in (models or [])
                       if m is not None and getattr(m, "enabled", False)]
        self.on_event = on_event
        self._lock = threading.Lock()
        self.coverage: set = set()       # (module, path) dispatched
        self.stats = {"objectives": 0, "workers": 0, "retries": 0,
                      "retired_budget": 0, "errors": 0,
                      "models_used": {}}
        self.proven_facts: list[str] = []
        self._agents_seen: set = set()

    # -- alloy ------------------------------------------------------------ #
    def _model_for(self, index: int, attempt: int = 1):
        if not self.models:
            return ("", None)
        slot = (index + (attempt - 1)) % len(self.models)
        return self.models[slot]

    def alloy_label(self) -> str:
        if len(self.models) >= 2:
            return "alloy " + " ⇄ ".join(n for n, _ in self.models[:2])
        if self.models:
            return f"single model {self.models[0][0]}"
        return "deterministic (no model)"

    # -- proven facts ----------------------------------------------------- #
    def learn(self, findings) -> None:
        """Coordinator memory: confirmed facts transfer to later workers."""
        for f in findings or []:
            if getattr(f, "confidence", "") == "confirmed" or \
                    getattr(f, "classification", "") == "confirmed":
                fact = (f"confirmed: {getattr(f, 'title', '?')} at "
                        f"{getattr(f, 'endpoint', '')}")[:200]
                with self._lock:
                    if fact not in self.proven_facts:
                        self.proven_facts.append(fact)

    def _emit(self, event: dict) -> None:
        if self.on_event is not None:
            try:
                self.on_event(event)
            except Exception:
                pass

    # -- execution -------------------------------------------------------- #
    def run(self, objectives: list[Objective], executor,
            on_result=None, label: str = "attack") -> list[WorkerResult]:
        """Run objectives through ``executor(objective, llm)``.

        Executor returns a WorkerResult (or list of findings) and runs
        in worker threads; ``on_result(result)`` is called on the main
        thread for graph/ledger/feed merging. A budget error stops new
        dispatch (pending objectives are retired unrun, recorded in
        stats) — untested is UNKNOWN, never safe.
        """
        ordered = sorted(objectives, key=lambda o: -o.priority)
        self.stats["objectives"] += len(ordered)
        parallel = [o for o in ordered if not o.serial]
        serial = [o for o in ordered if o.serial]
        use_parallel = self.max_workers > 1 and len(parallel) > 1
        self._emit({
            "type": "coordinator",
            "text": (f"🧭 Coordinator: {len(ordered)} objective(s), "
                     f"{self.max_workers if use_parallel else 1} worker(s) "
                     f"at a time, {self.alloy_label()} — each worker gets "
                     "one objective, fresh context, hard budget, then "
                     "retires."),
            "label": label, "objectives": len(ordered)})
        results: list[WorkerResult] = []
        for i, obj in enumerate(parallel + serial):
            if obj.index < 0:
                obj.index = i
        # Serial objectives run after the parallel batch, one at a time.
        batches = [(parallel, use_parallel), (serial, False)] \
            if serial else [(parallel, use_parallel)]
        stopped = False
        for batch, is_parallel in batches:
            if stopped or not batch:
                continue
            pending = list(batch)
            attempt_round = 0
            while pending and not stopped:
                attempt_round += 1
                retries: list[Objective] = []
                if is_parallel:
                    with ThreadPoolExecutor(
                            max_workers=self.max_workers,
                            thread_name_prefix="zeroday-worker") as pool:
                        futures = {
                            pool.submit(self._run_one, obj, obj.index, executor): obj
                            for obj in pending}
                        for fut in as_completed(futures):
                            result = fut.result()
                            results.append(result)
                            if on_result is not None:
                                on_result(result)
                            if result.budget_error is not None:
                                stopped = True
                            elif result.error and \
                                    result.objective.attempt <= self.max_retries:
                                retries.append(self._retry_objective(result))
                else:
                    for obj in pending:
                        result = self._run_one(obj, obj.index, executor)
                        results.append(result)
                        if on_result is not None:
                            on_result(result)
                        if result.budget_error is not None:
                            stopped = True
                            break
                        if result.error and \
                                result.objective.attempt <= self.max_retries:
                            retries.append(self._retry_objective(result))
                pending = retries
                if pending:
                    self.stats["retries"] += len(pending)
                    self._emit({
                        "type": "coordinator",
                        "text": (f"↪ {len(pending)} objective(s) failed — "
                                 "fresh worker(s) retrying a different "
                                 "path with the proven facts attached."),
                        "label": label})
        if stopped:
            self._emit({"type": "coordinator",
                        "text": "⛔ Budget spent — coordinator stopped "
                                "dispatching; untested objectives are "
                                "UNKNOWN, never safe.",
                        "label": label})
        self.stats["stopped_on_budget"] = stopped
        return results

    def _retry_objective(self, result: WorkerResult) -> Objective:
        """Fresh worker, different path, proven facts + failure attached."""
        obj = result.objective
        facts = tuple(dict.fromkeys(
            list(obj.proven_facts) + list(self.proven_facts[-8:]) +
            [f"attempt {obj.attempt} failed: {str(result.error)[:160]}"]))
        return replace(obj, attempt=obj.attempt + 1,
                       strategy="alternate-path", proven_facts=facts)

    def _run_one(self, objective: Objective, index: int,
                 executor) -> WorkerResult:
        model_name, llm = self._model_for(index, objective.attempt)
        objective = replace(
            objective, model_name=model_name,
            proven_facts=tuple(dict.fromkeys(
                list(objective.proven_facts) +
                list(self.proven_facts[-8:]))))
        with self._lock:
            self.stats["workers"] += 1
            if model_name:
                used = self.stats["models_used"]
                used[model_name] = used.get(model_name, 0) + 1
            for path in objective.surface_paths or ("",):
                self.coverage.add((objective.module, path))
        self._emit({"type": "worker", "name": objective.module,
                    "state": "running", "attempt": objective.attempt,
                    "model": model_name, "agent": objective.agent,
                    "text": f"worker {objective.key}: {objective.title}"})
        if objective.agent:
            with self._lock:
                first = objective.agent not in self._agents_seen
                self._agents_seen.add(objective.agent)
            if first:
                from .specialists import SPECIALISTS
                spec = SPECIALISTS.get(objective.agent, {})
                self._emit({
                    "type": "agent", "agent": objective.agent,
                    "state": "running",
                    "objective": spec.get("objective", ""),
                    "text": f"Agent {objective.agent}: "
                            f"{spec.get('verb', 'working')}… "
                            f"({spec.get('objective', '')}) "
                            "[parallel wave]"})
        started = time.monotonic()
        try:
            out = executor(objective, llm)
            if isinstance(out, WorkerResult):
                result = out
                result.objective = objective
            else:
                result = WorkerResult(objective=objective,
                                      findings=list(out or []))
        except Exception as e:  # a worker dies alone; the fleet sails on
            result = WorkerResult(objective=objective,
                                  error=f"{type(e).__name__}: {e}")
        result.duration_s = result.duration_s or \
            round(time.monotonic() - started, 3)
        if result.budget_error is not None:
            result.retired = "budget"
            with self._lock:
                self.stats["retired_budget"] += 1
        elif result.error:
            result.retired = "error"
            with self._lock:
                self.stats["errors"] += 1
        elif result.duration_s > objective.budget.max_time_s:
            # Cooperative budget: the worker finished its current probe
            # but is retired and flagged; no follow-up dispatch for it.
            result.retired = "time-budget"
            with self._lock:
                self.stats["retired_budget"] += 1
        if result.requests_used is not None and \
                result.requests_used > objective.budget.max_requests:
            result.retired = "budget"
            with self._lock:
                self.stats["retired_budget"] += 1
        self.learn(result.findings)
        self._emit({"type": "worker", "name": objective.module,
                    "state": "retired" if not result.error else "failed",
                    "attempt": objective.attempt, "model": model_name,
                    "duration_s": result.duration_s,
                    "text": (f"worker {objective.key} retired "
                             f"({result.retired}): "
                             f"{len(result.findings)} finding(s)")})
        return result


# --------------------------------------------------------------------------- #
# Validator stage: discovery proposes, validator decides
# --------------------------------------------------------------------------- #

def validate_findings(findings, replay=None, on_event=None) -> dict:
    """Explicit validator pass over proposed findings.

    Gate first (``validation.calibrate``: weak-signal patterns,
    quote-mismatch, blind-class proof rules — the negative-control
    discipline modules applied at the source is re-checked here), then
    optional independent ``replay(finding) -> bool`` for confirmed
    claims: a confirmed finding that does not replay is downgraded to
    a lead, never shipped on the discoverer's say-so.
    """
    from .validation import calibrate
    proposed = list(findings or [])
    confirmed = leads = hardening = downgraded = replayed = 0
    for f in proposed:
        was = getattr(f, "confidence", "")
        calibrate(f)
        cls = getattr(f, "classification", "lead")
        if cls == "confirmed" and replay is not None:
            replayed += 1
            try:
                ok = bool(replay(f))
            except Exception:
                ok = False
            if not ok:
                f.classification = "lead"
                f.confidence = "suspected"
                if "validator:replay-failed" not in (f.tags or []):
                    f.tags.append("validator:replay-failed")
                cls = "lead"
        if was == "confirmed" and cls != "confirmed":
            downgraded += 1
        if cls == "confirmed":
            confirmed += 1
        elif cls == "hardening":
            hardening += 1
        else:
            leads += 1
    summary = {"proposed": len(proposed), "confirmed": confirmed,
               "leads": leads, "hardening": hardening,
               "downgraded": downgraded, "replayed": replayed}
    if on_event is not None and proposed:
        try:
            on_event({
                "type": "validator", **summary,
                "text": (f"✓ Validator: {len(proposed)} proposed → "
                         f"{confirmed} confirmed (gate + negative "
                         f"control{'+ replay' if replayed else ''}), "
                         f"{leads} lead(s), {hardening} hardening"
                         + (f", {downgraded} downgraded" if downgraded
                            else "") + ".")})
        except Exception:
            pass
    return summary
