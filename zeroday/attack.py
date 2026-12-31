"""The attack engine: a registry of evidence-driven attack modules + a dispatcher.

An ``AttackModule`` is the unit of offensive capability. Each module targets a
specific vulnerability class, declares the OWASP Top 10 (2021) category it
exercises, and returns ``Finding`` objects backed by concrete request/response
evidence. The ``AttackEngine`` owns the registry and runs modules in order,
recording which OWASP categories were actually covered during the engagement.

Modules are discovered by importing this module and calling ``register`` (see
``attacks/``). The engine itself is dependency-free and deterministic; the
optional reasoning/decision layer (``engine.py``) decides *which* modules to
run and in what order.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Callable

from .findings import Finding
from .http_client import HttpClient
from .llm import LLM, LLMRouter
from .raw_http import RawHTTP

# OWASP Top 10 (2021) reference — used to map modules to categories.
OWASP_TOP10 = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}


import re as _re

_STATIC_ASSET = _re.compile(
    r"\.(?:json|js|css|png|jpe?g|svg|ico|xml|txt|md|pdf|map|woff2?|"
    r"gif|webp|mp4|mp3)$", _re.I)


def prioritized_sinks(surface, hint=None, cap: int = 24):
    """Surface sinks ordered for injection probing: hint-matching
    paths first, static assets dropped (they cannot evaluate input),
    capped so one module cannot spend the whole hunt re-probing the
    long tail. Small surfaces pass through untouched."""
    sinks = [s for s in (surface or [])
             if s.get("path") and not _STATIC_ASSET.search(s["path"])]
    if hint is not None:
        sinks.sort(key=lambda s: 0 if hint.search(s["path"]) else 1)
    return sinks[:cap]


@dataclass
class AttackContext:
    """Everything an attack module needs to run and capture evidence."""

    client: HttpClient
    surface: list[dict]
    endpoints: list[str]
    info: dict
    raw: RawHTTP | None = None
    llm: LLM | LLMRouter | None = None
    target: str = ""
    config: dict = field(default_factory=dict)
    browser: Any | None = None  # lazily-shared headless browser (fail-closed)
    session: Any | None = None  # authenticated session state (cookies/JWT)
    oast: Any | None = None  # OastServer canary for blind-class proof


class AttackModule:
    """Base class for an offensive capability."""

    name: str = ""
    description: str = ""
    category: str = ""
    owasp: list[str] = []  # e.g. ["A03", "A07"]
    # When set, the decision engine may weight this module by default severity.
    default_severity: str = "medium"

    def run(self, ctx: AttackContext) -> list[Finding]:  # pragma: no cover - interface
        raise NotImplementedError


_REGISTRY: dict[str, AttackModule] = {}


def register(module: AttackModule) -> AttackModule:
    """Register an attack module (last-writer-wins on name).

    Accepts either a module *class* (the common ``@register``-decorator form) or
    an already-instantiated module; classes are instantiated here so the
    registry always holds ready-to-run instances.
    """
    if isinstance(module, type):
        module = module()
    if not getattr(module, "name", ""):
        raise ValueError("AttackModule requires a name")
    _REGISTRY[module.name] = module
    return module


def module_names() -> list[str]:
    return list(_REGISTRY)


def get_module(name: str) -> AttackModule | None:
    return _REGISTRY.get(name)


class AttackEngine:
    """Owns the module registry and runs modules against an attack context."""

    def __init__(self) -> None:
        # Modules are registered at import time (see bottom of this module).
        # Errors/attempts are recorded here so a failing module becomes ledger
        # data (a stalled coverage cell), never a fake target finding.
        self.errors: dict[str, str] = {}
        self.attempts: dict[str, int] = {}
        self.failed_attempts: dict[str, int] = {}
        # Parallel workers (phase 6) share one engine; ledger dicts are
        # mutated under this lock. Modules themselves are stateless.
        self._lock = threading.Lock()

    @property
    def modules(self) -> dict[str, AttackModule]:
        return dict(_REGISTRY)

    def names(self) -> list[str]:
        return module_names()

    def owasp_coverage(self, names: list[str] | None = None) -> dict[str, list[str]]:
        """Map each OWASP category to the modules that exercise it."""
        selected = names or self.names()
        cov: dict[str, list[str]] = {}
        for name in selected:
            mod = get_module(name)
            if not mod:
                continue
            for cat in mod.owasp:
                cov.setdefault(cat, []).append(name)
        return cov

    def run_module(self, name: str, ctx: AttackContext) -> list[Finding]:
        mod = get_module(name)
        if mod is None:
            return []
        with self._lock:
            self.attempts[name] = self.attempts.get(name, 0) + 1
        try:
            result = mod.run(ctx)
        except Exception as e:
            # Budget exhaustion is not a module failure: propagate so the
            # agent stops dispatching and wraps up with a report.
            from .governor import BudgetExceeded
            if isinstance(e, BudgetExceeded):
                raise
            # A failing module must not abort the engagement.
            with self._lock:
                self.errors[name] = f"{type(e).__name__}: {e}"
                self.failed_attempts[name] = \
                    self.failed_attempts.get(name, 0) + 1
            return []
        # A successful (re)run clears any prior transient error.
        with self._lock:
            self.errors.pop(name, None)
        # Central validation gate: no module output reaches the feed,
        # tally, chains, or report uncalibrated.
        from .validation import calibrate_all
        return calibrate_all(result or [])

    def run(
        self,
        ctx: AttackContext,
        names: list[str] | None = None,
        on_module: Callable[[str, list[Finding]], None] | None = None,
        on_module_start: Callable[[str], None] | None = None,
    ) -> list[Finding]:
        """Run the given modules (all by default) in order; return all findings."""
        selected = names if names is not None else self.names()
        findings: list[Finding] = []
        for name in selected:
            if on_module_start:
                on_module_start(name)
            result = self.run_module(name, ctx)
            findings.extend(result)
            if on_module:
                on_module(name, result)
        return findings


# Import the attacks package at module load so every bundled module registers
# itself immediately — the decision engine must see them before it plans.
from . import attacks  # noqa: E402,F401  (side-effect: registration)
