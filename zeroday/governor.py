"""Noise governor + budgets — how loud, how long, how much.

Phase 6 of the Beat-ARTEX roadmap. Two shared, thread-safe limiters that
every hunt request passes through centrally (``HttpClient``):

* :class:`NoiseGovernor` — per-host token bucket: ``rate`` requests/sec
  sustained, ``burst`` tokens of headroom, optional ``jitter`` (a
  fraction of the spacing added at random so probes don't march in
  lockstep), and exponential **429/503 backoff**: when the target says
  slow down, the bucket for that host is penalized (honouring
  ``Retry-After``) so the *next* requests wait. The 429/503 response
  itself is never silently retried — it is evidence some modules judge,
  and evidence integrity beats politeness retries.
* :class:`Budget` — hard caps: ``max_requests`` (wire requests),
  ``max_time`` (wall seconds for the hunt), ``max_tokens`` (LLM tokens,
  provider-reported usage when available, chars/4 estimate otherwise).
  Hitting a cap raises :class:`BudgetExceeded` in the request path; the
  agent stops dispatching new work and wraps up with a report that
  shows exactly what was spent. Token exhaustion degrades the LLM to
  deterministic mode instead of killing the hunt.

Both are clock/sleep/RNG injectable so tests can prove spacing and
backoff deterministically with a mock clock — no real waiting, no
flaky timing assertions.
"""
from __future__ import annotations

import random
import threading
import time
from urllib.parse import urlsplit


class BudgetExceeded(Exception):
    """A hunt budget cap was hit; wrap up gracefully, don't crash."""

    def __init__(self, kind: str, detail: str = "") -> None:
        self.kind = kind          # requests | time | tokens
        self.detail = detail
        super().__init__(f"budget exhausted ({kind})"
                         + (f": {detail}" if detail else ""))


def parse_rate(text) -> tuple[float | None, float | None]:
    """Parse a ``--rate`` value -> (spacing_seconds, requests_per_sec).

    Legacy plain float = seconds between requests (``0.15``). Suffixed
    forms are requests/sec: ``10/s``, ``10rps``, ``10/s``. ``0``/``off``
    disables throttling. Exactly one of the pair is set (both None when
    disabled). Raises ValueError on garbage.
    """
    if text is None:
        return None, None
    if isinstance(text, (int, float)):
        value = float(text)
        return (value, None) if value > 0 else (None, None)
    raw = str(text).strip().lower()
    if raw in ("", "0", "off", "none", "unlimited"):
        return None, None
    for suffix in ("/s", "rps", "req/s", "/sec"):
        if raw.endswith(suffix):
            value = float(raw[: -len(suffix)])
            if value <= 0:
                raise ValueError(f"invalid rate {text!r}")
            return None, value
    value = float(raw)  # legacy: seconds between requests
    return (value, None) if value > 0 else (None, None)


def parse_duration(text) -> float | None:
    """``90`` / ``90s`` / ``10m`` / ``1h`` -> seconds. None when unset."""
    if text is None or text == "":
        return None
    if isinstance(text, (int, float)):
        return float(text) if float(text) > 0 else None
    raw = str(text).strip().lower()
    mult = 1.0
    for suffix, factor in (("h", 3600.0), ("m", 60.0), ("s", 1.0)):
        if raw.endswith(suffix):
            mult = factor
            raw = raw[: -len(suffix)]
            break
    value = float(raw) * mult
    return value if value > 0 else None


# --------------------------------------------------------------------- budget

class Budget:
    """Thread-safe hunt budget: requests + wall time + LLM tokens."""

    def __init__(self, max_requests: int | None = None,
                 max_time: float | None = None,
                 max_tokens: int | None = None, *,
                 clock=time.monotonic, on_event=None) -> None:
        self.max_requests = int(max_requests) if max_requests else None
        self.max_time = float(max_time) if max_time else None
        self.max_tokens = int(max_tokens) if max_tokens else None
        self._clock = clock
        self.on_event = on_event
        self._lock = threading.Lock()
        self._started = clock()
        self.requests = 0
        self.tokens = 0
        self.token_calls = 0
        self.exhausted_reason: str | None = None
        self._announced: set[str] = set()

    # -- internals ------------------------------------------------------
    def _exhaust(self, kind: str, detail: str) -> BudgetExceeded:
        if self.exhausted_reason is None:
            self.exhausted_reason = f"{kind}: {detail}"
        if kind not in self._announced:
            self._announced.add(kind)
            if self.on_event is not None:
                try:
                    self.on_event({"type": "budget",
                                   "text": f"⛔ budget exhausted ({kind}) — "
                                           f"{detail}; wrapping up with "
                                           "findings so far",
                                   "kind": kind, "usage": self.snapshot()})
                except Exception:
                    pass
        return BudgetExceeded(kind, detail)

    def elapsed(self) -> float:
        return max(0.0, self._clock() - self._started)

    # -- request / time --------------------------------------------------
    def consume_request(self) -> None:
        """Count one wire request; raise when a cap is already spent."""
        with self._lock:
            if self.max_time is not None \
                    and self.elapsed() >= self.max_time:
                raise self._exhaust(
                    "time", f"{self.elapsed():.0f}s >= {self.max_time:.0f}s")
            if self.max_requests is not None \
                    and self.requests >= self.max_requests:
                raise self._exhaust(
                    "requests",
                    f"{self.requests} >= {self.max_requests} requests")
            self.requests += 1

    def check_time(self) -> None:
        with self._lock:
            if self.max_time is not None \
                    and self.elapsed() >= self.max_time:
                raise self._exhaust(
                    "time", f"{self.elapsed():.0f}s >= {self.max_time:.0f}s")

    @property
    def exhausted(self) -> bool:
        if self.exhausted_reason:
            return True
        if self.max_requests is not None \
                and self.requests >= self.max_requests:
            return True
        if self.max_time is not None and self.elapsed() >= self.max_time:
            return True
        return bool(self.max_tokens is not None
                    and self.tokens >= self.max_tokens)

    # -- tokens -----------------------------------------------------------
    def check_tokens(self, estimate: int = 0) -> bool:
        """True when an LLM call of ~``estimate`` tokens may proceed."""
        if self.max_tokens is None:
            return True
        with self._lock:
            if self.tokens + max(0, int(estimate)) > self.max_tokens:
                # Announce once; caller degrades to deterministic mode.
                self._exhaust("tokens",
                              f"{self.tokens} used of {self.max_tokens}")
                return False
            return True

    def consume_tokens(self, count: int) -> None:
        with self._lock:
            self.tokens += max(0, int(count or 0))
            self.token_calls += 1
            if self.max_tokens is not None \
                    and self.tokens >= self.max_tokens \
                    and self.exhausted_reason is None:
                self._exhaust("tokens",
                              f"{self.tokens} used of {self.max_tokens}")

    # -- reporting ---------------------------------------------------------
    def snapshot(self) -> dict:
        return {
            "max_requests": self.max_requests,
            "requests_used": self.requests,
            "max_time_s": self.max_time,
            "elapsed_s": round(self.elapsed(), 2),
            "max_tokens": self.max_tokens,
            "tokens_used": self.tokens,
            "token_calls": self.token_calls,
            "exhausted": self.exhausted,
            "exhausted_reason": self.exhausted_reason,
        }

    def usage_line(self) -> str:
        parts = [f"requests {self.requests}"
                 + (f"/{self.max_requests}" if self.max_requests else "")]
        parts.append(f"time {self.elapsed():.0f}s"
                     + (f"/{self.max_time:.0f}s" if self.max_time else ""))
        if self.max_tokens or self.tokens:
            parts.append(f"tokens {self.tokens}"
                         + (f"/{self.max_tokens}" if self.max_tokens else ""))
        line = "budget: " + " · ".join(parts)
        if self.exhausted_reason:
            line += f" · EXHAUSTED ({self.exhausted_reason})"
        return line


# ------------------------------------------------------------------ governor

class NoiseGovernor:
    """Per-host token bucket with jitter and 429/503 penalty backoff.

    ``rate_per_sec=None`` (or <=0) disables throttling entirely (the
    governor still records 429/503 penalties, which then apply if a
    rate is set later). Reservation-based: acquiring when the bucket is
    empty books a future slot, so concurrent workers queue in order
    instead of thundering-herding after a shared sleep.
    """

    def __init__(self, rate_per_sec: float | None = None, *,
                 burst: int | None = None, jitter: float = 0.05,
                 backoff_base: float = 0.5, backoff_cap: float = 30.0,
                 clock=time.monotonic, sleep=time.sleep, rng=None,
                 on_event=None) -> None:
        self.rate = float(rate_per_sec) if rate_per_sec else None
        # Default burst: one second of headroom, at least 1, capped so a
        # high rate can't open with a 100-request slam.
        self.burst = (max(1, int(burst)) if burst
                      else max(1, min(20, int(self.rate or 1))))
        self.jitter = max(0.0, float(jitter or 0.0))
        self.backoff_base = float(backoff_base)
        self.backoff_cap = float(backoff_cap)
        self._clock = clock
        self._sleep = sleep
        self._rng = rng or random.Random()
        self.on_event = on_event
        self._lock = threading.Lock()
        self._hosts: dict[str, dict] = {}
        self.stats = {"acquired": 0, "waited_s": 0.0, "backoffs": 0,
                      "penalty_s": 0.0}

    @staticmethod
    def _host(url: str) -> str:
        return (urlsplit(url or "").netloc or url or "").lower()

    def _bucket(self, host: str, now: float) -> dict:
        bucket = self._hosts.get(host)
        if bucket is None:
            bucket = {"tokens": float(self.burst), "last": now,
                      "penalty_until": 0.0, "strikes": 0}
            self._hosts[host] = bucket
        return bucket

    def acquire(self, url: str) -> float:
        """Wait for permission to send one request; return seconds waited."""
        if self.rate is None:
            with self._lock:
                self.stats["acquired"] += 1
            return 0.0
        host = self._host(url)
        with self._lock:
            now = self._clock()
            bucket = self._bucket(host, now)
            elapsed = max(0.0, now - bucket["last"])
            bucket["tokens"] = min(float(self.burst),
                                   bucket["tokens"] + elapsed * self.rate)
            bucket["last"] = now
            bucket["tokens"] -= 1.0
            wait = 0.0
            if bucket["tokens"] < 0:
                wait = -bucket["tokens"] / self.rate
            penalty_wait = bucket["penalty_until"] - now
            if penalty_wait > wait:
                wait = penalty_wait
            if wait > 0 and self.jitter:
                wait += self._rng.uniform(0.0, self.jitter / self.rate)
            self.stats["acquired"] += 1
            self.stats["waited_s"] += wait
        if wait > 0:
            self._sleep(wait)
        return wait

    def note_response(self, url: str, status: int | None,
                      headers: dict | None = None) -> float:
        """Record a response; 429/503 penalizes the host bucket.

        Returns the penalty seconds applied (0 for normal responses,
        which also reset the strike count).
        """
        host = self._host(url)
        with self._lock:
            now = self._clock()
            bucket = self._bucket(host, now)
            if status not in (429, 503):
                bucket["strikes"] = 0
                return 0.0
            bucket["strikes"] += 1
            penalty = min(self.backoff_cap,
                          self.backoff_base * (2 ** (bucket["strikes"] - 1)))
            retry_after = None
            for key, value in (headers or {}).items():
                if str(key).lower() == "retry-after":
                    try:
                        retry_after = float(value)
                    except (TypeError, ValueError):
                        retry_after = None
            if retry_after is not None:
                # Honour the server's ask, bounded so a hostile/buggy
                # header can't park the hunt forever.
                penalty = max(penalty, min(retry_after, 120.0))
            bucket["penalty_until"] = max(bucket["penalty_until"],
                                          now + penalty)
            bucket["tokens"] = min(bucket["tokens"], 0.0)
            self.stats["backoffs"] += 1
            self.stats["penalty_s"] += penalty
        if self.on_event is not None:
            try:
                self.on_event({
                    "type": "governor",
                    "text": f"🐌 noise governor: {status} from {host} — "
                            f"backing off {penalty:.1f}s "
                            f"(strike {bucket['strikes']})",
                    "host": host, "status": status, "penalty_s": penalty})
            except Exception:
                pass
        return penalty

    def snapshot(self) -> dict:
        with self._lock:
            return {"rate_per_sec": self.rate, "burst": self.burst,
                    "jitter": self.jitter, **self.stats,
                    "waited_s": round(self.stats["waited_s"], 2),
                    "penalty_s": round(self.stats["penalty_s"], 2),
                    "hosts": sorted(self._hosts)}

    def describe(self) -> str:
        if self.rate is None:
            return "noise governor: unlimited rate (429/503 backoff armed)"
        return (f"noise governor: {self.rate:g} req/s per host · "
                f"burst {self.burst} · jitter {self.jitter:g}")
