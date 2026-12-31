"""Event-driven planner — persistent todo/intent queue that replans mid-hunt.

Scorecard aspect #12 (planner sophistication) was the largest ARTEX gap:
ARTEX wakes its planner on graph changes after a debounce, keeps a
per-task TodoStore across wake-ups so serial exploit chains survive,
can steer/kill running workers, and serializes mutating work behind
leases. zeroday had reasoning/decision engines + pivot waves, but no
mid-run steering and no todo chains: a confirmed SQLi found in wave 1
only became a schema dump if the fixed exploit phase happened to reach
it, and a late-discovered endpoint waited for the frontier gate.

This module is the deterministic (no-LLM) version of that planner:

* **TodoStore** — SQLite at ``~/.zeroday/planner.db`` (override with
  ``ZERODAY_PLANNER_DB`` or the constructor; ``ZERODAY_PLANNER=off``
  disables). Intents survive process restarts / planner wake-ups, are
  deduped per hunt by ``dedupe_key`` in *any* state (a done intent is
  never silently re-created by the same finding — that is the
  anti-infinite-loop guarantee), and every transition is audit-logged
  in ``planner_events``. Payloads are redacted and endpoint paths only:
  credential material from a finding never enters the store.
* **States** — ``pending → running → done|failed|blocked``, plus
  ``paused`` / ``cancelled`` for operator steering. ``blocked`` means
  "cannot proceed without a prerequisite/approval" (recorded, never
  silently dropped, never vetoes termination forever); ``failed``
  means dispatch raised and retries are exhausted.
* **Event → intent rules** — confirmed SQLi → ``schema_extract``,
  auth finding / authenticated session → ``identity_diff``, newly
  discovered endpoint → ``frontier_expand``, credential finding →
  ``login_attempt``. Leads (unverified) create no intents: the planner
  acts on proof, same discipline as the precision gate.
* **Debounce / quiet coalescing** — findings enqueue intents
  immediately (persistence first), but a *replan wake-up* only fires
  after a quiet period with no new events, and is suppressed entirely
  (quiet mode) when the open-intent fingerprint is unchanged while
  work is already in flight. A burst of 40 findings is one replan.
* **Steer / kill API** — ``add_intent`` / ``cancel_intent`` /
  ``pause_intent`` / ``resume_intent`` / ``steer_intent`` (reprioritize
  + annotate). Cancelling a running intent releases its lease; the
  in-flight dispatch checks state before recording completion, so a
  killed intent is never resurrected as done.
* **Mutation lease** — at most one mutating intent (login attempts,
  operator-marked mutations) runs per host at a time. A second
  mutating intent stays pending while read-only intents proceed past
  it (ARTEX's "pick a read-only direction"). Leases expire: a crashed
  worker's running intent returns to pending (or fails when attempts
  are exhausted) instead of wedging the queue.
* **Termination veto** — pending/running non-trivial intents veto hunt
  termination; trivial (low-priority) leftovers, paused, blocked,
  done/failed/cancelled intents do not. Budget caps (max intents,
  max dispatches) bound every loop.

The planner never sends traffic and never widens scope: it only
queues intents. Dispatch (in ``agent.py``) runs them through the same
scope-gated client/modules/matrix as every other phase.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .findings import REDACTED, redact_text, redact_url

STATES = ("pending", "running", "done", "blocked", "failed",
          "paused", "cancelled")
OPEN_STATES = ("pending", "running")
TERMINAL_STATES = ("done", "failed", "cancelled")

# Intents at or below this priority are "trivial": they never veto
# termination on their own (an operator's low-priority note must not
# hold a hunt open), though they still dispatch when reached.
TRIVIAL_PRIORITY = 10

DEFAULT_MAX_INTENTS = 96
DEFAULT_MAX_DISPATCHES = 24
DEFAULT_DEBOUNCE_S = 2.0
DEFAULT_LEASE_TTL_S = 300.0

_SECRET_KEYS = {
    "password", "passwd", "pwd", "secret", "api_key", "apikey", "api-key",
    "access_token", "refresh_token", "auth_token", "token", "session",
    "sessionid", "session_id", "private_key", "client_secret",
    "authorization", "cookie", "set-cookie", "x-api-key", "credential",
    "credentials",
}
_SECRET_TEXT_RE = re.compile(
    r"(?i)\b(session|sessionid|token|cookie|authorization|api[_-]?key|"
    r"password|passwd|secret|access[_-]?token|refresh[_-]?token)"
    r"(\s*[:=]\s*)[^\s\"',;]+")

SCHEMA = """
CREATE TABLE IF NOT EXISTS planner_intents (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    hunt_id         TEXT NOT NULL,
    host            TEXT NOT NULL DEFAULT '',
    kind            TEXT NOT NULL,
    title           TEXT NOT NULL DEFAULT '',
    endpoint        TEXT NOT NULL DEFAULT '/',  -- path only
    priority        INTEGER NOT NULL DEFAULT 50,
    state           TEXT NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending','running','done','blocked',
                                     'failed','paused','cancelled')),
    source          TEXT NOT NULL DEFAULT '',   -- finding:<id>|event:|operator
    dedupe_key      TEXT,
    payload         TEXT NOT NULL DEFAULT '{}', -- redacted JSON
    mutation        INTEGER NOT NULL DEFAULT 0,
    attempts        INTEGER NOT NULL DEFAULT 0,
    max_attempts    INTEGER NOT NULL DEFAULT 2,
    lease_owner     TEXT,
    lease_expires_at REAL,
    steer_note      TEXT NOT NULL DEFAULT '',
    block_reason    TEXT NOT NULL DEFAULT '',
    result          TEXT NOT NULL DEFAULT '',
    created_at      REAL NOT NULL,
    updated_at      REAL NOT NULL
);
-- One intent per (hunt, dedupe_key) ever: re-observing the same
-- finding after completion returns the existing row, never a fresh
-- dispatch. This is what makes finding->intent->finding loops finite.
CREATE UNIQUE INDEX IF NOT EXISTS idx_planner_dedupe
    ON planner_intents(hunt_id, dedupe_key) WHERE dedupe_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_planner_queue
    ON planner_intents(hunt_id, state, priority DESC, id);
CREATE TABLE IF NOT EXISTS planner_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    hunt_id    TEXT NOT NULL,
    intent_id  INTEGER,
    event      TEXT NOT NULL,  -- created|claimed|done|failed|blocked|...
    detail     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_planner_events_hunt
    ON planner_events(hunt_id, id);
CREATE TABLE IF NOT EXISTS mutation_leases (
    host       TEXT PRIMARY KEY,
    intent_id  INTEGER NOT NULL,
    owner      TEXT NOT NULL DEFAULT '',
    expires_at REAL NOT NULL
);
"""


def planner_enabled() -> bool:
    return os.environ.get("ZERODAY_PLANNER", "on").lower() not in (
        "off", "0", "false", "no")


def default_planner_path() -> Path:
    env = os.environ.get("ZERODAY_PLANNER_DB")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".zeroday" / "planner.db"


def host_of(target: str | None) -> str:
    if not target:
        return ""
    raw = target if "://" in str(target) else "http://" + str(target)
    return (urlsplit(raw).hostname or "").lower()


def path_only(ref) -> str:
    """Endpoint identity: path only — query values never persist."""
    raw = str(ref or "").strip()
    if not raw:
        return "/"
    path = urlsplit(raw).path if "://" in raw else raw.split("?", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    return re.sub(r"/{2,}", "/", path) or "/"


def _scrub(text) -> str:
    out = redact_text(str(text or ""))
    return _SECRET_TEXT_RE.sub(r"\1\2" + REDACTED, out)


def _redact_obj(obj):
    if isinstance(obj, dict):
        return {str(k): (REDACTED if str(k).lower() in _SECRET_KEYS
                         else _redact_obj(v)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_redact_obj(v) for v in obj]
    if isinstance(obj, str):
        return _scrub(redact_url(obj)) if "://" in obj else _scrub(obj)
    return obj


def _json(obj) -> str:
    try:
        return json.dumps(_redact_obj(obj or {}), default=str)[:8000]
    except (TypeError, ValueError):
        return "{}"


@dataclass
class Intent:
    id: int
    hunt_id: str
    kind: str
    title: str = ""
    endpoint: str = "/"
    priority: int = 50
    state: str = "pending"
    source: str = ""
    dedupe_key: str | None = None
    payload: dict = field(default_factory=dict)
    mutation: bool = False
    attempts: int = 0
    max_attempts: int = 2
    lease_owner: str | None = None
    lease_expires_at: float | None = None
    steer_note: str = ""
    block_reason: str = ""
    result: str = ""
    host: str = ""
    created_at: float = 0.0
    updated_at: float = 0.0

    @property
    def trivial(self) -> bool:
        return self.priority <= TRIVIAL_PRIORITY or bool(
            (self.payload or {}).get("trivial"))

    def as_dict(self) -> dict:
        return {
            "id": self.id, "kind": self.kind, "title": self.title,
            "endpoint": self.endpoint, "priority": self.priority,
            "state": self.state, "source": self.source,
            "mutation": self.mutation, "attempts": self.attempts,
            "max_attempts": self.max_attempts,
            "steer_note": self.steer_note,
            "block_reason": self.block_reason, "result": self.result,
            "payload": self.payload,
        }


def _row_intent(row: sqlite3.Row) -> Intent:
    try:
        payload = json.loads(row["payload"] or "{}")
    except ValueError:
        payload = {}
    return Intent(
        id=row["id"], hunt_id=row["hunt_id"], kind=row["kind"],
        title=row["title"], endpoint=row["endpoint"],
        priority=row["priority"], state=row["state"], source=row["source"],
        dedupe_key=row["dedupe_key"], payload=payload,
        mutation=bool(row["mutation"]), attempts=row["attempts"],
        max_attempts=row["max_attempts"], lease_owner=row["lease_owner"],
        lease_expires_at=row["lease_expires_at"],
        steer_note=row["steer_note"], block_reason=row["block_reason"],
        result=row["result"], host=row["host"],
        created_at=row["created_at"], updated_at=row["updated_at"])


class TodoStore:
    """Persistent intent queue (SQLite). Thread-safe: parallel module
    workers observe findings on the main thread today, but the store
    does not rely on that."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.path = Path(db_path).expanduser() if db_path \
            else default_planner_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), timeout=10.0,
                                     check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout = 10000")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.commit()
                self._conn.close()
            except Exception:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    # ---------------------------------------------------------- audit

    def _audit(self, hunt_id, intent_id, event, detail="") -> None:
        self._conn.execute(
            "INSERT INTO planner_events (ts, hunt_id, intent_id, event,"
            " detail) VALUES (?, ?, ?, ?, ?)",
            (time.time(), hunt_id, intent_id, event, _scrub(detail)[:500]))

    def events(self, hunt_id: str, limit: int = 200) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM planner_events WHERE hunt_id=?"
                " ORDER BY id LIMIT ?", (hunt_id, int(limit))).fetchall()
        return [dict(r) for r in rows]

    # ---------------------------------------------------------- create

    def add_intent(self, hunt_id: str, kind: str, *, title: str = "",
                   endpoint: str = "/", priority: int = 50,
                   source: str = "", dedupe_key: str | None = None,
                   payload: dict | None = None, mutation: bool = False,
                   max_attempts: int = 2, host: str = "",
                   now: float | None = None) -> tuple[Intent, bool]:
        """Insert an intent; returns ``(intent, created)``.

        With a ``dedupe_key``, a second add for the same hunt returns
        the existing intent with ``created=False`` whatever its state —
        including done/failed — so re-observed findings cannot restart
        finished work.
        """
        now = time.time() if now is None else now
        with self._lock:
            if dedupe_key:
                row = self._conn.execute(
                    "SELECT * FROM planner_intents WHERE hunt_id=?"
                    " AND dedupe_key=?", (hunt_id, dedupe_key)).fetchone()
                if row is not None:
                    return _row_intent(row), False
            cur = self._conn.execute(
                "INSERT INTO planner_intents (hunt_id, host, kind, title,"
                " endpoint, priority, state, source, dedupe_key, payload,"
                " mutation, max_attempts, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?)",
                (hunt_id, host, kind, _scrub(title)[:300],
                 path_only(endpoint), int(priority), _scrub(source)[:200],
                 dedupe_key, _json(payload), 1 if mutation else 0,
                 max(1, int(max_attempts)), now, now))
            intent_id = cur.lastrowid
            self._audit(hunt_id, intent_id, "created",
                        f"{kind} {path_only(endpoint)} prio={int(priority)}"
                        f" source={source}")
            self._conn.commit()
            return self.get(intent_id), True

    def get(self, intent_id: int) -> Intent | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM planner_intents WHERE id=?",
                (intent_id,)).fetchone()
        return _row_intent(row) if row else None

    def list_intents(self, hunt_id: str, state: str | None = None,
                     kind: str | None = None) -> list[Intent]:
        sql = "SELECT * FROM planner_intents WHERE hunt_id=?"
        args: list = [hunt_id]
        if state:
            sql += " AND state=?"
            args.append(state)
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        sql += " ORDER BY priority DESC, id"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [_row_intent(r) for r in rows]

    def count(self, hunt_id: str) -> int:
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM planner_intents WHERE hunt_id=?",
                (hunt_id,)).fetchone()[0]

    # ---------------------------------------------------------- leases

    def expire_leases(self, hunt_id: str | None = None,
                      now: float | None = None) -> int:
        """Reclaim crashed workers: running intents past lease expiry
        return to pending (failed once attempts are exhausted) and
        stale mutation leases are dropped. Returns intents reclaimed."""
        now = time.time() if now is None else now
        reclaimed = 0
        with self._lock:
            sql = ("SELECT * FROM planner_intents WHERE state='running'"
                   " AND lease_expires_at IS NOT NULL"
                   " AND lease_expires_at < ?")
            args: list = [now]
            if hunt_id:
                sql += " AND hunt_id=?"
                args.append(hunt_id)
            for row in self._conn.execute(sql, args).fetchall():
                exhausted = row["attempts"] >= row["max_attempts"]
                state = "failed" if exhausted else "pending"
                self._conn.execute(
                    "UPDATE planner_intents SET state=?, lease_owner=NULL,"
                    " lease_expires_at=NULL, result=?, updated_at=?"
                    " WHERE id=?",
                    (state,
                     "lease expired — worker presumed dead"
                     + ("; attempts exhausted" if exhausted
                        else "; requeued"),
                     now, row["id"]))
                self._conn.execute(
                    "DELETE FROM mutation_leases WHERE intent_id=?",
                    (row["id"],))
                self._audit(row["hunt_id"], row["id"], "lease_expired",
                            f"reclaimed as {state}")
                reclaimed += 1
            self._conn.execute(
                "DELETE FROM mutation_leases WHERE expires_at < ?", (now,))
            self._conn.commit()
        return reclaimed

    def _mutation_lease_holder(self, host: str,
                               now: float) -> int | None:
        row = self._conn.execute(
            "SELECT intent_id FROM mutation_leases WHERE host=?"
            " AND expires_at >= ?", (host, now)).fetchone()
        return row[0] if row else None

    def claim_next(self, hunt_id: str, *, owner: str = "planner",
                   lease_ttl_s: float = DEFAULT_LEASE_TTL_S,
                   now: float | None = None) -> Intent | None:
        """Claim the highest-priority pending intent.

        A mutating intent whose host lease is held by another intent
        is skipped (stays pending) so read-only work proceeds — the
        queue never head-of-line blocks behind a mutation.
        """
        now = time.time() if now is None else now
        self.expire_leases(hunt_id, now=now)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM planner_intents WHERE hunt_id=?"
                " AND state='pending' ORDER BY priority DESC, id",
                (hunt_id,)).fetchall()
            for row in rows:
                if row["mutation"]:
                    holder = self._mutation_lease_holder(row["host"], now)
                    if holder is not None and holder != row["id"]:
                        continue
                claimed = self._claim_row(row, owner, lease_ttl_s, now)
                if claimed is not None:
                    return claimed
            return None

    def claim(self, intent_id: int, *, owner: str = "planner",
              lease_ttl_s: float = DEFAULT_LEASE_TTL_S,
              now: float | None = None) -> Intent | None:
        now = time.time() if now is None else now
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM planner_intents WHERE id=? AND"
                " state='pending'", (intent_id,)).fetchone()
            if row is None:
                return None
            if row["mutation"]:
                holder = self._mutation_lease_holder(row["host"], now)
                if holder is not None and holder != intent_id:
                    return None
            return self._claim_row(row, owner, lease_ttl_s, now)

    def _claim_row(self, row, owner, lease_ttl_s, now) -> Intent | None:
        expires = now + max(1.0, float(lease_ttl_s))
        cur = self._conn.execute(
            "UPDATE planner_intents SET state='running',"
            " attempts=attempts+1, lease_owner=?, lease_expires_at=?,"
            " updated_at=? WHERE id=? AND state='pending'",
            (owner, expires, now, row["id"]))
        if cur.rowcount != 1:
            self._conn.rollback()
            return None
        if row["mutation"]:
            self._conn.execute(
                "INSERT INTO mutation_leases (host, intent_id, owner,"
                " expires_at) VALUES (?, ?, ?, ?)"
                " ON CONFLICT(host) DO UPDATE SET"
                " intent_id=excluded.intent_id, owner=excluded.owner,"
                " expires_at=excluded.expires_at",
                (row["host"], row["id"], owner, expires))
        self._audit(row["hunt_id"], row["id"], "claimed",
                    f"owner={owner} attempt={row['attempts'] + 1}")
        self._conn.commit()
        return self.get(row["id"])

    def heartbeat(self, intent_id: int, *,
                  lease_ttl_s: float = DEFAULT_LEASE_TTL_S,
                  now: float | None = None) -> bool:
        """Extend a running intent's lease (and its mutation lease)."""
        now = time.time() if now is None else now
        expires = now + max(1.0, float(lease_ttl_s))
        with self._lock:
            cur = self._conn.execute(
                "UPDATE planner_intents SET lease_expires_at=?,"
                " updated_at=? WHERE id=? AND state='running'",
                (expires, now, intent_id))
            if cur.rowcount:
                self._conn.execute(
                    "UPDATE mutation_leases SET expires_at=?"
                    " WHERE intent_id=?", (expires, intent_id))
            self._conn.commit()
            return bool(cur.rowcount)

    # ------------------------------------------------------ transitions

    def _transition(self, intent_id: int, state: str, *,
                    from_states: tuple, result: str = "",
                    block_reason: str = "",
                    now: float | None = None) -> Intent | None:
        """Guarded transition: only from ``from_states``. A cancelled
        intent therefore cannot be completed by a late dispatch."""
        now = time.time() if now is None else now
        marks = ",".join("?" * len(from_states))
        with self._lock:
            cur = self._conn.execute(
                f"UPDATE planner_intents SET state=?, lease_owner=NULL,"
                f" lease_expires_at=NULL, result=?, block_reason=?,"
                f" updated_at=? WHERE id=? AND state IN ({marks})",
                (state, _scrub(result)[:1000], _scrub(block_reason)[:500],
                 now, intent_id, *from_states))
            if cur.rowcount != 1:
                self._conn.rollback()
                return None
            self._conn.execute(
                "DELETE FROM mutation_leases WHERE intent_id=?",
                (intent_id,))
            row = self._conn.execute(
                "SELECT hunt_id FROM planner_intents WHERE id=?",
                (intent_id,)).fetchone()
            self._audit(row[0], intent_id, state,
                        result or block_reason)
            self._conn.commit()
            return self.get(intent_id)

    def complete(self, intent_id: int, result: str = "") -> Intent | None:
        return self._transition(intent_id, "done",
                                from_states=("running",), result=result)

    def block(self, intent_id: int, reason: str) -> Intent | None:
        return self._transition(intent_id, "blocked",
                                from_states=("running", "pending"),
                                block_reason=reason, result=reason)

    def fail(self, intent_id: int, error: str,
             retry: bool = True) -> Intent | None:
        """Fail a running intent; requeue to pending while attempts
        remain (``retry=True``), else terminal ``failed``."""
        intent = self.get(intent_id)
        if intent is None or intent.state != "running":
            return None
        if retry and intent.attempts < intent.max_attempts:
            out = self._transition(
                intent_id, "pending", from_states=("running",),
                result=f"attempt {intent.attempts} failed, requeued: "
                       f"{error}")
            if out is not None:
                with self._lock:
                    self._audit(out.hunt_id, intent_id, "requeued", error)
                    self._conn.commit()
            return out
        return self._transition(intent_id, "failed",
                                from_states=("running",), result=error)

    def requeue(self, intent_id: int, reason: str = "") -> Intent | None:
        return self._transition(intent_id, "pending",
                                from_states=("running", "blocked",
                                             "paused", "failed"),
                                result=reason)

    # ------------------------------------------------------ steer / kill

    def cancel(self, intent_id: int, reason: str = "cancelled by "
               "operator") -> Intent | None:
        """Kill an intent in any non-terminal state, releasing leases."""
        return self._transition(
            intent_id, "cancelled",
            from_states=("pending", "running", "paused", "blocked"),
            result=reason)

    def pause(self, intent_id: int) -> Intent | None:
        return self._transition(intent_id, "paused",
                                from_states=("pending", "running"),
                                result="paused by operator")

    def resume(self, intent_id: int) -> Intent | None:
        return self._transition(intent_id, "pending",
                                from_states=("paused", "blocked"),
                                result="resumed by operator")

    def steer(self, intent_id: int, *, priority: int | None = None,
              note: str | None = None,
              endpoint: str | None = None) -> Intent | None:
        """Course-correct an open intent: reprioritize / annotate /
        retarget. Terminal intents cannot be steered."""
        sets, args = ["updated_at=?"], [time.time()]
        if priority is not None:
            sets.append("priority=?")
            args.append(int(priority))
        if note is not None:
            sets.append("steer_note=?")
            args.append(_scrub(note)[:500])
        if endpoint is not None:
            sets.append("endpoint=?")
            args.append(path_only(endpoint))
        args.append(intent_id)
        with self._lock:
            cur = self._conn.execute(
                f"UPDATE planner_intents SET {', '.join(sets)}"
                " WHERE id=? AND state IN ('pending','running','paused',"
                "'blocked')", args)
            if cur.rowcount != 1:
                self._conn.rollback()
                return None
            row = self._conn.execute(
                "SELECT hunt_id FROM planner_intents WHERE id=?",
                (intent_id,)).fetchone()
            self._audit(row[0], intent_id, "steered",
                        f"priority={priority} note={note or ''}"
                        f" endpoint={endpoint or ''}")
            self._conn.commit()
            return self.get(intent_id)

    # ---------------------------------------------------------- views

    def snapshot(self, hunt_id: str) -> dict:
        intents = self.list_intents(hunt_id)
        counts = {s: 0 for s in STATES}
        for i in intents:
            counts[i.state] = counts.get(i.state, 0) + 1
        veto = [i for i in intents
                if i.state in OPEN_STATES and not i.trivial]
        with self._lock:
            leases = [dict(r) for r in self._conn.execute(
                "SELECT host, intent_id, owner, expires_at"
                " FROM mutation_leases WHERE expires_at >= ?",
                (time.time(),)).fetchall()]
        return {
            "hunt_id": hunt_id,
            "total": len(intents),
            "counts": counts,
            "pending": counts["pending"], "running": counts["running"],
            "done": counts["done"], "blocked": counts["blocked"],
            "failed": counts["failed"], "paused": counts["paused"],
            "cancelled": counts["cancelled"],
            "termination_veto": bool(veto),
            "veto_intents": [i.as_dict() for i in veto[:20]],
            "open_sample": [i.as_dict() for i in intents
                            if i.state in OPEN_STATES][:20],
            "mutation_leases": leases,
        }

    def termination_veto(self, hunt_id: str) -> bool:
        """True while non-trivial pending/running intents remain.
        Trivial leftovers and paused/blocked intents never hold a
        hunt open."""
        return self.snapshot(hunt_id)["termination_veto"]


# --------------------------------------------------------------------- #
# Event -> intent translation (pure, unit-testable)
# --------------------------------------------------------------------- #

_SQLI_RE = re.compile(
    r"sql[\s_-]?injection|\bsqli\b|blind[\s_-]?sql|json[\s_-]?sql", re.I)
_CREDS_RE = re.compile(
    r"default[\s_-]?(credential|password|login)|credential|"
    r"leaked[\s_-]?(password|credential)|hardcoded[\s_-]?(password|"
    r"credential)|password[\s_-]?(disclosure|exposure|leak)|"
    r"login[\s_-]?harvest", re.I)
_AUTH_RE = re.compile(
    r"\bidor\b|\bbola\b|broken[\s_-]?(access|auth)|auth[\s_-]?bypass|"
    r"authentication[\s_-]?bypass|admin[\s_-]?access|"
    r"mass[\s_-]?assignment|privilege[\s_-]?escalation|"
    r"horizontal[\s_-]?access|vertical[\s_-]?access|\bjwt\b", re.I)
_STATIC_RE = re.compile(
    r"\.(js|css|png|jpe?g|gif|svg|ico|woff2?|map|txt|xml)$", re.I)


def _field(finding, name, default=""):
    if isinstance(finding, dict):
        return finding.get(name, default)
    return getattr(finding, name, default)


def _is_confirmed(finding) -> bool:
    return (str(_field(finding, "confidence", "")).lower() == "confirmed"
            or str(_field(finding, "classification", "")).lower()
            == "confirmed")


def intents_for_finding(finding) -> list[dict]:
    """Intent specs a finding creates. Confirmed findings only —
    leads/hardening create nothing (planner acts on proof), and
    exploit escalations create nothing (they are the follow-up, not a
    trigger for another one)."""
    tags = [str(t).lower() for t in (_field(finding, "tags", []) or [])]
    if "exploit-escalation" in tags or not _is_confirmed(finding):
        return []
    title = str(_field(finding, "title", "") or "")
    category = str(_field(finding, "category", "") or "")
    endpoint = path_only(_field(finding, "endpoint", "/"))
    stable_id = str(_field(finding, "stable_id", "") or "")
    haystack = " ".join([title, category, " ".join(tags)])
    source = f"finding:{stable_id}" if stable_id else "finding"
    base = {"endpoint": endpoint, "source": source,
            "payload": {"finding_id": stable_id, "finding_title": title,
                        "severity": str(_field(finding, "severity", ""))}}
    specs: list[dict] = []
    if _SQLI_RE.search(haystack) or "sqli" in tags:
        specs.append({**base, "kind": "schema_extract", "priority": 90,
                      "title": f"extract schema behind confirmed SQLi"
                               f" at {endpoint}",
                      "dedupe_key": f"schema_extract:{endpoint}",
                      "mutation": False})
    if _CREDS_RE.search(haystack):
        specs.append({**base, "kind": "login_attempt", "priority": 85,
                      "title": f"try discovered credentials at {endpoint}"
                               " (login + session proof)",
                      "dedupe_key": f"login_attempt:{endpoint}",
                      "mutation": True})
    if _AUTH_RE.search(haystack):
        specs.append({**base, "kind": "identity_diff", "priority": 80,
                      "title": f"identity-diff (anon/userA/userB/admin)"
                               f" on {endpoint}",
                      "dedupe_key": f"identity_diff:{endpoint}",
                      "mutation": False})
    return specs


def intents_for_event(event: dict) -> list[dict]:
    """Intent specs for non-finding events: new endpoint, session."""
    kind = str((event or {}).get("kind") or (event or {}).get("type")
               or "")
    if kind in ("new_endpoint", "endpoint_discovered", "endpoint"):
        path = path_only(event.get("endpoint") or event.get("path")
                         or "/")
        if _STATIC_RE.search(path):
            return []
        return [{"kind": "frontier_expand", "priority": 50,
                 "endpoint": path,
                 "title": f"frontier: dispatch untested cells for"
                          f" late-discovered {path}",
                 "source": "event:new_endpoint",
                 "dedupe_key": f"frontier_expand:{path}",
                 "mutation": False, "payload": {"path": path}}]
    if kind in ("session_authenticated", "authenticated", "login"):
        return [{"kind": "identity_diff", "priority": 70,
                 "endpoint": path_only(event.get("endpoint") or "/"),
                 "title": "identity-diff with the authenticated"
                          " session's surface",
                 "source": "event:session_authenticated",
                 "dedupe_key": "identity_diff:session",
                 "mutation": False, "payload": {}}]
    if kind == "finding":
        return intents_for_finding(event.get("finding") or event)
    return []


# --------------------------------------------------------------------- #
# Planner: debounce/quiet wake-ups over the store
# --------------------------------------------------------------------- #

class Planner:
    """Per-hunt planner: observes events, owns the replan cadence.

    Findings/events enqueue intents immediately (durable), but
    ``should_replan`` only fires after ``debounce_s`` of quiet since
    the last event, and quiet mode suppresses a wake-up whose
    open-intent fingerprint is unchanged while work is in flight.
    ``force`` (termination gate) always replans — debounce may delay
    dispatch, it may never lose it.
    """

    def __init__(self, store: TodoStore, hunt_id: str, target: str = "",
                 *, debounce_s: float = DEFAULT_DEBOUNCE_S,
                 max_intents: int = DEFAULT_MAX_INTENTS,
                 max_dispatches: int = DEFAULT_MAX_DISPATCHES,
                 lease_ttl_s: float = DEFAULT_LEASE_TTL_S,
                 clock=time.monotonic, on_event=None) -> None:
        self.store = store
        self.hunt_id = hunt_id or ("hunt-" + uuid.uuid4().hex[:12])
        self.target = target
        self.host = host_of(target)
        self.debounce_s = max(0.0, float(debounce_s))
        self.max_intents = max(1, int(max_intents))
        self.max_dispatches = max(0, int(max_dispatches))
        self.lease_ttl_s = float(lease_ttl_s)
        self._clock = clock
        self.on_event = on_event
        self._dirty = False
        self._last_event_at: float | None = None
        self._last_fingerprint: str | None = None
        self.dispatches = 0
        self.replans = 0
        self.quiet_suppressed = 0
        self.dropped_over_cap = 0
        self.observed_events = 0

    # ------------------------------------------------------------ emit

    def _emit(self, text: str, **kw) -> None:
        if self.on_event is None:
            return
        try:
            self.on_event({"type": "planner", "text": text, **kw})
        except Exception:
            pass

    # --------------------------------------------------------- observe

    def _enqueue(self, specs: list[dict]) -> list[Intent]:
        created: list[Intent] = []
        for spec in specs:
            if self.store.count(self.hunt_id) >= self.max_intents:
                # Cap is a hard loop bound: drop loudly, never grow.
                self.dropped_over_cap += 1
                self._emit(
                    f"🧭 planner replan: intent cap {self.max_intents}"
                    f" reached — dropping {spec.get('kind')} for"
                    f" {spec.get('endpoint')} (budget cap)")
                continue
            intent, was_created = self.store.add_intent(
                self.hunt_id, spec["kind"], title=spec.get("title", ""),
                endpoint=spec.get("endpoint", "/"),
                priority=spec.get("priority", 50),
                source=spec.get("source", ""),
                dedupe_key=spec.get("dedupe_key"),
                payload=spec.get("payload") or {},
                mutation=bool(spec.get("mutation")), host=self.host)
            if was_created:
                created.append(intent)
        if specs:
            # Any intent-shaped event requests a wake-up, even when
            # dedupe creates nothing new — the quiet gate then decides
            # whether that wake-up is worth a replan round.
            self._dirty = True
            self._last_event_at = self._clock()
        if created:
            for intent in created:
                self._emit(
                    f"🧭 planner replan: queued {intent.kind} intent"
                    f" #{intent.id} → {intent.endpoint}"
                    f" (prio {intent.priority}, from {intent.source})",
                    intent=intent.as_dict())
        return created

    def observe_finding(self, finding) -> list[Intent]:
        self.observed_events += 1
        return self._enqueue(intents_for_finding(finding))

    def observe_findings(self, findings) -> list[Intent]:
        created: list[Intent] = []
        for finding in findings or []:
            created.extend(self.observe_finding(finding))
        return created

    def observe_event(self, event: dict) -> list[Intent]:
        self.observed_events += 1
        if (event or {}).get("kind") == "finding" or \
                (event or {}).get("type") == "finding":
            finding = event.get("finding")
            if finding is not None:
                return self.observe_finding(finding)
        return self._enqueue(intents_for_event(event or {}))

    def observe_endpoint(self, path: str) -> list[Intent]:
        return self.observe_event({"kind": "new_endpoint",
                                   "endpoint": path})

    # ------------------------------------------------------ replan gate

    def _fingerprint(self) -> str:
        open_rows = [(i.id, i.kind, i.state, i.priority)
                     for i in self.store.list_intents(self.hunt_id)
                     if i.state in OPEN_STATES]
        return hashlib.sha256(
            json.dumps(open_rows).encode()).hexdigest()[:16]

    def should_replan(self, *, force: bool = False,
                      now: float | None = None) -> bool:
        """Debounce + quiet gate for a replan wake-up.

        * Not dirty and not forced → no wake-up (most wake-ups in
          ARTEX dispatch 0 intents; here they don't even fire).
        * Dirty but inside the debounce window → wait for quiet.
        * Quiet mode: fingerprint unchanged since the last replan
          while intents are running → suppress (work in flight will
          produce the next real event).
        * ``force=True`` (termination gate) always replans.
        """
        if force:
            return True
        if not self._dirty:
            return False
        now = self._clock() if now is None else now
        if self._last_event_at is not None and \
                now - self._last_event_at < self.debounce_s:
            return False
        fingerprint = self._fingerprint()
        running = self.store.snapshot(self.hunt_id)["running"]
        if fingerprint == self._last_fingerprint and running:
            self.quiet_suppressed += 1
            self._dirty = False
            return False
        return True

    def begin_replan(self) -> dict:
        """Mark a replan wake-up as taken; returns the queue snapshot."""
        self.replans += 1
        self._dirty = False
        self._last_fingerprint = self._fingerprint()
        snap = self.snapshot()
        self._emit(
            f"🧭 planner replan: round {self.replans} —"
            f" {snap['pending']} pending / {snap['running']} running /"
            f" {snap['done']} done / {snap['blocked']} blocked"
            f" intent(s), dispatch budget"
            f" {self.dispatches}/{self.max_dispatches}",
            planner=snap)
        return snap

    # --------------------------------------------------------- dispatch

    @property
    def dispatch_budget_left(self) -> int:
        return max(0, self.max_dispatches - self.dispatches)

    def claim_next(self, owner: str = "planner") -> Intent | None:
        if self.dispatch_budget_left <= 0:
            return None
        intent = self.store.claim_next(
            self.hunt_id, owner=owner, lease_ttl_s=self.lease_ttl_s)
        if intent is not None:
            self.dispatches += 1
            self._dirty = True
            self._last_event_at = self._clock()
        return intent

    def complete(self, intent_id: int, result: str = "") -> Intent | None:
        out = self.store.complete(intent_id, result)
        self._dirty = True
        self._last_event_at = self._clock()
        return out

    def fail(self, intent_id: int, error: str) -> Intent | None:
        out = self.store.fail(intent_id, error)
        self._dirty = True
        self._last_event_at = self._clock()
        return out

    def block(self, intent_id: int, reason: str) -> Intent | None:
        out = self.store.block(intent_id, reason)
        self._dirty = True
        self._last_event_at = self._clock()
        return out

    # ------------------------------------------------------ steer / kill

    def add_intent(self, kind: str, *, title: str = "",
                   endpoint: str = "/", priority: int = 60,
                   payload: dict | None = None,
                   mutation: bool = False) -> Intent:
        """Operator-added intent (steer the hunt by hand)."""
        intent, _created = self.store.add_intent(
            self.hunt_id, kind, title=title or f"operator {kind}",
            endpoint=endpoint, priority=priority, source="operator",
            payload=payload or {}, mutation=mutation, host=self.host)
        self._dirty = True
        self._last_event_at = self._clock()
        self._emit(f"🧭 planner replan: operator added {kind} intent"
                   f" #{intent.id} → {intent.endpoint}"
                   f" (prio {intent.priority})",
                   intent=intent.as_dict())
        return intent

    def cancel_intent(self, intent_id: int,
                      reason: str = "cancelled by operator"):
        out = self.store.cancel(intent_id, reason)
        if out is not None:
            self._emit(f"🧭 planner replan: killed intent #{intent_id}"
                       f" ({out.kind}) — {reason}",
                       intent=out.as_dict())
        return out

    def pause_intent(self, intent_id: int):
        out = self.store.pause(intent_id)
        if out is not None:
            self._emit(f"🧭 planner replan: paused intent #{intent_id}"
                       f" ({out.kind})", intent=out.as_dict())
        return out

    def resume_intent(self, intent_id: int):
        out = self.store.resume(intent_id)
        if out is not None:
            self._dirty = True
            self._last_event_at = self._clock()
            self._emit(f"🧭 planner replan: resumed intent #{intent_id}"
                       f" ({out.kind})", intent=out.as_dict())
        return out

    def steer_intent(self, intent_id: int, *, priority=None, note=None,
                     endpoint=None):
        out = self.store.steer(intent_id, priority=priority, note=note,
                               endpoint=endpoint)
        if out is not None:
            self._dirty = True
            self._last_event_at = self._clock()
            self._emit(
                f"🧭 planner replan: steered intent #{intent_id}"
                f" ({out.kind}) → prio {out.priority} {out.endpoint}"
                + (f" — {out.steer_note}" if out.steer_note else ""),
                intent=out.as_dict())
        return out

    # ------------------------------------------------------------ views

    def snapshot(self) -> dict:
        snap = self.store.snapshot(self.hunt_id)
        snap.update({
            "replans": self.replans,
            "dispatches": self.dispatches,
            "max_dispatches": self.max_dispatches,
            "max_intents": self.max_intents,
            "quiet_suppressed": self.quiet_suppressed,
            "dropped_over_cap": self.dropped_over_cap,
            "observed_events": self.observed_events,
            "debounce_s": self.debounce_s,
        })
        return snap

    def termination_veto(self) -> bool:
        return self.store.termination_veto(self.hunt_id)
