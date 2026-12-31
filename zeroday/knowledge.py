"""Durable knowledge store — zeroday's cross-run memory (the ARTEX dual-graph analog).

ARTEX's moat is that it keeps the agent's whole state in a queryable database
with **provenance** — every conclusion traceable to its source evidence. This
module gives zeroday the same capability, self-contained (stdlib ``sqlite3``,
no Postgres), persisted across runs at ``~/.zeroday/knowledge.db``.

Three tables mirror ARTEX's two graphs, compressed into one store:

* **assets** — the *asset graph*: host/domain/ip/service/endpoint nodes with
  first/last-seen timestamps. Dedup is done here by *program* (a primary key),
  never left to the LLM.
* **findings** — the *exploration graph's* conclusions: every finding with its
  technique, endpoint, PoC, evidence snippet, and a ``verified`` flag.
* **techniques** — a reusable library of attack techniques, each linked to the
  findings that exercised it (provenance edge: finding → technique → asset).

Because it survives across runs, a later engagement against the same domain can
**recall** prior assets and findings instead of starting cold — exactly the
cross-session memory Hermes/ARTEX advertise.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id          TEXT PRIMARY KEY,        -- normalized host or endpoint
    kind        TEXT NOT NULL,           -- host | domain | ip | endpoint | service
    value       TEXT NOT NULL,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    endpoint    TEXT NOT NULL,
    category    TEXT NOT NULL,
    technique   TEXT NOT NULL,
    confidence  TEXT NOT NULL,
    poc         TEXT,
    evidence    TEXT,
    verified    INTEGER NOT NULL DEFAULT 0,
    target      TEXT NOT NULL,
    importance  REAL NOT NULL DEFAULT 1.0,
    hits        INTEGER NOT NULL DEFAULT 1,
    created_at  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS techniques (
    name        TEXT PRIMARY KEY,
    description TEXT,
    tags        TEXT,                     -- JSON list
    created_at  REAL NOT NULL,
    last_used   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_endpoint ON findings(endpoint);
CREATE INDEX IF NOT EXISTS idx_findings_technique ON findings(technique);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);
"""

# Memory precision: how much a stored finding is worth remembering.
# Severity drives the base weight; confidence and verification multiply it.
_SEVERITY_WEIGHT = {"critical": 10.0, "high": 6.0, "medium": 3.0, "low": 1.0, "info": 0.5}


def importance_of(severity: str, confidence: str, verified: bool) -> float:
    """Score a finding's importance (recall ranking + retention decisions).

    A confirmed, verified critical is the most precious memory (30.0); an
    info-severity suspicion is nearly disposable (0.5). This is the store's
    answer to 'remember precisely what matters' — the score decides what
    survives compaction and what surfaces first in recall.
    """
    w = _SEVERITY_WEIGHT.get(severity, 1.0)
    if confidence == "confirmed":
        w *= 2.0
    if verified:
        w *= 1.5
    return w


def _migrate(conn: sqlite3.Connection) -> None:
    """Bring older knowledge.db files forward (add importance/hits columns).

    The importance index is created HERE, not in SCHEMA: an old database has
    no ``importance`` column until this migration runs, so indexing it in the
    initial executescript would crash on pre-existing stores (caught live).
    The same rule applies to the learning/research tables below — new tables
    and their indexes are created in the migration, never assumed by SCHEMA.
    """
    cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
    if "importance" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN importance REAL NOT NULL DEFAULT 1.0")
    if "hits" not in cols:
        conn.execute("ALTER TABLE findings ADD COLUMN hits INTEGER NOT NULL DEFAULT 1")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_findings_importance ON findings(importance DESC)")
    # Learning engine: per-module outcomes keyed by stack signature. This is
    # how zeroday gets measurably better with time — every engagement leaves
    # behind what worked, what found nothing, and what stalled, per stack.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS outcomes (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            stack_sig   TEXT NOT NULL,
            module      TEXT NOT NULL,
            target      TEXT NOT NULL,
            attempts    INTEGER NOT NULL DEFAULT 0,
            confirmed   INTEGER NOT NULL DEFAULT 0,
            suspected   INTEGER NOT NULL DEFAULT 0,
            stalled     INTEGER NOT NULL DEFAULT 0,
            run_at      REAL NOT NULL
        )""")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_outcomes_stack ON outcomes(stack_sig, module)")
    # Research cache: CVE/technique lookups are expensive and rate-limited —
    # cache them so repeat engagements against the same stack are instant.
    # Playbook lessons: per-target/tech senior-hacker memory, recalled
    # at hunt/task start ("last time on this tech...").
    conn.execute("""
        CREATE TABLE IF NOT EXISTS lessons (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            host        TEXT NOT NULL DEFAULT '',
            stack_sig   TEXT NOT NULL DEFAULT 'generic',
            surface     TEXT NOT NULL DEFAULT '',
            lesson      TEXT NOT NULL,
            outcome     TEXT NOT NULL DEFAULT '',
            created_at  REAL NOT NULL
        )""")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_lessons_host_sig "
        "ON lessons(host, stack_sig)")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS research_cache (
            key         TEXT PRIMARY KEY,
            payload     TEXT NOT NULL,
            created_at  REAL NOT NULL
        )""")
    conn.commit()


class KnowledgeStore:
    """A small, durable, queryable memory for assets, findings, and techniques."""

    def __init__(self, db_path: str | None = None) -> None:
        self.path = Path(db_path) if db_path else (Path.home() / ".zeroday" / "knowledge.db")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        _migrate(self._conn)
        self._conn.commit()

    # ------------------------------------------------------------------ write

    def record_asset(self, kind: str, value: str) -> None:
        """Insert-or-update an asset node (dedup by normalized id)."""
        key = f"{kind}:{value}"
        now = time.time()
        self._conn.execute(
            "INSERT INTO assets (id, kind, value, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET last_seen = excluded.last_seen",
            (key, kind, value, now, now),
        )
        self._conn.commit()

    def record_finding(self, finding, technique: str = "unknown", verified: bool = False,
                       target: str = "") -> None:
        """Store one finding with provenance (technique + endpoint + evidence).

        Memory precision: the same (title, endpoint, technique) is stored ONCE
        with a ``hits`` counter and the best importance score — a second run
        over the same ground refreshes the memory instead of duplicating it.
        """
        ev = ""
        try:
            ev = json.dumps(finding.evidence.as_dict()) if getattr(finding, "evidence", None) else ""
        except Exception:
            ev = ""
        imp = importance_of(finding.severity, finding.confidence, verified)
        cur = self._conn.execute(
            "SELECT id, hits, importance FROM findings "
            "WHERE title = ? AND endpoint = ? AND technique = ? AND target = ?",
            (finding.title, finding.endpoint, technique, target),
        ).fetchone()
        if cur:
            self._conn.execute(
                "UPDATE findings SET hits = hits + 1, "
                "importance = MAX(importance, ?), poc = ?, evidence = ?, "
                "verified = MAX(verified, ?) WHERE id = ?",
                (imp, finding.poc, ev, int(verified), cur["id"]),
            )
        else:
            self._conn.execute(
                "INSERT INTO findings (title, severity, endpoint, category, technique, "
                "confidence, poc, evidence, verified, target, importance, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    finding.title, finding.severity, finding.endpoint, finding.category,
                    technique, finding.confidence, finding.poc, ev,
                    int(verified), target, imp, time.time(),
                ),
            )
        self._conn.commit()

    def record_technique(self, name: str, description: str = "", tags: list[str] | None = None) -> None:
        now = time.time()
        self._conn.execute(
            "INSERT INTO techniques (name, description, tags, created_at, last_used) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET last_used = excluded.last_used, "
            "description = COALESCE(excluded.description, description)",
            (name, description, json.dumps(tags or []), now, now),
        )
        self._conn.commit()

    # ------------------------------------------------------------- learning

    def record_outcome(self, stack_sig: str, module: str, target: str,
                       attempts: int = 0, confirmed: int = 0,
                       suspected: int = 0, stalled: int = 0) -> None:
        """Record one engagement's outcome for one module on one stack.

        The learning engine's raw material: over time these rows answer
        'what works against a stack like this?' with data, not vibes.
        """
        self._conn.execute(
            "INSERT INTO outcomes (stack_sig, module, target, attempts, "
            "confirmed, suspected, stalled, run_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (stack_sig, module, target, int(attempts), int(confirmed),
             int(suspected), int(stalled), time.time()),
        )
        self._conn.commit()

    def outcome_rates(self, stack_sig: str) -> list[dict]:
        """Aggregate per-module outcomes for a stack signature."""
        return [dict(r) for r in self._conn.execute(
            "SELECT module, COUNT(*) AS engagements, SUM(attempts) AS attempts, "
            "SUM(confirmed) AS confirmed, SUM(suspected) AS suspected, "
            "SUM(stalled) AS stalled "
            "FROM outcomes WHERE stack_sig = ? GROUP BY module",
            (stack_sig,),
        ).fetchall()]

    # ------------------------------------------------------------ lessons

    def record_lesson(self, *, host: str = "", stack_sig: str = "generic",
                      surface: str = "", lesson: str = "",
                      outcome: str = "") -> None:
        """Persist one playbook lesson (deduped by host+sig+lesson)."""
        if not lesson:
            return
        cur = self._conn.execute(
            "SELECT id FROM lessons WHERE host = ? AND stack_sig = ? "
            "AND lesson = ?", (host, stack_sig, lesson)).fetchone()
        if cur:
            self._conn.execute(
                "UPDATE lessons SET created_at = ?, outcome = ? "
                "WHERE id = ?", (time.time(), outcome, cur["id"]))
        else:
            self._conn.execute(
                "INSERT INTO lessons (host, stack_sig, surface, lesson, "
                "outcome, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (host, stack_sig, surface, lesson, outcome, time.time()))
        self._conn.commit()

    def recall_lessons(self, *, host: str = "",
                       stack_sig: str = "generic",
                       limit: int = 5) -> list[dict]:
        """Lessons for this host first, then this stack signature."""
        rows = [dict(r) for r in self._conn.execute(
            "SELECT * FROM lessons WHERE host = ? AND host != '' "
            "ORDER BY created_at DESC LIMIT ?", (host, limit)).fetchall()]
        if len(rows) < limit:
            seen = {r["id"] for r in rows}
            rows += [dict(r) for r in self._conn.execute(
                "SELECT * FROM lessons WHERE stack_sig = ? "
                "AND stack_sig != 'generic' "
                "ORDER BY created_at DESC LIMIT ?",
                (stack_sig, limit)).fetchall() if r["id"] not in seen]
        return rows[:limit]

    # ------------------------------------------------------- research cache

    def research_cache_get(self, key: str, max_age_s: float = 7 * 86400.0) -> dict | None:
        """Return a cached research payload, or None when stale/missing."""
        row = self._conn.execute(
            "SELECT payload, created_at FROM research_cache WHERE key = ?", (key,),
        ).fetchone()
        if not row or (time.time() - row["created_at"]) > max_age_s:
            return None
        try:
            return json.loads(row["payload"])
        except Exception:
            return None

    def research_cache_put(self, key: str, payload: dict) -> None:
        self._conn.execute(
            "INSERT INTO research_cache (key, payload, created_at) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET payload = excluded.payload, "
            "created_at = excluded.created_at",
            (key, json.dumps(payload), time.time()),
        )
        self._conn.commit()

    # ------------------------------------------------------------------- read

    def recall_findings(self, target: str | None = None, endpoint: str | None = None,
                        technique: str | None = None, query: str | None = None,
                        limit: int = 50) -> list[dict]:
        """Recall prior findings, optionally filtered — cross-run memory.

        ``query`` is a broad substring match across title, technique, category,
        and endpoint (the "what did I learn about X" recall).
        """
        q = "SELECT * FROM findings"
        where, params = [], []
        if target:
            where.append("target = ?")
            params.append(target)
        if endpoint:
            where.append("endpoint LIKE ?")
            params.append(f"%{endpoint}%")
        if technique:
            where.append("technique = ?")
            params.append(technique)
        if query:
            where.append("(title LIKE ? OR technique LIKE ? OR category LIKE ? OR endpoint LIKE ?)")
            like = f"%{query}%"
            params.extend([like, like, like, like])
        if where:
            q += " WHERE " + " AND ".join(where)
        # Ranked recall: most important memories surface first, then freshest —
        # the long-context window is ordered by what matters, not just time.
        q += " ORDER BY importance DESC, created_at DESC LIMIT ?"
        params.append(limit)
        return [dict(r) for r in self._conn.execute(q, params).fetchall()]

    # ------------------------------------------------------------ compaction

    def compact(self, max_findings: int = 500, min_importance: float = 2.0,
                max_age_days: float = 90.0) -> dict:
        """Bounded memory: prune what is old AND unimportant, then cap the rest.

        Two passes:
        1. Drop findings older than ``max_age_days`` whose importance is below
           ``min_importance`` (verified/confirmed findings are exempt — proven
           memory is never expired).
        2. If still over ``max_findings``, drop the lowest-importance,
           oldest, unverified entries until under budget.

        Returns counts for the report. Never raises.
        """
        pruned_age = pruned_cap = 0
        try:
            cutoff = time.time() - max_age_days * 86400.0
            cur = self._conn.execute(
                "DELETE FROM findings WHERE created_at < ? AND importance < ? "
                "AND verified = 0 AND confidence != 'confirmed'",
                (cutoff, min_importance),
            )
            pruned_age = cur.rowcount or 0
            self._conn.commit()

            total = self._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            if total > max_findings:
                excess = total - max_findings
                rows = self._conn.execute(
                    "SELECT id FROM findings WHERE verified = 0 "
                    "ORDER BY importance ASC, created_at ASC LIMIT ?",
                    (excess,),
                ).fetchall()
                ids = [r["id"] for r in rows]
                if ids:
                    self._conn.execute(
                        f"DELETE FROM findings WHERE id IN ({','.join('?' * len(ids))})",
                        ids,
                    )
                    pruned_cap = len(ids)
                    self._conn.commit()
        except Exception:
            pass
        return {"pruned_by_age": pruned_age, "pruned_by_cap": pruned_cap}

    def recall_assets(self, limit: int = 200) -> list[dict]:
        return [dict(r) for r in self._conn.execute(
            "SELECT * FROM assets ORDER BY last_seen DESC LIMIT ?", (limit,)).fetchall()]

    def techniques(self) -> list[dict]:
        return [dict(r) for r in self._conn.execute(
            "SELECT * FROM techniques ORDER BY last_used DESC").fetchall()]

    def stats(self) -> dict:
        n_assets = self._conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        n_findings = self._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        n_tech = self._conn.execute("SELECT COUNT(*) FROM techniques").fetchone()[0]
        verified = self._conn.execute(
            "SELECT COUNT(*) FROM findings WHERE verified = 1").fetchone()[0]
        avg_imp = self._conn.execute(
            "SELECT COALESCE(AVG(importance), 0) FROM findings").fetchone()[0]
        return {"assets": n_assets, "findings": n_findings,
                "techniques": n_tech, "verified_findings": verified,
                "avg_importance": round(float(avg_imp), 2)}

    def close(self) -> None:
        try:
            self._conn.commit()
            self._conn.close()
        except Exception:
            pass


def normalize_endpoint(url: str) -> str:
    """Reduce a URL to a stable endpoint key (scheme+host+path, no query)."""
    try:
        s = urlsplit(url)
        return f"{s.scheme}://{s.netloc}{s.path}"
    except ValueError:
        return url
