"""Capability ledger + cross-worker trace store.

Two persisted records the hunt used to keep only in memory (or not at all):

* **Capability ledger** — per-module / per-skill rows: what capability was
  exercised, where (host + endpoint path), with what outcome
  (``tested`` / ``finding`` / ``confirmed`` / ``stalled`` / ``skipped`` /
  ``selected`` / ``success`` / ``no_finding``), tied to a hunt id. This is
  the durable answer to "what have we actually tried, where, and what did
  it prove?" — queryable after the hunt, across hunts (``zeroday
  capabilities`` / chat ``ledger``).

* **Verified grants + unlocked chains** — a *confirmed* skill outcome
  records the capabilities that skill declares it ``grants`` as verified
  grants. ``unlocked_chains`` then computes, by BFS over the skill
  registry's ``requires``/``grants`` declarations, which skill sequences a
  verified grant unlocks. Unverified (lead/suspected) outcomes record no
  grant and start no chain — the same discipline as the precision gate.

* **Trace events** — one row per worker/module completion, skill
  selection, frontier decision and finding, so a later worker (or the
  operator, via ``zeroday trace search <query>``) can search what sibling
  workers already did before repeating a probe. Search also covers the
  dual graph's exploration records and the knowledge store's findings,
  source-tagged, so one query spans all three memories.

Storage is stdlib ``sqlite3`` at ``~/.zeroday/ledger.db`` (override with
``ZERODAY_LEDGER_DB`` or the constructor — tests always use a temp path).
Everything stored is redacted first: endpoint *paths* only (query values
never persist), credential-shaped text scrubbed. Ledger failures never
fail a hunt — callers wrap writes best-effort.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit

from .findings import redact_text, redact_url

SCHEMA = """
CREATE TABLE IF NOT EXISTS capability_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    hunt_id     TEXT,
    host        TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL,       -- module|skill
    name        TEXT NOT NULL,
    capability  TEXT NOT NULL DEFAULT '',  -- owasp/category/skill category
    endpoint    TEXT NOT NULL DEFAULT '',  -- path only, never query values
    outcome     TEXT NOT NULL,
    findings    INTEGER NOT NULL DEFAULT 0,
    confirmed   INTEGER NOT NULL DEFAULT 0,
    detail      TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_cap_host_name
    ON capability_events(host, kind, name);
CREATE INDEX IF NOT EXISTS idx_cap_hunt ON capability_events(hunt_id);
CREATE TABLE IF NOT EXISTS grants (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    hunt_id     TEXT,
    host        TEXT NOT NULL DEFAULT '',
    capability  TEXT NOT NULL,       -- e.g. admin-access, cross-user-data
    source      TEXT NOT NULL DEFAULT '',  -- skill/module that proved it
    verified    INTEGER NOT NULL DEFAULT 0,
    detail      TEXT NOT NULL DEFAULT '{}',
    UNIQUE(host, capability, source, verified)
);
CREATE TABLE IF NOT EXISTS trace_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    hunt_id     TEXT,
    host        TEXT NOT NULL DEFAULT '',
    worker      TEXT NOT NULL DEFAULT '',  -- module/skill/phase that acted
    kind        TEXT NOT NULL,       -- module|skill|frontier|finding|decision
    endpoint    TEXT NOT NULL DEFAULT '',
    text        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_trace_host ON trace_events(host, ts);
CREATE TABLE IF NOT EXISTS intercept_decisions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    hunt_id     TEXT,
    host        TEXT NOT NULL DEFAULT '',
    command     TEXT NOT NULL DEFAULT '',  -- redacted
    action      TEXT NOT NULL,       -- allow|deny|ask
    rule_id     TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL DEFAULT ''
);
"""

_SECRET_TEXT_RE = re.compile(
    r"(?i)\b(session|sessionid|token|cookie|authorization|api[_-]?key|"
    r"password|passwd|secret|access[_-]?token|refresh[_-]?token)"
    r"(\s*[:=]\s*)[^\s\"',;]+")


def _scrub(text) -> str:
    out = redact_text(str(text or ""))
    return _SECRET_TEXT_RE.sub(r"\1\2[redacted]", out)


def _path_only(ref) -> str:
    raw = str(ref or "").strip()
    if not raw:
        return ""
    path = urlsplit(raw).path if "://" in raw else raw.split("?", 1)[0]
    if path and not path.startswith("/"):
        path = "/" + path
    return _scrub(path)[:300]


def host_of(target) -> str:
    if not target:
        return ""
    raw = str(target) if "://" in str(target) else "http://" + str(target)
    return (urlsplit(raw).hostname or "").lower()


def default_ledger_path() -> Path:
    env = os.environ.get("ZERODAY_LEDGER_DB")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".zeroday" / "ledger.db"


class CapabilityLedger:
    """Persisted capability/coverage ledger + grants + trace events."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.path = Path(db_path).expanduser() if db_path \
            else default_ledger_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout = 10000")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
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

    # ------------------------------------------------------------- writes

    def record_capability(self, *, kind: str, name: str, outcome: str,
                          target: str = "", hunt_id: str | None = None,
                          capability: str = "", endpoint: str = "",
                          findings: int = 0, confirmed: int = 0,
                          detail: dict | None = None) -> None:
        self._conn.execute(
            "INSERT INTO capability_events (ts, hunt_id, host, kind, name,"
            " capability, endpoint, outcome, findings, confirmed, detail)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), hunt_id, host_of(target), kind, name,
             _scrub(capability)[:200], _path_only(endpoint), outcome,
             int(findings), int(confirmed),
             json.dumps(detail or {}, default=str)[:2000]))
        self._conn.commit()

    def record_grant(self, *, capability: str, source: str,
                     target: str = "", hunt_id: str | None = None,
                     verified: bool = False,
                     detail: dict | None = None) -> None:
        """Record a capability grant. Only ``verified=True`` (a confirmed
        outcome) may start an unlocked chain; unverified rows are kept
        for audit and ignored by the chain computation."""
        self._conn.execute(
            "INSERT INTO grants (ts, hunt_id, host, capability, source,"
            " verified, detail) VALUES (?,?,?,?,?,?,?)"
            " ON CONFLICT(host, capability, source, verified)"
            " DO UPDATE SET ts=excluded.ts, hunt_id=excluded.hunt_id",
            (time.time(), hunt_id, host_of(target),
             _scrub(capability)[:120], _scrub(source)[:120],
             1 if verified else 0,
             json.dumps(detail or {}, default=str)[:2000]))
        self._conn.commit()

    def record_trace(self, *, worker: str, kind: str, text: str,
                     target: str = "", hunt_id: str | None = None,
                     endpoint: str = "") -> None:
        self._conn.execute(
            "INSERT INTO trace_events (ts, hunt_id, host, worker, kind,"
            " endpoint, text) VALUES (?,?,?,?,?,?,?)",
            (time.time(), hunt_id, host_of(target), _scrub(worker)[:120],
             kind, _path_only(endpoint), _scrub(text)[:1000]))
        self._conn.commit()

    def record_intercept(self, *, command: str, action: str,
                         rule_id: str = "", reason: str = "",
                         target: str = "",
                         hunt_id: str | None = None) -> None:
        self._conn.execute(
            "INSERT INTO intercept_decisions (ts, hunt_id, host, command,"
            " action, rule_id, reason) VALUES (?,?,?,?,?,?,?)",
            (time.time(), hunt_id, host_of(target),
             _scrub(redact_url(command))[:500], action,
             _scrub(rule_id)[:120], _scrub(reason)[:300]))
        self._conn.commit()

    # -------------------------------------------------------------- reads

    def capabilities(self, target: str | None = None) -> dict:
        """Aggregated ledger: per kind+name runs/endpoints/outcomes."""
        host = host_of(target) if target else ""
        where = "WHERE host=?" if host else ""
        params = (host,) if host else ()
        rows = self._conn.execute(
            f"SELECT kind, name, capability, COUNT(*) AS events,"
            f" COUNT(DISTINCT endpoint) AS endpoints,"
            f" SUM(findings) AS findings, SUM(confirmed) AS confirmed,"
            f" MAX(ts) AS last_ts FROM capability_events {where}"
            f" GROUP BY kind, name ORDER BY kind, name", params).fetchall()
        outcomes = {}
        for r in self._conn.execute(
                f"SELECT kind, name, outcome, COUNT(*) AS n"
                f" FROM capability_events {where}"
                f" GROUP BY kind, name, outcome", params).fetchall():
            outcomes.setdefault((r["kind"], r["name"]), {})[r["outcome"]] = r["n"]
        entries = []
        for r in rows:
            entries.append({
                "kind": r["kind"], "name": r["name"],
                "capability": r["capability"], "events": r["events"],
                "endpoints": r["endpoints"],
                "findings": int(r["findings"] or 0),
                "confirmed": int(r["confirmed"] or 0),
                "outcomes": outcomes.get((r["kind"], r["name"]), {}),
                "last_ts": r["last_ts"],
            })
        grants = [dict(r) for r in self._conn.execute(
            f"SELECT capability, source, verified, host, MAX(ts) AS ts"
            f" FROM grants {'WHERE host=?' if host else ''}"
            f" GROUP BY capability, source, verified, host"
            f" ORDER BY verified DESC, capability", params).fetchall()]
        return {"host": host or None, "entries": entries,
                "grants": grants,
                "modules": sum(1 for e in entries if e["kind"] == "module"),
                "skills": sum(1 for e in entries if e["kind"] == "skill")}

    def tested_cells(self, target: str) -> set:
        """(endpoint_path, module) pairs already exercised on this host —
        the cross-hunt consult before repeating a probe."""
        host = host_of(target)
        return {(r["endpoint"], r["name"]) for r in self._conn.execute(
            "SELECT DISTINCT endpoint, name FROM capability_events"
            " WHERE host=? AND kind='module' AND endpoint != ''"
            " AND outcome IN ('tested','finding','confirmed')",
            (host,)).fetchall()}

    def search_traces(self, query: str, limit: int = 50) -> list[dict]:
        like = f"%{query}%"
        rows = self._conn.execute(
            "SELECT ts, hunt_id, host, worker, kind, endpoint, text"
            " FROM trace_events WHERE text LIKE ? OR worker LIKE ?"
            " OR endpoint LIKE ? OR host LIKE ?"
            " ORDER BY ts DESC LIMIT ?",
            (like, like, like, like, int(limit))).fetchall()
        return [{**dict(r), "source": "trace"} for r in rows]

    def intercept_decisions(self, limit: int = 20) -> list[dict]:
        return [dict(r) for r in self._conn.execute(
            "SELECT ts, host, command, action, rule_id, reason"
            " FROM intercept_decisions ORDER BY ts DESC LIMIT ?",
            (int(limit),)).fetchall()]


# --------------------------------------------------------------------------- #
# Unlocked chains: BFS over skill requires/grants from verified grants
# --------------------------------------------------------------------------- #

def unlocked_chains(grants: list[dict], skills) -> list[dict]:
    """Shortest skill sequences unlocked by *verified* grants.

    ``grants`` are ledger grant rows; only ``verified`` ones seed the
    search. ``skills`` are Skill objects (or dicts) declaring
    ``requires``/``grants`` capability names. A skill becomes reachable
    when every capability it requires is held (verified grant or granted
    by an earlier skill in the chain); reaching it adds its grants.
    Returns one shortest chain per newly reachable skill:
    ``{skill, via: [skill names in order], grants: [...]}``.
    """
    held = {g["capability"] for g in grants or [] if g.get("verified")}
    if not held:
        return []
    specs = []
    for s in skills or []:
        if isinstance(s, dict):
            name, req, gr = s.get("name"), s.get("requires") or [], \
                s.get("grants") or []
        else:
            name = getattr(s, "name", "")
            req = getattr(s, "requires", []) or []
            gr = getattr(s, "grants", []) or []
        if name:
            specs.append((name, set(req), list(gr)))
    chains: list[dict] = []
    reached: dict[str, list[str]] = {}
    # BFS by chain length: repeatedly admit skills whose requires are met.
    frontier = True
    while frontier:
        frontier = False
        for name, req, gr in sorted(specs):
            if name in reached or not req or not req <= held:
                continue
            # The chain that unlocked it: shortest reached skill granting
            # one of its requirements, else the verified grant itself.
            via: list[str] = []
            for prev, _r, prev_grants in specs:
                if prev in reached and set(prev_grants) & req:
                    cand = reached[prev] + [prev]
                    if not via or len(cand) < len(via):
                        via = cand
            reached[name] = via
            chains.append({"skill": name, "via": via, "grants": gr,
                           "requires": sorted(req)})
            held.update(gr)
            frontier = True
    return chains


# --------------------------------------------------------------------------- #
# Unified trace search across ledger + dual graph + knowledge store
# --------------------------------------------------------------------------- #

def search_all_traces(query: str, *, ledger_db=None, graph_db=None,
                      knowledge_db=None, limit: int = 50) -> list[dict]:
    """Search past hunt traces/facts/findings across all three memories.

    Each hit is source-tagged (``trace`` / ``graph`` / ``knowledge``).
    Missing/unreadable stores degrade to no hits from that source —
    search must never crash the chat or CLI.
    """
    query = (query or "").strip()
    if not query:
        return []
    hits: list[dict] = []
    try:
        led = CapabilityLedger(ledger_db)
        try:
            hits.extend(led.search_traces(query, limit=limit))
        finally:
            led.close()
    except Exception:
        pass
    try:
        from .graph import DualGraph
        graph = DualGraph(graph_db)
        try:
            hits.extend(graph.search_exploration(query, limit=limit))
        finally:
            graph.close()
    except Exception:
        pass
    try:
        from .knowledge import KnowledgeStore
        store = KnowledgeStore(db_path=knowledge_db)
        try:
            for r in store.recall_findings(query=query, limit=limit):
                hits.append({
                    "source": "knowledge", "kind": "finding",
                    "worker": r.get("technique") or "",
                    "host": host_of(r.get("target")),
                    "endpoint": _path_only(r.get("endpoint")),
                    "text": _scrub(
                        f"{r.get('title')} [{r.get('severity')}/"
                        f"{r.get('confidence')}] on {r.get('endpoint')}"),
                    "ts": r.get("created_at") or 0,
                    "hunt_id": None,
                })
        finally:
            store.close()
    except Exception:
        pass
    hits.sort(key=lambda h: -(h.get("ts") or 0))
    return hits[:limit]


def render_capabilities(cap: dict, chains: list[dict] | None = None) -> str:
    lines = [f"capability ledger"
             + (f" for {cap['host']}" if cap.get("host") else "")
             + f": {cap.get('modules', 0)} module(s), "
               f"{cap.get('skills', 0)} skill(s) exercised"]
    for e in cap.get("entries") or []:
        outcomes = ", ".join(f"{k}×{v}" for k, v in
                             sorted(e["outcomes"].items()))
        lines.append(
            f"- [{e['kind']}] {e['name']}"
            + (f" ({e['capability']})" if e["capability"] else "")
            + f" — {e['events']} event(s), {e['endpoints']} endpoint(s), "
              f"{e['findings']} finding(s), {e['confirmed']} confirmed"
            + (f"; {outcomes}" if outcomes else ""))
    grants = cap.get("grants") or []
    if grants:
        lines.append("grants:")
        for g in grants:
            state = "verified" if g["verified"] else \
                "UNVERIFIED — starts no chain"
            lines.append(f"- {g['capability']} via {g['source']} ({state})")
    for c in chains or []:
        via = " → ".join(c["via"] + [c["skill"]]) if c["via"] else c["skill"]
        lines.append(f"unlocked chain: {via} "
                     f"(grants {', '.join(c['grants']) or '—'})")
    if not cap.get("entries"):
        lines.append("(empty — run a hunt first; every module/skill "
                     "outcome lands here)")
    return "\n".join(lines)


def render_traces(hits: list[dict], query: str) -> str:
    if not hits:
        return (f"no prior traces match {query!r} "
                f"(searched trace ledger + dual graph + knowledge store)")
    lines = [f"{len(hits)} prior trace hit(s) for {query!r}:"]
    for h in hits:
        lines.append(
            f"- [{h.get('source')}/{h.get('kind')}] "
            f"{h.get('worker') or '—'}"
            + (f" {h['endpoint']}" if h.get("endpoint") else "")
            + (f" @{h['host']}" if h.get("host") else "")
            + f": {h.get('text', '')[:200]}")
    return "\n".join(lines)
