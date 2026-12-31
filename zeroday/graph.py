"""Dual graph — asset graph + exploration graph in one SQLite file.

Phase 4 of the Beat-ARTEX roadmap, enriched (scorecard #14) to close
the dual-graph richness gap. The hunt's memory used to be a flat
knowledge store; this is the queryable structure underneath it:

* **Asset graph** — ``host`` / ``service`` / ``endpoint`` / ``param`` /
  ``identity`` nodes, deduped by primary key in the database, never by
  an LLM. Endpoint keys are method+path (query values never persist,
  so secret-shaped params cannot leak). Identity nodes carry a name
  and role only — never credential material.
* **Exploration graph** — ``goal`` / ``intent`` / ``fact`` / ``finding``
  / ``coverage`` records, each anchored to an asset node, timestamped,
  and tied to a hunt id. Findings dedupe by stable ID; coverage cells
  dedupe by (endpoint, module, actor).
* **Typed relations** — one ``relations`` table for every edge kind:
  asset↔asset (``hosts``/``serves``/``has_param``/``links_to``/…),
  exploration→asset (``anchored_to``/``targets``/``covers``),
  finding→endpoint/param/identity (``found_on``/``found_in_param``/
  ``observed_as``), intent→finding (``produced``), fact→claim
  (``supports``/``refutes``) and chain composition (``chained_from``/
  ``chain_link``). The legacy ``asset_edges`` table is still written
  for backward compatibility.
* **CHECK-constrained state machines** — per-kind status vocabularies
  are CHECK constraints and legal transitions are enforced by SQLite
  triggers (so raw SQL cannot bypass them either), mirrored by Python
  validation that raises ``ValueError`` with a readable message.
* **Stable content-hash anchors** — every asset and exploration record
  carries an ``anchor_hash`` (sha256 over its canonical identity
  content), stable across databases, restarts and title edits when a
  dedupe key is present. Exploration refs look like
  ``exp:finding:<anchor_hash>``.
* **Coverage** — computed, not asserted: tested (endpoint × module)
  cells over the full endpoint × registered-module grid for a target,
  plus a surface × risk × actor matrix and a frontier query (untested
  cells + unresolved intents). Coverage drives dispatch
  (untested-surface-first, deterministic tie-breaks) and ``--resume``
  (already-covered endpoint+module pairs are skipped).
* **Export** — JSON nodes/edges+summary and Graphviz DOT (see
  ``zeroday.graph_export``), with per-endpoint coverage shading.

Schema v2 migrates v1 databases in place, transactionally: tables are
rebuilt with the CHECK constraints, unknown legacy statuses are
normalized to the nearest legal state (never silently upgraded to a
stronger claim), anchor hashes are backfilled, and relations are
backfilled from legacy edges/anchors. Reopening a migrated database
is a no-op.

Storage is stdlib ``sqlite3`` at ``~/.zeroday/graph.db`` (override with
``ZERODAY_GRAPH_DB``, ``--graph-db``, or the constructor — tests always
use a temp path). ``ZERODAY_GRAPH=off`` disables graph writes entirely.
Everything stored is redacted first: credential-shaped keys/values,
URL userinfo/query secrets, and evidence bodies never enter the graph.
Graph failures never fail a hunt — callers wrap writes best-effort.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
import uuid
from collections import deque
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .findings import REDACTED, redact_text, redact_url

ASSET_KINDS = ("host", "service", "endpoint", "param", "identity")
EXPLORATION_KINDS = ("goal", "intent", "fact", "finding", "coverage")

SCHEMA_VERSION = 2

# Typed relation vocabulary. Every row in ``relations`` is one of these;
# the CHECK constraint is generated from this tuple (single source).
RELATION_TYPES = (
    # asset <-> asset
    "hosts", "serves", "has_param", "links_to", "redirects_to",
    "depends_on", "authenticates_to",
    # exploration -> asset
    "anchored_to", "targets", "covers",
    # finding -> asset
    "found_on", "found_in_param", "observed_as",
    # exploration -> exploration
    "produced", "supports", "refutes", "chained_from", "chain_link",
    "derived_from", "supersedes",
)

# Which (src_kind, dst_kind) pairs each relation allows, when both ends
# resolve to known nodes. ``*`` matches any kind; exploration kinds are
# spelled out. Dangling refs (forward references by anchor, legacy
# edges to not-yet-recorded assets) are allowed and unchecked.
_REL_ENDPOINTS = {
    "hosts": ({"host"}, {"service", "endpoint", "identity"}),
    "serves": ({"service"}, {"endpoint"}),
    "has_param": ({"endpoint"}, {"param"}),
    "links_to": ({"endpoint", "service", "host"},
                 {"endpoint", "service", "host"}),
    "redirects_to": ({"endpoint", "service"}, {"endpoint", "service"}),
    "depends_on": ({"*"}, {"*"}),
    "authenticates_to": ({"identity"}, {"host", "service", "endpoint"}),
    "anchored_to": (set(EXPLORATION_KINDS), set(ASSET_KINDS)),
    "targets": ({"intent", "goal"}, set(ASSET_KINDS)),
    "covers": ({"coverage"}, {"endpoint"}),
    "found_on": ({"finding"}, {"endpoint"}),
    "found_in_param": ({"finding"}, {"param"}),
    "observed_as": ({"finding", "coverage", "fact", "intent"},
                    {"identity"}),
    "produced": ({"intent", "goal"}, {"finding", "fact", "coverage"}),
    "supports": ({"fact"}, {"finding", "intent", "fact", "goal"}),
    "refutes": ({"fact"}, {"finding", "intent", "fact", "goal"}),
    "chained_from": ({"finding"}, {"finding"}),
    "chain_link": ({"finding"}, {"finding"}),
    "derived_from": (set(EXPLORATION_KINDS), set(EXPLORATION_KINDS)),
    "supersedes": (set(EXPLORATION_KINDS), set(EXPLORATION_KINDS)),
}

# ---------------------------------------------------------------------------
# State machines. STATUS_VOCAB is the CHECK-constraint vocabulary;
# TRANSITIONS is enforced by SQLite triggers + Python validation.
# Same-status rewrites are always allowed (idempotent re-recording).
# ---------------------------------------------------------------------------

STATUS_VOCAB = {
    "goal": ("", "open", "completed", "failed", "abandoned"),
    "intent": ("", "open", "running", "blocked", "done", "stalled",
               "failed", "abandoned"),
    "fact": ("", "observed", "confirmed", "refuted", "superseded",
             "fixed", "regressed", "changed", "error"),
    "finding": ("", "lead", "suspected", "confirmed", "hardening",
                "fixed", "regressed", "refuted", "false_positive",
                "accepted_risk"),
    "coverage": ("", "untested", "tested", "stalled", "blocked",
                 "skipped"),
}
HUNT_STATUSES = ("open", "completed", "failed", "abandoned")
COVERAGE_CELL_STATUSES = ("untested", "tested", "stalled", "blocked",
                          "skipped")
MODULE_RUN_STATUSES = ("running", "done", "stalled", "failed", "skipped")

TRANSITIONS = {
    "goal": {
        "": {"open", "completed", "failed", "abandoned"},
        "open": {"completed", "failed", "abandoned"},
        "completed": {"open"},          # restart same hunt id
        "failed": {"open"},
        "abandoned": {"open"},
    },
    "intent": {
        "": {"open", "running", "done", "stalled", "blocked",
             "failed", "abandoned"},
        "open": {"running", "blocked", "done", "stalled", "failed",
                 "abandoned"},
        "running": {"blocked", "done", "stalled", "failed", "abandoned"},
        "blocked": {"open", "running", "failed", "abandoned"},
        "stalled": {"open", "running", "blocked", "done", "failed",
                    "abandoned"},
        "done": {"open"},               # reopened by a later wave
        "failed": {"open"},
        "abandoned": {"open"},
    },
    "fact": {
        "": {"observed", "confirmed", "refuted", "superseded", "fixed",
             "regressed", "changed", "error"},
        "observed": {"confirmed", "refuted", "superseded", "fixed",
                     "regressed", "changed", "error"},
        "confirmed": {"refuted", "superseded", "fixed", "regressed",
                      "changed", "error"},
        "changed": {"observed", "confirmed", "refuted", "superseded",
                    "fixed", "regressed", "error"},
        "error": {"observed", "confirmed", "refuted", "superseded",
                  "fixed", "regressed", "changed"},
        "fixed": {"regressed", "superseded"},
        "regressed": {"fixed", "confirmed", "superseded"},
        "refuted": {"observed"},        # reopened on new evidence
        "superseded": {"observed"},
    },
    "finding": {
        "": {"lead", "suspected", "confirmed", "hardening", "refuted",
             "false_positive", "accepted_risk"},
        "lead": {"suspected", "confirmed", "hardening", "refuted",
                 "false_positive", "accepted_risk"},
        "suspected": {"lead", "confirmed", "hardening", "refuted",
                      "false_positive", "accepted_risk"},
        "hardening": {"lead", "suspected", "confirmed", "refuted",
                      "accepted_risk"},
        # lead/suspected: gate reclassification / ingest downgrade of a
        # previously confirmed record is a real event, not corruption.
        "confirmed": {"fixed", "regressed", "refuted",
                      "false_positive", "accepted_risk", "lead",
                      "suspected"},
        "fixed": {"regressed"},
        "regressed": {"fixed", "confirmed", "refuted",
                      "false_positive", "accepted_risk"},
        "refuted": {"lead"},
        "false_positive": {"lead"},
        "accepted_risk": {"lead", "confirmed"},
    },
    "coverage": {
        "": {"untested", "tested", "stalled", "blocked", "skipped"},
        "untested": {"tested", "stalled", "blocked", "skipped"},
        "tested": {"stalled", "blocked", "skipped", "untested"},
        "stalled": {"untested", "tested", "blocked", "skipped"},
        "blocked": {"untested", "tested", "stalled", "skipped"},
        "skipped": {"untested", "tested", "stalled", "blocked"},
    },
}
HUNT_TRANSITIONS = {
    "open": {"completed", "failed", "abandoned"},
    "completed": {"open"},
    "failed": {"open"},
    "abandoned": {"open"},
}
COVERAGE_CELL_TRANSITIONS = {
    "untested": {"tested", "stalled", "blocked", "skipped"},
    "tested": {"stalled", "blocked", "skipped", "untested"},
    "stalled": {"untested", "tested", "blocked", "skipped"},
    "blocked": {"untested", "tested", "stalled", "skipped"},
    "skipped": {"untested", "tested", "stalled", "blocked"},
}
MODULE_RUN_TRANSITIONS = {
    "running": {"done", "stalled", "failed", "skipped"},
    "done": {"running", "stalled"},
    "stalled": {"running", "done", "failed", "skipped"},
    "failed": {"running", "done", "stalled"},
    "skipped": {"running", "done", "stalled"},
}

# Legacy (v1 / free-text) statuses -> nearest legal v2 state. Migration
# and the Python API normalize through this map instead of crashing a
# hunt; anything unrecognized becomes "" (exploration) or the weakest
# state for ledger tables, never a stronger claim than was recorded.
_LEGACY_STATUS = {
    "pending": "open", "queued": "open", "in_progress": "running",
    "in-progress": "running", "active": "running",
    "complete": "completed", "succeeded": "completed",
    "success": "completed", "finished": "completed",
    "cancelled": "abandoned", "canceled": "abandoned",
    "error": "failed", "timeout": "stalled", "timed_out": "stalled",
    "seen": "observed", "verified": "confirmed",
    "disproven": "refuted", "invalid": "false_positive",
    "fp": "false_positive", "wontfix": "accepted_risk",
    "still-vulnerable": "regressed", "still_vulnerable": "regressed",
    "patched": "fixed", "resolved": "fixed",
    "pass": "tested", "passed": "tested", "done": "tested",
    "untested": "untested", "not_tested": "untested",
}
# Per-kind overrides where the generic map would land outside the vocab.
_LEGACY_STATUS_BY_KIND = {
    "intent": {"completed": "done", "complete": "done",
               "succeeded": "done", "success": "done",
               "finished": "done", "resolved": "done",
               "error": "failed"},
    "goal": {"done": "completed", "resolved": "completed"},
    "finding": {"open": "lead", "observed": "lead", "new": "lead",
                "done": "lead", "error": "lead"},
    "fact": {"done": "observed", "open": "observed", "lead": "observed",
             "suspected": "observed", "hardening": "observed",
             "false_positive": "refuted", "accepted_risk": "observed"},
    "coverage": {"done": "tested", "completed": "tested",
                 "open": "untested", "pending": "untested",
                 "failed": "stalled", "error": "stalled"},
}


def normalize_status(kind: str, status) -> str:
    """Map a status to ``kind``'s vocabulary ('' if unrecognized)."""
    raw = str(status or "").strip().lower()
    vocab = STATUS_VOCAB.get(kind, ())
    if raw in vocab:
        return raw
    mapped = _LEGACY_STATUS_BY_KIND.get(kind, {}).get(raw) \
        or _LEGACY_STATUS.get(raw, "")
    return mapped if mapped in vocab else ""


def _check_status(kind: str, status) -> str:
    """Strict validation for new writes: exact vocabulary or a known
    legacy alias; anything else is rejected, not silently stored."""
    raw = str(status or "").strip().lower()
    if raw in STATUS_VOCAB[kind]:
        return raw
    mapped = normalize_status(kind, raw)
    if mapped:
        return mapped
    raise ValueError(
        f"invalid {kind} status {status!r}; expected one of "
        f"{', '.join(s for s in STATUS_VOCAB[kind] if s)}")


def _check_transition(kind: str, old: str, new: str) -> None:
    if not old or old == new:
        return
    allowed = TRANSITIONS.get(kind, {}).get(old, set())
    if new not in allowed:
        raise ValueError(
            f"illegal {kind} transition {old!r} -> {new!r}; allowed: "
            f"{', '.join(sorted(allowed)) or '(terminal)'}")


def content_anchor(kind: str, *parts) -> str:
    """Stable content-hash anchor: sha256 over the canonical JSON of
    ``(kind, *parts)``. Same identity content => same anchor in any
    database, across restarts; different content => different anchor.
    Callers pass identity fields only (never secrets/evidence)."""
    canonical = json.dumps([str(kind)] + [str(p) for p in parts],
                           ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8", "replace")) \
        .hexdigest()[:32]


def exploration_ref(kind: str, anchor_hash: str) -> str:
    return f"exp:{kind}:{anchor_hash}"

_SECRET_KEYS = {
    "password", "passwd", "pwd", "secret", "api_key", "apikey", "api-key",
    "access_token", "refresh_token", "auth_token", "token", "session",
    "sessionid", "session_id", "private_key", "client_secret",
    "authorization", "cookie", "set-cookie", "x-api-key",
}

def _in_list(values) -> str:
    return "(" + ", ".join("'" + str(v).replace("'", "''") + "'"
                            for v in values) + ")"


def _exploration_status_check() -> str:
    clauses = []
    for kind in EXPLORATION_KINDS:
        clauses.append(
            f"(kind = '{kind}' AND status IN {_in_list(STATUS_VOCAB[kind])})")
    return "CHECK (" + " OR ".join(clauses) + ")"


def _table_ddl(name: str) -> str:
    """CREATE TABLE for one v2 table under ``name`` (migration builds
    ``<table>_v2`` copies, then renames them into place)."""
    base = name[:-3] if name.endswith("_v2") else name
    ddl = {
        "hunts": f"""
CREATE TABLE {name} (
    id          TEXT PRIMARY KEY,
    target      TEXT NOT NULL,
    host        TEXT NOT NULL,
    goal        TEXT,
    status      TEXT NOT NULL DEFAULT 'open'
                CHECK (status IN {_in_list(HUNT_STATUSES)}),
    started_at  REAL NOT NULL,
    finished_at REAL
)""",
        "asset_nodes": f"""
CREATE TABLE {name} (
    id          TEXT PRIMARY KEY,   -- kind:key, dedupe is the PK
    kind        TEXT NOT NULL CHECK (kind IN {_in_list(ASSET_KINDS)}),
    key         TEXT NOT NULL,
    label       TEXT NOT NULL,
    host        TEXT NOT NULL DEFAULT '',
    attrs       TEXT NOT NULL DEFAULT '{{}}',
    anchor_hash TEXT NOT NULL DEFAULT '',
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL
)""",
        "asset_edges": f"""
CREATE TABLE {name} (
    src         TEXT NOT NULL,
    dst         TEXT NOT NULL,
    kind        TEXT NOT NULL,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    PRIMARY KEY (src, dst, kind)
)""",
        "exploration": f"""
CREATE TABLE {name} (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    hunt_id     TEXT,
    kind        TEXT NOT NULL CHECK (kind IN {_in_list(EXPLORATION_KINDS)}),
    anchor      TEXT,               -- asset node id
    title       TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '{{}}',
    status      TEXT NOT NULL DEFAULT '',
    dedupe_key  TEXT UNIQUE,
    anchor_hash TEXT NOT NULL DEFAULT '',
    actor       TEXT NOT NULL DEFAULT '',   -- identity/actor name, never a secret
    risk        TEXT NOT NULL DEFAULT '',   -- module / risk class
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL,
    {_exploration_status_check()}
)""",
        "coverage_cells": f"""
CREATE TABLE {name} (
    endpoint_id TEXT NOT NULL,      -- asset node id
    endpoint    TEXT NOT NULL,      -- normalized path
    module      TEXT NOT NULL,
    host        TEXT NOT NULL DEFAULT '',
    hunt_id     TEXT,
    status      TEXT NOT NULL DEFAULT 'tested'
                CHECK (status IN {_in_list(COVERAGE_CELL_STATUSES)}),
    findings    INTEGER NOT NULL DEFAULT 0,
    attempts    INTEGER NOT NULL DEFAULT 0,
    actor       TEXT NOT NULL DEFAULT 'anon',
    risk        TEXT NOT NULL DEFAULT '',
    first_tested REAL NOT NULL,
    last_tested  REAL NOT NULL,
    PRIMARY KEY (endpoint_id, module, actor)
)""",
        "module_runs": f"""
CREATE TABLE {name} (
    host        TEXT NOT NULL,
    module      TEXT NOT NULL,
    label       TEXT NOT NULL DEFAULT 'attack',
    surface     TEXT NOT NULL DEFAULT '[]',
    authenticated INTEGER NOT NULL DEFAULT 0,
    status      TEXT NOT NULL DEFAULT 'done'
                CHECK (status IN {_in_list(MODULE_RUN_STATUSES)}),
    findings    INTEGER NOT NULL DEFAULT 0,
    hunt_id     TEXT,
    updated_at  REAL NOT NULL,
    PRIMARY KEY (host, module, label, authenticated)
)""",
        "relations": f"""
CREATE TABLE {name} (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    src         TEXT NOT NULL,      -- asset id or exp:<kind>:<anchor_hash>
    dst         TEXT NOT NULL,
    rel         TEXT NOT NULL CHECK (rel IN {_in_list(RELATION_TYPES)}),
    src_kind    TEXT NOT NULL DEFAULT '',
    dst_kind    TEXT NOT NULL DEFAULT '',
    hunt_id     TEXT,
    attrs       TEXT NOT NULL DEFAULT '{{}}',
    weight      REAL NOT NULL DEFAULT 1.0,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    UNIQUE (src, dst, rel)
)""",
        "graph_meta": f"""
CREATE TABLE {name} (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL
)""",
    }
    return ddl[base]


_TABLES = ("hunts", "asset_nodes", "asset_edges", "exploration",
           "coverage_cells", "module_runs", "relations", "graph_meta")

_INDEXES = """
CREATE INDEX IF NOT EXISTS idx_nodes_host_kind ON asset_nodes(host, kind);
CREATE INDEX IF NOT EXISTS idx_nodes_anchor ON asset_nodes(anchor_hash);
CREATE INDEX IF NOT EXISTS idx_edges_src ON asset_edges(src);
CREATE INDEX IF NOT EXISTS idx_explore_kind ON exploration(kind, hunt_id);
CREATE INDEX IF NOT EXISTS idx_explore_anchor ON exploration(anchor);
CREATE INDEX IF NOT EXISTS idx_explore_hash ON exploration(anchor_hash);
CREATE INDEX IF NOT EXISTS idx_explore_status ON exploration(kind, status);
CREATE INDEX IF NOT EXISTS idx_coverage_host ON coverage_cells(host, module);
CREATE INDEX IF NOT EXISTS idx_coverage_actor ON coverage_cells(host, actor, risk);
CREATE INDEX IF NOT EXISTS idx_relations_src ON relations(src, rel);
CREATE INDEX IF NOT EXISTS idx_relations_dst ON relations(dst, rel);
CREATE INDEX IF NOT EXISTS idx_relations_rel ON relations(rel);
"""

_VIEWS = """
CREATE VIEW IF NOT EXISTS v_unresolved_intents AS
    SELECT * FROM exploration
    WHERE kind = 'intent'
      AND status IN ('', 'open', 'running', 'blocked', 'stalled');
CREATE VIEW IF NOT EXISTS v_coverage_frontier AS
    SELECT * FROM coverage_cells
    WHERE status IN ('untested', 'stalled', 'blocked');
CREATE VIEW IF NOT EXISTS v_finding_anchors AS
    SELECT e.id AS exploration_id, e.anchor_hash, e.title, e.status,
           e.actor, e.risk, e.anchor AS endpoint_node,
           r.rel, r.dst AS related_ref
    FROM exploration e
    LEFT JOIN relations r ON r.src = 'exp:finding:' || e.anchor_hash
    WHERE e.kind = 'finding';
"""


def _transition_trigger(name: str, table: str, transitions: dict,
                        kind: str | None = None) -> str:
    """BEFORE UPDATE trigger rejecting illegal status transitions, so
    the state machine holds even for raw SQL writers."""
    clauses = []
    for old, allowed in transitions.items():
        if allowed:
            clauses.append(
                f"(OLD.status = '{old}' AND NEW.status IN "
                f"{_in_list(sorted(allowed))})")
    kind_guard = f"NEW.kind = '{kind}' AND " if kind else ""
    return f"""
CREATE TRIGGER IF NOT EXISTS {name}
BEFORE UPDATE OF status ON {table}
WHEN {kind_guard}OLD.status <> NEW.status
     AND NOT ({' OR '.join(clauses) if clauses else '0'})
BEGIN
    SELECT RAISE(ABORT, 'illegal {kind or table} status transition');
END;"""


def _triggers_ddl() -> str:
    parts = [_transition_trigger(f"trg_explore_{kind}_transition",
                                 "exploration", TRANSITIONS[kind], kind)
             for kind in EXPLORATION_KINDS]
    parts.append(_transition_trigger("trg_hunts_transition", "hunts",
                                     HUNT_TRANSITIONS))
    parts.append(_transition_trigger("trg_coverage_transition",
                                     "coverage_cells",
                                     COVERAGE_CELL_TRANSITIONS))
    parts.append(_transition_trigger("trg_module_runs_transition",
                                     "module_runs",
                                     MODULE_RUN_TRANSITIONS))
    parts.append("""
CREATE TRIGGER IF NOT EXISTS trg_explore_kind_immutable
BEFORE UPDATE OF kind ON exploration
WHEN OLD.kind <> NEW.kind
BEGIN
    SELECT RAISE(ABORT, 'exploration kind is immutable');
END;""")
    return "\n".join(parts)


# Back-compat name: the full v2 DDL for a fresh database.
SCHEMA = "\n".join(
    [_table_ddl(t).replace(f"CREATE TABLE {t}",
                           f"CREATE TABLE IF NOT EXISTS {t}", 1) + ";"
     for t in _TABLES]
    + [_INDEXES, _VIEWS, _triggers_ddl()])


def _exec_many(conn, script: str) -> None:
    """Execute a multi-statement DDL script statement-by-statement
    (executescript would implicitly commit a migration transaction)."""
    buf = ""
    for line in script.splitlines(True):
        buf += line
        if sqlite3.complete_statement(buf):
            if buf.strip().strip(";"):
                conn.execute(buf)
            buf = ""
    if buf.strip():
        conn.execute(buf)


def _columns(conn, table: str) -> set:
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}


def _rows(conn, table: str) -> list[dict]:
    if not _columns(conn, table):
        return []
    cur = conn.execute(f"SELECT * FROM {table}")
    names = [d[0] for d in cur.description]
    return [dict(zip(names, row)) for row in cur.fetchall()]


def _exploration_anchor(kind, dedupe_key, title, anchor, hunt_id) -> str:
    if dedupe_key:
        return content_anchor(kind, "dedupe", dedupe_key)
    return content_anchor(kind, title or "", anchor or "", hunt_id or "")


def _backfill_relations(conn) -> int:
    """Relations from legacy asset_edges + exploration anchors/details.
    Idempotent (INSERT OR IGNORE on the UNIQUE triple)."""
    now = time.time()
    made = 0

    def add(src, dst, rel, hunt_id=None, first=None, last=None):
        nonlocal made
        if not src or not dst or rel not in RELATION_TYPES:
            return
        cur = conn.execute(
            "INSERT OR IGNORE INTO relations (src, dst, rel, src_kind, "
            "dst_kind, hunt_id, attrs, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (src, dst, rel, _ref_kind(src), _ref_kind(dst), hunt_id,
             '{"backfilled": true}', first or now, last or now))
        made += cur.rowcount or 0

    for e in _rows(conn, "asset_edges"):
        add(e["src"], e["dst"], e["kind"],
            first=e.get("first_seen"), last=e.get("last_seen"))
    intents = {}
    findings = []
    for r in _rows(conn, "exploration"):
        ref = exploration_ref(r["kind"], r["anchor_hash"]) \
            if r.get("anchor_hash") else None
        if not ref:
            continue
        if r["kind"] == "intent" and r.get("dedupe_key"):
            intents[r["dedupe_key"]] = ref
        if r["kind"] == "finding":
            findings.append((r, ref))
        anchor = r.get("anchor")
        if anchor:
            add(ref, anchor, "anchored_to", r.get("hunt_id"),
                r.get("created_at"), r.get("updated_at"))
            if r["kind"] == "coverage":
                add(ref, anchor, "covers", r.get("hunt_id"),
                    r.get("created_at"), r.get("updated_at"))
            if r["kind"] == "finding" and anchor.startswith("endpoint:"):
                add(ref, anchor, "found_on", r.get("hunt_id"),
                    r.get("created_at"), r.get("updated_at"))
    for r, ref in findings:
        try:
            detail = json.loads(r.get("detail") or "{}")
        except ValueError:
            detail = {}
        module = detail.get("module")
        if module and r.get("hunt_id"):
            intent_ref = intents.get(f"intent:{r['hunt_id']}:{module}")
            if intent_ref:
                add(intent_ref, ref, "produced", r.get("hunt_id"),
                    r.get("created_at"), r.get("updated_at"))
    return made


def _ref_kind(ref: str) -> str:
    """Kind of a node ref: asset id prefix, or exp:<kind>:<hash>."""
    ref = str(ref or "")
    if ref.startswith("exp:"):
        parts = ref.split(":", 2)
        return parts[1] if len(parts) > 1 else ""
    head = ref.split(":", 1)[0]
    return head if head in ASSET_KINDS else ""


def _migrate(conn) -> None:
    """Create v2 schema fresh, or rebuild a v1 database in place.

    Transactional: on any failure the original database is untouched
    (rollback) and the exception propagates — callers already treat
    graph open as best-effort, so a failed migration disables the
    graph rather than corrupting hunt memory.
    """
    existing = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if not existing & set(_TABLES):
        conn.executescript(SCHEMA)
        conn.execute("PRAGMA user_version = %d" % SCHEMA_VERSION)
        conn.execute(
            "INSERT OR REPLACE INTO graph_meta (key, value) "
            "VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
        conn.commit()
        return
    needs_rebuild = (
        version < SCHEMA_VERSION
        or "anchor_hash" not in _columns(conn, "asset_nodes")
        or "anchor_hash" not in _columns(conn, "exploration")
        or "actor" not in _columns(conn, "coverage_cells")
        or "relations" not in existing)
    if not needs_rebuild:
        _exec_many(conn, _INDEXES + _VIEWS + _triggers_ddl())
        conn.commit()
        return

    dropped = 0
    # Snapshot inside the write transaction: no concurrent writer can
    # slip rows in between the read and the rebuild.
    conn.execute("BEGIN IMMEDIATE")
    try:
        old = {t: _rows(conn, t) for t in _TABLES if t in existing}
        for view in ("v_unresolved_intents", "v_coverage_frontier",
                     "v_finding_anchors"):
            conn.execute(f"DROP VIEW IF EXISTS {view}")
        for t in _TABLES:
            conn.execute(f"DROP TABLE IF EXISTS {t}_v2")
            conn.execute(_table_ddl(f"{t}_v2"))
        for r in old.get("hunts", []):
            status = str(r.get("status") or "").lower()
            if status not in HUNT_STATUSES:
                mapped = _LEGACY_STATUS.get(status, "")
                status = mapped if mapped in HUNT_STATUSES else (
                    "completed" if r.get("finished_at") else "open")
            conn.execute(
                "INSERT OR IGNORE INTO hunts_v2 VALUES (?,?,?,?,?,?,?)",
                (r["id"], r.get("target") or "", r.get("host") or "",
                 r.get("goal"), status, r.get("started_at") or 0,
                 r.get("finished_at")))
        for r in old.get("asset_nodes", []):
            if r.get("kind") not in ASSET_KINDS:
                dropped += 1
                continue
            conn.execute(
                "INSERT OR IGNORE INTO asset_nodes_v2 VALUES "
                "(?,?,?,?,?,?,?,?,?)",
                (r["id"], r["kind"], r.get("key") or "",
                 r.get("label") or r.get("key") or "",
                 r.get("host") or "", r.get("attrs") or "{}",
                 r.get("anchor_hash")
                 or content_anchor(r["kind"], r.get("key") or ""),
                 r.get("first_seen") or 0, r.get("last_seen") or 0))
        for r in old.get("asset_edges", []):
            conn.execute(
                "INSERT OR IGNORE INTO asset_edges_v2 VALUES (?,?,?,?,?)",
                (r["src"], r["dst"], r["kind"],
                 r.get("first_seen") or 0, r.get("last_seen") or 0))
        for r in old.get("exploration", []):
            if r.get("kind") not in EXPLORATION_KINDS:
                dropped += 1
                continue
            try:
                detail = json.loads(r.get("detail") or "{}")
            except ValueError:
                detail = {}
            actor = r.get("actor") or detail.get("identity") \
                or detail.get("actor") or ""
            risk = r.get("risk") or detail.get("module") \
                or detail.get("category") or ""
            conn.execute(
                "INSERT OR IGNORE INTO exploration_v2 (id, hunt_id, kind,"
                " anchor, title, detail, status, dedupe_key, anchor_hash,"
                " actor, risk, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (r.get("id"), r.get("hunt_id"), r["kind"],
                 r.get("anchor"), r.get("title") or "",
                 r.get("detail") or "{}",
                 normalize_status(r["kind"], r.get("status")),
                 r.get("dedupe_key"),
                 r.get("anchor_hash") or _exploration_anchor(
                     r["kind"], r.get("dedupe_key"), r.get("title"),
                     r.get("anchor"), r.get("hunt_id")),
                 str(actor), str(risk),
                 r.get("created_at") or 0, r.get("updated_at") or 0))
        for r in old.get("coverage_cells", []):
            status = str(r.get("status") or "").lower()
            if status not in COVERAGE_CELL_STATUSES:
                status = {"done": "tested", "completed": "tested",
                          "pass": "tested", "passed": "tested",
                          "failed": "stalled", "error": "stalled",
                          "timeout": "stalled"}.get(status, "untested")
            conn.execute(
                "INSERT OR IGNORE INTO coverage_cells_v2 VALUES "
                "(?,?,?,?,?,?,?,?,?,?,?,?)",
                (r["endpoint_id"], r.get("endpoint") or "/",
                 r.get("module") or "", r.get("host") or "",
                 r.get("hunt_id"), status, r.get("findings") or 0,
                 r.get("attempts") or 0, r.get("actor") or "anon",
                 r.get("risk") or r.get("module") or "",
                 r.get("first_tested") or 0, r.get("last_tested") or 0))
        for r in old.get("module_runs", []):
            status = str(r.get("status") or "").lower()
            if status not in MODULE_RUN_STATUSES:
                status = {"tested": "done", "completed": "done",
                          "complete": "done", "error": "failed",
                          "timeout": "stalled"}.get(status, "stalled")
            conn.execute(
                "INSERT OR IGNORE INTO module_runs_v2 VALUES "
                "(?,?,?,?,?,?,?,?,?)",
                (r.get("host") or "", r.get("module") or "",
                 r.get("label") or "attack", r.get("surface") or "[]",
                 r.get("authenticated") or 0, status,
                 r.get("findings") or 0, r.get("hunt_id"),
                 r.get("updated_at") or 0))
        for r in old.get("relations", []):
            if r.get("rel") in RELATION_TYPES:
                conn.execute(
                    "INSERT OR IGNORE INTO relations_v2 (src, dst, rel,"
                    " src_kind, dst_kind, hunt_id, attrs, weight,"
                    " first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (r["src"], r["dst"], r["rel"], r.get("src_kind") or "",
                     r.get("dst_kind") or "", r.get("hunt_id"),
                     r.get("attrs") or "{}", r.get("weight") or 1.0,
                     r.get("first_seen") or 0, r.get("last_seen") or 0))
        for t in _TABLES:
            conn.execute(f"DROP TABLE IF EXISTS {t}")
            conn.execute(f"ALTER TABLE {t}_v2 RENAME TO {t}")
        _exec_many(conn, _INDEXES + _VIEWS + _triggers_ddl())
        _backfill_relations(conn)
        conn.execute("PRAGMA user_version = %d" % SCHEMA_VERSION)
        conn.execute(
            "INSERT OR REPLACE INTO graph_meta (key, value) "
            "VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
        conn.execute(
            "INSERT OR REPLACE INTO graph_meta (key, value) "
            "VALUES ('migrated_from', ?)", (str(version),))
        if dropped:
            conn.execute(
                "INSERT OR REPLACE INTO graph_meta (key, value) "
                "VALUES ('migrated_dropped_rows', ?)", (str(dropped),))
        conn.commit()
    except Exception:
        conn.rollback()
        raise




def graph_enabled() -> bool:
    return os.environ.get("ZERODAY_GRAPH", "on").lower() not in (
        "off", "0", "false", "no")


def default_graph_path() -> Path:
    env = os.environ.get("ZERODAY_GRAPH_DB")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".zeroday" / "graph.db"


def host_of(target: str | None) -> str:
    if not target:
        return ""
    raw = target if "://" in str(target) else "http://" + str(target)
    return (urlsplit(raw).hostname or "").lower()


def normalize_path(ref: str | None) -> str:
    """Endpoint identity: path only — query values (and any secrets in
    them) never become graph keys."""
    raw = str(ref or "").strip()
    if not raw:
        return "/"
    path = urlsplit(raw).path if "://" in raw else raw.split("?", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    return re.sub(r"/{2,}", "/", path) or "/"


_SECRET_TEXT_RE = re.compile(
    r"(?i)\b(session|sessionid|token|cookie|authorization|api[_-]?key|"
    r"password|passwd|secret|access[_-]?token|refresh[_-]?token)"
    r"(\s*[:=]\s*)[^\s\"',;]+")


def _scrub_text(text) -> str:
    out = redact_text(str(text or ""))
    return _SECRET_TEXT_RE.sub(r"\1\2" + REDACTED, out)


def _redact_obj(obj):
    if isinstance(obj, dict):
        return {str(k): (REDACTED if str(k).lower() in _SECRET_KEYS
                         else _redact_obj(v)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_redact_obj(v) for v in obj]
    if isinstance(obj, str):
        return _scrub_text(redact_url(obj)) if "://" in obj \
            else _scrub_text(obj)
    return obj


def _json(obj) -> str:
    try:
        return json.dumps(_redact_obj(obj or {}), default=str)[:8000]
    except (TypeError, ValueError):
        return "{}"


class DualGraph:
    """Asset + exploration graph over one SQLite file."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.path = Path(db_path).expanduser() if db_path \
            else default_graph_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout = 10000")
        _migrate(self._conn)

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

    # ------------------------------------------------------------- hunts

    def start_hunt(self, target: str, goal: str | None = None,
                   hunt_id: str | None = None) -> str:
        hunt_id = hunt_id or ("hunt-" + uuid.uuid4().hex[:12])
        now = time.time()
        self._conn.execute(
            "INSERT INTO hunts (id, target, host, goal, status, started_at) "
            "VALUES (?, ?, ?, ?, 'open', ?) "
            "ON CONFLICT(id) DO UPDATE SET target=excluded.target, "
            "host=excluded.host, goal=COALESCE(excluded.goal, hunts.goal), "
            "status='open', finished_at=NULL",
            (hunt_id, redact_url(target), host_of(target),
             _scrub_text(goal or "") or None, now))
        self._conn.commit()
        host_node = self.record_asset("host", host_of(target),
                                      host=host_of(target))
        self.record_exploration(
            "goal", goal or f"hunt {redact_url(target)}",
            anchor=host_node, hunt_id=hunt_id, status="open",
            dedupe_key=f"goal:{hunt_id}")
        return hunt_id

    def finish_hunt(self, hunt_id: str, status: str = "completed") -> None:
        raw = str(status or "").strip().lower()
        if raw not in HUNT_STATUSES:
            mapped = _LEGACY_STATUS.get(raw, "")
            if mapped not in HUNT_STATUSES:
                raise ValueError(
                    f"invalid hunt status {status!r}; expected one of "
                    f"{', '.join(HUNT_STATUSES)}")
            raw = mapped
        row = self._conn.execute(
            "SELECT status FROM hunts WHERE id=?", (hunt_id,)).fetchone()
        if row and row["status"] != raw \
                and raw not in HUNT_TRANSITIONS.get(row["status"], set()):
            raise ValueError(
                f"illegal hunt transition {row['status']!r} -> {raw!r}")
        self._conn.execute(
            "UPDATE hunts SET status=?, finished_at=? WHERE id=?",
            (raw, time.time() if raw != "open" else None, hunt_id))
        self._conn.execute(
            "UPDATE exploration SET status=?, updated_at=? "
            "WHERE dedupe_key=?", (raw, time.time(), f"goal:{hunt_id}"))
        self._conn.commit()

    # -------------------------------------------------------- asset graph

    def commit(self) -> None:
        self._conn.commit()

    def record_asset(self, kind: str, key: str, label: str | None = None,
                     host: str = "", attrs: dict | None = None,
                     commit: bool = True) -> str:
        if kind not in ASSET_KINDS:
            raise ValueError(f"unknown asset kind {kind!r}")
        key = _scrub_text(str(key or "").strip())
        node_id = f"{kind}:{key}"
        now = time.time()
        # Merge attrs; a surface-sourced endpoint never downgrades to
        # finding/coverage-sourced (coverage denominator = enumerated
        # surface, not finding anchors).
        merged = dict(attrs or {})
        row = self._conn.execute(
            "SELECT attrs FROM asset_nodes WHERE id=?", (node_id,)).fetchone()
        if row:
            try:
                existing = json.loads(row["attrs"] or "{}")
            except ValueError:
                existing = {}
            if existing.get("source") == "surface":
                merged["source"] = "surface"
            merged = {**existing, **merged}
        self._conn.execute(
            "INSERT INTO asset_nodes (id, kind, key, label, host, attrs, "
            "anchor_hash, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen, "
            "label=excluded.label, attrs=excluded.attrs, "
            "anchor_hash=excluded.anchor_hash",
            (node_id, kind, key, _scrub_text(label or key),
             (host or "").lower(), _json(merged),
             content_anchor(kind, key), now, now))
        if commit:
            self._conn.commit()
        return node_id

    # ---------------------------------------------------------- relations

    def _insert_relation(self, src: str, dst: str, rel: str, *,
                         hunt_id: str | None = None,
                         attrs: dict | None = None,
                         weight: float = 1.0) -> None:
        now = time.time()
        self._conn.execute(
            "INSERT INTO relations (src, dst, rel, src_kind, dst_kind, "
            "hunt_id, attrs, weight, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(src, dst, rel) DO UPDATE SET "
            "last_seen=excluded.last_seen, "
            "hunt_id=COALESCE(excluded.hunt_id, relations.hunt_id), "
            "attrs=CASE WHEN excluded.attrs='{}' THEN relations.attrs "
            "ELSE excluded.attrs END, weight=excluded.weight",
            (src, dst, rel, _ref_kind(src), _ref_kind(dst), hunt_id,
             _json(attrs), float(weight), now, now))

    def resolve_ref(self, ref) -> str:
        """Canonical node ref for an asset id, exploration id (int or
        ``exploration:<id>``), ``exp:<kind>:<anchor_hash>``, bare
        anchor hash, or dedupe key. Unknown refs pass through
        unchanged (forward references by anchor are legitimate)."""
        if isinstance(ref, int):
            row = self._conn.execute(
                "SELECT kind, anchor_hash FROM exploration WHERE id=?",
                (ref,)).fetchone()
            if row:
                return exploration_ref(row["kind"], row["anchor_hash"])
            return f"exploration:{ref}"
        raw = str(ref or "").strip()
        if raw.startswith("exploration:") and raw.split(":", 1)[1].isdigit():
            return self.resolve_ref(int(raw.split(":", 1)[1]))
        if raw.startswith("exp:") or _ref_kind(raw) in ASSET_KINDS:
            return raw
        row = self._conn.execute(
            "SELECT kind, anchor_hash FROM exploration "
            "WHERE anchor_hash=? OR dedupe_key=? ORDER BY id LIMIT 1",
            (raw, raw)).fetchone()
        if row:
            return exploration_ref(row["kind"], row["anchor_hash"])
        row = self._conn.execute(
            "SELECT id FROM asset_nodes WHERE anchor_hash=? LIMIT 1",
            (raw,)).fetchone()
        return row["id"] if row else raw

    def link(self, src, dst, rel: str, *, hunt_id: str | None = None,
             attrs: dict | None = None, weight: float = 1.0,
             commit: bool = True) -> dict:
        """Record a typed relation between two nodes.

        ``src``/``dst`` accept asset ids, exploration ids,
        ``exp:<kind>:<anchor_hash>`` refs, bare anchor hashes, or
        dedupe keys. Unknown relation types and type-incompatible
        endpoints (when both ends resolve to known kinds) are
        rejected with ``ValueError``.
        """
        if rel not in RELATION_TYPES:
            raise ValueError(
                f"unknown relation {rel!r}; expected one of "
                f"{', '.join(RELATION_TYPES)}")
        src_ref, dst_ref = self.resolve_ref(src), self.resolve_ref(dst)
        if src_ref == dst_ref and rel in (
                "supports", "refutes", "chained_from", "chain_link",
                "produced", "supersedes"):
            raise ValueError(f"{rel} cannot link a node to itself")
        src_kinds, dst_kinds = _REL_ENDPOINTS[rel]
        sk, dk = _ref_kind(src_ref), _ref_kind(dst_ref)
        if sk and "*" not in src_kinds and sk not in src_kinds:
            raise ValueError(
                f"{rel} source must be {'/'.join(sorted(src_kinds))}, "
                f"got {sk} ({src_ref})")
        if dk and "*" not in dst_kinds and dk not in dst_kinds:
            raise ValueError(
                f"{rel} target must be {'/'.join(sorted(dst_kinds))}, "
                f"got {dk} ({dst_ref})")
        self._insert_relation(src_ref, dst_ref, rel, hunt_id=hunt_id,
                              attrs=attrs, weight=weight)
        # Asset<->asset relations also land in the legacy table.
        if sk in ASSET_KINDS and dk in ASSET_KINDS:
            now = time.time()
            self._conn.execute(
                "INSERT INTO asset_edges (src, dst, kind, first_seen, "
                "last_seen) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(src, dst, kind) "
                "DO UPDATE SET last_seen=excluded.last_seen",
                (src_ref, dst_ref, rel, now, now))
        if commit:
            self._conn.commit()
        return {"src": src_ref, "dst": dst_ref, "rel": rel,
                "src_kind": sk, "dst_kind": dk, "hunt_id": hunt_id}

    # Alias matching the table name.
    record_relation = link

    def record_edge(self, src: str, dst: str, kind: str,
                    commit: bool = True) -> None:
        """Legacy asset-edge write; dual-writes a typed relation when
        ``kind`` is in the relation vocabulary."""
        now = time.time()
        self._conn.execute(
            "INSERT INTO asset_edges (src, dst, kind, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(src, dst, kind) "
            "DO UPDATE SET last_seen=excluded.last_seen",
            (src, dst, kind, now, now))
        if kind in RELATION_TYPES:
            self._insert_relation(src, dst, kind)
        if commit:
            self._conn.commit()

    def identity_node(self, target: str, name: str,
                      role: str = "user", commit: bool = True) -> str:
        """Identity asset node: name + role only, never credentials."""
        host = host_of(target)
        clean = _scrub_text(str(name or "anon").strip()) or "anon"
        return self.record_asset(
            "identity", f"{host} {clean}", label=clean, host=host,
            attrs={"name": clean,
                   "role": _scrub_text(str(role or "user"))},
            commit=commit)

    def param_node(self, target: str, ref: str, name: str,
                   method: str = "GET", commit: bool = True) -> str:
        host = host_of(target)
        path = normalize_path(ref)
        clean = _scrub_text(str(name or "").strip())
        return self.record_asset(
            "param", f"{host} {method.upper()} {path} ?{clean}",
            label=clean, host=host,
            attrs={"path": path, "param": clean}, commit=commit)

    def endpoint_node(self, target: str, ref: str,
                      method: str = "GET", source: str = "surface",
                      commit: bool = True) -> str:
        host = host_of(target)
        path = normalize_path(ref)
        key = f"{host} {method.upper()} {path}"
        return self.record_asset("endpoint", key,
                                 label=f"{method.upper()} {path}", host=host,
                                 attrs={"path": path,
                                        "method": method.upper(),
                                        "source": source},
                                 commit=commit)

    def record_surface(self, target: str, endpoints=None,
                       surface=None) -> list[str]:
        """Host→service→endpoint→param nodes+edges from recon/enumeration.

        ``endpoints``: paths or URLs. ``surface``: dicts with
        method/path/params. Returns endpoint node ids (deduped).
        """
        host = host_of(target)
        if not host:
            return []
        raw = target if "://" in str(target) else "http://" + str(target)
        parts = urlsplit(raw)
        service_key = f"{parts.scheme or 'http'}://{parts.netloc}"
        host_node = self.record_asset("host", host, host=host)
        service_node = self.record_asset("service", service_key,
                                         label=service_key, host=host)
        self.record_edge(host_node, service_node, "hosts")
        endpoint_ids: list[str] = []

        def add_endpoint(ref, method="GET", params=None):
            path = normalize_path(ref)
            node = self.endpoint_node(target, path, method)
            self.record_edge(service_node, node, "serves")
            names = list(params or [])
            if "://" in str(ref) or "?" in str(ref):
                query = urlsplit(str(ref)).query
                names += [k for k, _v in parse_qsl(query)]
            for name in dict.fromkeys(str(p) for p in names if str(p)):
                param_node = self.record_asset(
                    "param", f"{host} {method.upper()} {path} ?{name}",
                    label=name, host=host,
                    attrs={"path": path, "param": name})
                self.record_edge(node, param_node, "has_param")
            if node not in endpoint_ids:
                endpoint_ids.append(node)

        for ep in endpoints or []:
            if isinstance(ep, dict):
                add_endpoint(ep.get("path") or ep.get("url") or "/",
                             str(ep.get("method") or "GET"),
                             ep.get("params"))
            else:
                add_endpoint(str(ep))
        for item in surface or []:
            if isinstance(item, dict):
                add_endpoint(item.get("path") or item.get("url") or "/",
                             str(item.get("method") or "GET"),
                             item.get("params"))
        return endpoint_ids

    # --------------------------------------------------- exploration graph

    def record_exploration(self, kind: str, title: str, *,
                           anchor: str | None = None,
                           hunt_id: str | None = None,
                           detail: dict | None = None,
                           status: str = "",
                           dedupe_key: str | None = None,
                           actor: str = "",
                           risk: str = "",
                           commit: bool = True) -> int:
        """Insert/update an exploration record.

        Status is validated against the kind's state machine (legacy
        aliases normalized, unknown values rejected); updating an
        existing deduped record must follow a legal transition.
        The content-hash anchor is derived from the dedupe key when
        present (stable across title/status edits), else from
        kind+title+anchor+hunt (identical content therefore shares
        one anchor — content addressing). An ``anchored_to`` relation
        to the asset anchor is maintained automatically.
        """
        if kind not in EXPLORATION_KINDS:
            raise ValueError(f"unknown exploration kind {kind!r}")
        status = _check_status(kind, status)
        now = time.time()
        title = _scrub_text(str(title or ""))[:500]
        detail = dict(detail or {})
        actor = _scrub_text(str(actor or detail.get("identity")
                                or detail.get("actor") or ""))
        risk = _scrub_text(str(risk or detail.get("module")
                               or detail.get("category") or ""))
        anchor_hash = _exploration_anchor(kind, dedupe_key, title,
                                          anchor, hunt_id)
        existing = None
        if dedupe_key:
            existing = self._conn.execute(
                "SELECT id, kind, status, anchor_hash FROM exploration "
                "WHERE dedupe_key=?", (dedupe_key,)).fetchone()
        if existing:
            if existing["kind"] != kind:
                raise ValueError(
                    f"dedupe_key {dedupe_key!r} already used by a "
                    f"{existing['kind']} record")
            _check_transition(kind, existing["status"], status)
            # Anchor never moves once assigned (stability guarantee),
            # even if a legacy row's hash predates this derivation.
            anchor_hash = existing["anchor_hash"] or anchor_hash
            self._conn.execute(
                "UPDATE exploration SET "
                "hunt_id=COALESCE(?, hunt_id), "
                "anchor=COALESCE(?, anchor), title=?, detail=?, "
                "status=?, anchor_hash=?, "
                "actor=CASE WHEN ? <> '' THEN ? ELSE actor END, "
                "risk=CASE WHEN ? <> '' THEN ? ELSE risk END, "
                "updated_at=? WHERE id=?",
                (hunt_id, anchor, title, _json(detail), status,
                 anchor_hash, actor, actor, risk, risk, now,
                 existing["id"]))
            row_id = int(existing["id"])
        else:
            cur = self._conn.execute(
                "INSERT INTO exploration (hunt_id, kind, anchor, title, "
                "detail, status, dedupe_key, anchor_hash, actor, risk, "
                "created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (hunt_id, kind, anchor, title, _json(detail), status,
                 dedupe_key, anchor_hash, actor, risk, now, now))
            row_id = int(cur.lastrowid or 0)
        if anchor:
            self._insert_relation(exploration_ref(kind, anchor_hash),
                                  anchor, "anchored_to",
                                  hunt_id=hunt_id)
        if commit:
            self._conn.commit()
        return row_id

    def exploration_anchor(self, row_id: int) -> str:
        """``exp:<kind>:<anchor_hash>`` ref for an exploration row id."""
        row = self._conn.execute(
            "SELECT kind, anchor_hash FROM exploration WHERE id=?",
            (row_id,)).fetchone()
        return exploration_ref(row["kind"], row["anchor_hash"]) \
            if row else ""

    def set_status(self, ref, status: str, *, commit: bool = True) -> dict:
        """Transition an exploration record's status by ref/id/anchor,
        enforcing the kind's state machine."""
        canonical = self.resolve_ref(ref)
        if not canonical.startswith("exp:"):
            raise ValueError(f"not an exploration ref: {ref!r}")
        _exp, kind, anchor_hash = canonical.split(":", 2)
        row = self._conn.execute(
            "SELECT id, status FROM exploration WHERE kind=? "
            "AND anchor_hash=? ORDER BY id LIMIT 1",
            (kind, anchor_hash)).fetchone()
        if not row:
            raise ValueError(f"unknown exploration record {ref!r}")
        new = _check_status(kind, status)
        _check_transition(kind, row["status"], new)
        self._conn.execute(
            "UPDATE exploration SET status=?, updated_at=? WHERE id=?",
            (new, time.time(), row["id"]))
        if commit:
            self._conn.commit()
        return {"ref": canonical, "kind": kind, "id": int(row["id"]),
                "status": new, "previous_status": row["status"]}

    def record_fact(self, title: str, *, anchor=None, hunt_id=None,
                    detail=None, status="confirmed",
                    dedupe_key=None, supports=None, refutes=None,
                    actor: str = "", risk: str = "") -> int:
        """Record a fact; ``supports``/``refutes`` link it to the
        finding/intent/fact claim it bears on (ref, id, or anchor)."""
        row_id = self.record_exploration(
            "fact", title, anchor=anchor, hunt_id=hunt_id, detail=detail,
            status=status, dedupe_key=dedupe_key, actor=actor, risk=risk,
            commit=False)
        ref = self.exploration_anchor(row_id)
        for rel, target_ref in (("supports", supports),
                                ("refutes", refutes)):
            for one in ([target_ref] if isinstance(target_ref, (str, int))
                        else list(target_ref or [])):
                self.link(ref, one, rel, hunt_id=hunt_id, commit=False)
        self._conn.commit()
        return row_id

    def record_intent(self, title: str, *, anchor=None, hunt_id=None,
                      detail=None, status="open", dedupe_key=None,
                      actor: str = "", risk: str = "") -> int:
        row_id = self.record_exploration(
            "intent", title, anchor=anchor, hunt_id=hunt_id,
            detail=detail, status=status, dedupe_key=dedupe_key,
            actor=actor, risk=risk, commit=False)
        if anchor:
            self._insert_relation(self.exploration_anchor(row_id),
                                  anchor, "targets", hunt_id=hunt_id)
        self._conn.commit()
        return row_id

    def record_finding(self, finding, *, target: str = "",
                       hunt_id: str | None = None,
                       identity: str | None = None,
                       param: str | None = None,
                       intent=None,
                       module: str | None = None) -> int:
        """Anchor a finding to its endpoint node. Title/severity/
        classification/stable-id only — evidence bodies and credentials
        never enter the graph.

        Typed relations are maintained: ``found_on`` the endpoint,
        ``found_in_param`` for each query-param name on the finding
        URL (names only) or an explicit ``param``, ``observed_as``
        the ``identity`` (name only), and ``produced`` from the
        originating ``intent`` (ref/id/dedupe key) or, when ``module``
        is given, the matching ``intent:<hunt>:<module>`` record.
        ``chain:<stable_id>`` tags link ``chained_from`` the parent
        finding when it is already in the graph.
        """
        endpoint_ref = getattr(finding, "endpoint", "") or ""
        ev = getattr(finding, "evidence", None)
        method = str(getattr(ev, "method", "GET") or "GET").upper()
        if method in ("INTERNAL", "BROWSER"):
            method = "GET"
        anchor = None
        if target:
            anchor = self.endpoint_node(target, endpoint_ref, method,
                                        source="finding")
        stable = getattr(finding, "stable_id", "") or ""
        host = host_of(target)
        tags = [t for t in (getattr(finding, "tags", []) or [])
                if not str(t).startswith("gate:")]
        detail = {"stable_id": stable,
                  "severity": getattr(finding, "severity", "info"),
                  "classification": getattr(finding, "classification", ""),
                  "confidence": getattr(finding, "confidence", ""),
                  "category": getattr(finding, "category", ""),
                  "endpoint": normalize_path(endpoint_ref),
                  "tags": tags}
        if identity:
            detail["identity"] = _scrub_text(str(identity))
        if module:
            detail["module"] = module
        row_id = self.record_exploration(
            "finding", getattr(finding, "title", "?"), anchor=anchor,
            hunt_id=hunt_id, detail=detail,
            status=getattr(finding, "classification", "")
            or getattr(finding, "confidence", ""),
            actor=detail.get("identity", ""),
            risk=module or getattr(finding, "category", "") or "",
            dedupe_key=f"finding:{host}:{stable}" if stable else None,
            commit=False)
        ref = self.exploration_anchor(row_id)
        if anchor:
            self._insert_relation(ref, anchor, "found_on",
                                  hunt_id=hunt_id)
            param_names = [param] if param else []
            for url in (endpoint_ref, getattr(ev, "url", "") or ""):
                if "?" in str(url):
                    param_names += [k for k, _v in
                                    parse_qsl(urlsplit(str(url)).query)]
            for name in dict.fromkeys(
                    str(p) for p in param_names if str(p)):
                node = self.param_node(target, endpoint_ref, name,
                                       method, commit=False)
                self._insert_relation(ref, node, "found_in_param",
                                      hunt_id=hunt_id)
        if identity and target:
            node = self.identity_node(target, str(identity),
                                      commit=False)
            self._insert_relation(ref, node, "observed_as",
                                  hunt_id=hunt_id)
        intent_ref = None
        if intent is not None:
            intent_ref = self.resolve_ref(intent)
        elif module and hunt_id:
            candidate = f"intent:{hunt_id}:{module}"
            if self._conn.execute(
                    "SELECT 1 FROM exploration WHERE dedupe_key=?",
                    (candidate,)).fetchone():
                intent_ref = self.resolve_ref(candidate)
        if intent_ref and _ref_kind(intent_ref) in ("intent", "goal"):
            self._insert_relation(intent_ref, ref, "produced",
                                  hunt_id=hunt_id)
        for tag in tags:
            if str(tag).startswith("chain:"):
                parent_key = str(tag).split(":", 1)[1]
                parent = self._conn.execute(
                    "SELECT kind, anchor_hash FROM exploration "
                    "WHERE kind='finding' AND (dedupe_key LIKE ? "
                    "OR detail LIKE ?) ORDER BY id LIMIT 1",
                    (f"%:{parent_key}", f'%"stable_id": "{parent_key}"%')
                ).fetchone()
                if parent:
                    parent_ref = exploration_ref(parent["kind"],
                                                 parent["anchor_hash"])
                    if parent_ref != ref:
                        self._insert_relation(ref, parent_ref,
                                              "chained_from",
                                              hunt_id=hunt_id)
        self._conn.commit()
        return row_id

    def record_chain(self, finding_refs, *, title: str | None = None,
                     hunt_id: str | None = None,
                     status: str = "lead") -> dict:
        """Link an ordered chain of findings: ``chain_link`` between
        consecutive links, and — when ``title`` is given — a composed
        chain finding ``chained_from`` every link. Returns the chain
        ref (or None) plus the resolved link refs."""
        refs = [self.resolve_ref(r) for r in (finding_refs or [])]
        refs = [r for r in dict.fromkeys(refs) if r]
        if len(refs) < 2:
            raise ValueError("a chain needs at least two findings")
        for r in refs:
            if _ref_kind(r) != "finding":
                raise ValueError(f"chain link is not a finding: {r!r}")
        for src, dst in zip(refs, refs[1:]):
            self._insert_relation(src, dst, "chain_link",
                                  hunt_id=hunt_id)
        chain_ref = None
        if title:
            row_id = self.record_exploration(
                "finding", title, hunt_id=hunt_id, status=status,
                detail={"category": "chain-composition",
                        "chain_links": refs},
                dedupe_key="chain:" + content_anchor("chain", *refs),
                commit=False)
            chain_ref = self.exploration_anchor(row_id)
            for r in refs:
                self._insert_relation(chain_ref, r, "chained_from",
                                      hunt_id=hunt_id)
        self._conn.commit()
        return {"chain": chain_ref, "links": refs}

    def search_exploration(self, query: str, limit: int = 50) -> list[dict]:
        """Cross-worker trace search over exploration records (goals,
        intents, facts, findings, coverage): what sibling workers and
        prior hunts already did, source-tagged for the unified search."""
        like = f"%{query}%"
        rows = self._conn.execute(
            "SELECT hunt_id, kind, anchor, title, detail, status, "
            "anchor_hash, actor, risk, updated_at"
            " FROM exploration WHERE title LIKE ? OR detail LIKE ?"
            " OR anchor LIKE ? ORDER BY updated_at DESC LIMIT ?",
            (like, like, like, int(limit))).fetchall()
        out = []
        for r in rows:
            try:
                detail = json.loads(r["detail"] or "{}")
            except ValueError:
                detail = {}
            out.append({
                "source": "graph", "kind": r["kind"],
                "worker": detail.get("module") or "",
                "host": "", "endpoint": detail.get("endpoint") or "",
                "text": _scrub_text(
                    r["title"] + (f" [{r['status']}]" if r["status"] else "")),
                "ts": r["updated_at"], "hunt_id": r["hunt_id"],
                "ref": exploration_ref(r["kind"], r["anchor_hash"]),
                "anchor_hash": r["anchor_hash"], "status": r["status"],
                "actor": r["actor"], "risk": r["risk"],
            })
        return out

    # ------------------------------------------------------------ coverage

    def record_coverage(self, target: str, endpoint_ref: str, module: str,
                        *, hunt_id: str | None = None,
                        status: str = "tested", findings: int = 0,
                        method: str = "GET", actor: str = "anon",
                        risk: str | None = None,
                        commit: bool = True) -> None:
        """One coverage cell: surface (endpoint) × risk (module, or an
        explicit risk class) × actor (identity name, ``anon`` default).
        Legacy callers without an actor keep the exact v1 cell and
        dedupe identity."""
        host = host_of(target)
        path = normalize_path(endpoint_ref)
        actor = _scrub_text(str(actor or "anon").strip()) or "anon"
        risk = _scrub_text(str(risk or module))
        status = _check_status("coverage", status)
        if status not in COVERAGE_CELL_STATUSES:
            raise ValueError(f"invalid coverage cell status {status!r}")
        node = self.endpoint_node(target, path, method, source="coverage",
                                  commit=False)
        existing = self._conn.execute(
            "SELECT status FROM coverage_cells WHERE endpoint_id=? "
            "AND module=? AND actor=?", (node, module, actor)).fetchone()
        if existing and existing["status"] != status and status not in \
                COVERAGE_CELL_TRANSITIONS.get(existing["status"], set()):
            raise ValueError(
                f"illegal coverage transition "
                f"{existing['status']!r} -> {status!r}")
        now = time.time()
        self._conn.execute(
            "INSERT INTO coverage_cells (endpoint_id, endpoint, module, "
            "host, hunt_id, status, findings, attempts, actor, risk, "
            "first_tested, last_tested) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?) "
            "ON CONFLICT(endpoint_id, module, actor) DO UPDATE SET "
            "hunt_id=COALESCE(excluded.hunt_id, coverage_cells.hunt_id), "
            "status=excluded.status, risk=excluded.risk, "
            "findings=MAX(coverage_cells.findings, excluded.findings), "
            "attempts=coverage_cells.attempts + 1, "
            "last_tested=excluded.last_tested",
            (node, path, module, host, hunt_id, status,
             int(findings or 0), actor, risk, now, now))
        dedupe = f"coverage:{host}:{path}:{module}" + (
            "" if actor == "anon" else f":{actor}")
        row_id = self.record_exploration(
            "coverage", f"{module} tested {path}", anchor=node,
            hunt_id=hunt_id, status=status,
            detail={"module": module, "endpoint": path,
                    "findings": int(findings or 0), "actor": actor,
                    "risk": risk},
            actor=actor, risk=risk, dedupe_key=dedupe, commit=False)
        ref = self.exploration_anchor(row_id)
        self._insert_relation(ref, node, "covers", hunt_id=hunt_id)
        if actor != "anon":
            identity = self.identity_node(target, actor, commit=False)
            self._insert_relation(ref, identity, "observed_as",
                                  hunt_id=hunt_id)
        if commit:
            self._conn.commit()

    def surface_for(self, target: str) -> list[dict]:
        """Enumerated surface read back from the asset graph:
        ``[{method, path, params}]`` for ``target``'s host. This is how
        browser JS-surface / HAR / proxy endpoints recorded earlier feed
        a later hunt's enumeration (observation, not traffic)."""
        host = host_of(target)
        if not host:
            return []
        params: dict[tuple, list[str]] = {}
        for r in self._conn.execute(
                "SELECT attrs FROM asset_nodes WHERE kind='param' "
                "AND host=?", (host,)):
            try:
                attrs = json.loads(r["attrs"] or "{}")
            except ValueError:
                continue
            path, name = attrs.get("path"), attrs.get("param")
            if path and name:
                params.setdefault(path, [])
                if name not in params[path]:
                    params[path].append(name)
        rows: dict[tuple, dict] = {}
        for r in self._conn.execute(
                "SELECT key, attrs FROM asset_nodes WHERE kind='endpoint' "
                "AND host=? ORDER BY key", (host,)):
            try:
                attrs = json.loads(r["attrs"] or "{}")
            except ValueError:
                attrs = {}
            if attrs.get("source") not in (None, "surface"):
                continue
            path = attrs.get("path") or normalize_path(
                r["key"].split(" ", 2)[-1])
            method = str(attrs.get("method") or "GET").upper()
            row = rows.setdefault((method, path),
                                  {"method": method, "path": path,
                                   "params": []})
            for name in params.get(path, []):
                if name not in row["params"]:
                    row["params"].append(name)
        return sorted(rows.values(), key=lambda r: (r["path"], r["method"]))

    def covered_pairs(self, target: str | None = None) -> set:
        """{(endpoint_path, module)} already tested (resume skip set)."""
        if target:
            rows = self._conn.execute(
                "SELECT endpoint, module FROM coverage_cells "
                "WHERE host=? AND status='tested'",
                (host_of(target),)).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT endpoint, module FROM coverage_cells "
                "WHERE status='tested'").fetchall()
        return {(r["endpoint"], r["module"]) for r in rows}

    # ------------------------------------------------------- module runs
    # Resume truth: coverage cells only exist where a module actually
    # sent requests to dispatched paths, so "every path covered" almost
    # never holds and wave 1 reran in full (Juice resume: 450s vs 281s
    # fresh). A module-run record proves the module completed against a
    # specific dispatched surface; --resume skips it when the current
    # surface is a subset, and narrows to new paths otherwise.

    def record_module_run(self, target: str, module: str, paths, *,
                          label: str = "attack", authenticated: bool = False,
                          status: str = "done", findings: int = 0,
                          hunt_id: str | None = None) -> None:
        host = host_of(target)
        raw = str(status or "").strip().lower()
        if raw not in MODULE_RUN_STATUSES:
            mapped = {"tested": "done", "completed": "done",
                      "complete": "done", "error": "failed",
                      "timeout": "stalled"}.get(raw, "")
            if not mapped:
                raise ValueError(
                    f"invalid module-run status {status!r}; expected "
                    f"one of {', '.join(MODULE_RUN_STATUSES)}")
            raw = mapped
        status = raw
        surface = sorted({normalize_path(p) for p in (paths or [])})
        # Merge with any prior surface: coverage only grows.
        prior = self.module_run(target, module, label=label,
                                authenticated=authenticated)
        if prior and prior["status"] != status and status not in \
                MODULE_RUN_TRANSITIONS.get(prior["status"], set()):
            raise ValueError(
                f"illegal module-run transition "
                f"{prior['status']!r} -> {status!r}")
        if prior and status == "done":
            surface = sorted(set(surface) | set(prior["surface"]))
        self._conn.execute(
            "INSERT INTO module_runs (host, module, label, surface, "
            "authenticated, status, findings, hunt_id, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(host, module, label, authenticated) DO UPDATE SET "
            "surface=excluded.surface, status=excluded.status, "
            "findings=excluded.findings, hunt_id=excluded.hunt_id, "
            "updated_at=excluded.updated_at",
            (host, module, label, json.dumps(surface),
             1 if authenticated else 0, status, int(findings or 0),
             hunt_id, time.time()))
        self._conn.commit()

    def module_run(self, target: str, module: str, *,
                   label: str = "attack",
                   authenticated: bool = False) -> dict | None:
        row = self._conn.execute(
            "SELECT surface, status, findings, hunt_id, updated_at "
            "FROM module_runs WHERE host=? AND module=? AND label=? "
            "AND authenticated=?",
            (host_of(target), module, label,
             1 if authenticated else 0)).fetchone()
        if not row:
            return None
        try:
            surface = json.loads(row["surface"] or "[]")
        except ValueError:
            surface = []
        return {"surface": surface, "status": row["status"],
                "findings": row["findings"], "hunt_id": row["hunt_id"],
                "updated_at": row["updated_at"]}

    def coverage(self, target: str | None = None,
                 modules: list[str] | None = None) -> dict:
        """Computed coverage: tested cells / (endpoints × modules)."""
        host = host_of(target) if target else None
        if modules is None:
            try:
                from .attack import module_names
                modules = module_names()
            except Exception:
                modules = []
        if host:
            endpoint_rows = self._conn.execute(
                "SELECT key, attrs FROM asset_nodes WHERE kind='endpoint' "
                "AND host=? ORDER BY key", (host,)).fetchall()
            cells = self._conn.execute(
                "SELECT endpoint, module, status, findings, attempts "
                "FROM coverage_cells WHERE host=?", (host,)).fetchall()
        else:
            endpoint_rows = self._conn.execute(
                "SELECT key, attrs FROM asset_nodes WHERE kind='endpoint' "
                "ORDER BY key").fetchall()
            cells = self._conn.execute(
                "SELECT endpoint, module, status, findings, attempts "
                "FROM coverage_cells").fetchall()
        # Denominator = enumerated surface (plus any path with coverage
        # cells). Finding-anchored endpoints that were never enumerated
        # do not dilute coverage.
        cell_paths = {r["endpoint"] for r in cells}
        paths_set = set(cell_paths)
        for r in endpoint_rows:
            try:
                source = json.loads(r["attrs"] or "{}").get("source")
            except ValueError:
                source = None
            if source in (None, "surface", "coverage"):
                paths_set.add(normalize_path(r["key"].split(" ", 2)[-1]))
        paths = sorted(paths_set)
        tested = {(r["endpoint"], r["module"]) for r in cells
                  if r["status"] == "tested"}
        stalled = {(r["endpoint"], r["module"]) for r in cells
                   if r["status"] == "stalled"}
        total_cells = len(paths) * len(modules)
        tested_in_grid = sum(1 for p in paths for m in modules
                             if (p, m) in tested)
        pct = round(100.0 * tested_in_grid / total_cells, 1) \
            if total_cells else 0.0
        per_endpoint = {}
        for p in paths:
            done = sum(1 for m in modules if (p, m) in tested)
            per_endpoint[p] = {
                "tested_modules": done, "modules": len(modules),
                "pct": round(100.0 * done / len(modules), 1)
                if modules else 0.0}
        per_module = {}
        for m in modules:
            done = sum(1 for p in paths if (p, m) in tested)
            if done or any(r["module"] == m for r in cells):
                per_module[m] = {
                    "tested_endpoints": done, "endpoints": len(paths),
                    "pct": round(100.0 * done / len(paths), 1)
                    if paths else 0.0}
        untested = [{"endpoint": p, "module": m}
                    for p in paths for m in modules
                    if (p, m) not in tested]
        return {
            "target": redact_url(target) if target else None,
            "host": host,
            "endpoints": len(paths),
            "endpoint_paths": paths,
            "modules": len(modules),
            "cells_total": total_cells,
            "cells_tested": tested_in_grid,
            "cells_stalled": len(stalled),
            "pct": pct,
            "per_endpoint": per_endpoint,
            "per_module": per_module,
            "untested_sample": untested[:25],
            "untested_cells": len(untested),
        }

    # ------------------------------------------------------------- queries

    def _node_descriptor(self, ref: str) -> dict:
        if ref.startswith("exp:"):
            _exp, kind, anchor_hash = ref.split(":", 2)
            row = self._conn.execute(
                "SELECT * FROM exploration WHERE kind=? AND anchor_hash=? "
                "ORDER BY id LIMIT 1", (kind, anchor_hash)).fetchone()
            if row:
                try:
                    detail = json.loads(row["detail"] or "{}")
                except ValueError:
                    detail = {}
                return {"ref": ref, "id": int(row["id"]), "kind": kind,
                        "label": row["title"], "title": row["title"],
                        "status": row["status"], "anchor": row["anchor"],
                        "anchor_hash": row["anchor_hash"],
                        "actor": row["actor"], "risk": row["risk"],
                        "hunt_id": row["hunt_id"], "detail": detail,
                        "dedupe_key": row["dedupe_key"]}
            return {"ref": ref, "kind": kind, "label": ref,
                    "anchor_hash": anchor_hash, "dangling": True}
        row = self._conn.execute(
            "SELECT * FROM asset_nodes WHERE id=?", (ref,)).fetchone()
        if row:
            try:
                attrs = json.loads(row["attrs"] or "{}")
            except ValueError:
                attrs = {}
            return {"ref": ref, "id": row["id"], "kind": row["kind"],
                    "key": row["key"], "label": row["label"],
                    "host": row["host"], "attrs": attrs,
                    "anchor_hash": row["anchor_hash"]}
        return {"ref": ref, "kind": _ref_kind(ref) or "unknown",
                "label": ref, "dangling": True}

    def anchor_of(self, ref) -> str:
        """Content-hash anchor for any node ref ('' if unknown)."""
        return self._node_descriptor(self.resolve_ref(ref)) \
            .get("anchor_hash", "")

    def relations(self, src=None, dst=None, rel: str | None = None,
                  hunt_id: str | None = None,
                  limit: int = 1000) -> list[dict]:
        """Typed relations, optionally filtered by either end / type."""
        clauses, params = [], []
        if src is not None:
            clauses.append("src=?")
            params.append(self.resolve_ref(src))
        if dst is not None:
            clauses.append("dst=?")
            params.append(self.resolve_ref(dst))
        if rel:
            if rel not in RELATION_TYPES:
                raise ValueError(f"unknown relation {rel!r}")
            clauses.append("rel=?")
            params.append(rel)
        if hunt_id:
            clauses.append("hunt_id=?")
            params.append(hunt_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self._conn.execute(
            "SELECT src, dst, rel, src_kind, dst_kind, hunt_id, attrs, "
            f"weight, first_seen, last_seen FROM relations{where} "
            "ORDER BY rel, src, dst LIMIT ?",
            (*params, int(limit))).fetchall()
        out = []
        for r in rows:
            try:
                attrs = json.loads(r["attrs"] or "{}")
            except ValueError:
                attrs = {}
            out.append({"src": r["src"], "dst": r["dst"], "rel": r["rel"],
                        "src_kind": r["src_kind"],
                        "dst_kind": r["dst_kind"],
                        "hunt_id": r["hunt_id"], "attrs": attrs,
                        "weight": r["weight"],
                        "first_seen": r["first_seen"],
                        "last_seen": r["last_seen"]})
        return out

    def _adjacency(self, refs: list[str], rels, direction: str):
        if not refs:
            return []
        marks = ",".join("?" * len(refs))
        clauses, params = [], []
        if direction in ("out", "both"):
            clauses.append(f"src IN ({marks})")
            params += refs
        if direction in ("in", "both"):
            clauses.append(f"dst IN ({marks})")
            params += refs
        where = "(" + " OR ".join(clauses) + ")"
        if rels:
            where += f" AND rel IN ({','.join('?' * len(rels))})"
            params += list(rels)
        # Specific relations before generic anchored_to, so shortest
        # paths read as produced -> found_on, not via the anchor edge.
        rows = self._conn.execute(
            f"SELECT src, dst, rel FROM relations WHERE {where} "
            "ORDER BY CASE rel WHEN 'produced' THEN 0 "
            "WHEN 'found_on' THEN 1 WHEN 'found_in_param' THEN 2 "
            "WHEN 'observed_as' THEN 3 WHEN 'chain_link' THEN 4 "
            "WHEN 'chained_from' THEN 5 WHEN 'supports' THEN 6 "
            "WHEN 'refutes' THEN 7 WHEN 'covers' THEN 8 "
            "WHEN 'targets' THEN 9 WHEN 'anchored_to' THEN 99 "
            "ELSE 50 END, rel, src, dst", params).fetchall()
        return [{"src": r["src"], "dst": r["dst"], "rel": r["rel"]}
                for r in rows]

    def neighbors(self, ref, *, rel: str | None = None,
                  rels=None, direction: str = "both",
                  depth: int = 1) -> dict:
        """Breadth-first neighborhood of a node over typed relations.

        Returns ``{root, nodes, edges}``; nodes include the root at
        depth 0, each with its BFS depth. ``direction`` is
        ``out``/``in``/``both``."""
        if direction not in ("out", "in", "both"):
            raise ValueError(f"unknown direction {direction!r}")
        rel_filter = list(rels or ([rel] if rel else []))
        for r in rel_filter:
            if r not in RELATION_TYPES:
                raise ValueError(f"unknown relation {r!r}")
        if int(depth) < 0:
            raise ValueError("depth must be >= 0")
        root = self.resolve_ref(ref)
        seen = {root: 0}
        edges, edge_keys = [], set()
        frontier = [root]
        for level in range(1, int(depth) + 1):
            nxt = []
            for e in self._adjacency(frontier, rel_filter, direction):
                key = (e["src"], e["dst"], e["rel"])
                if key not in edge_keys:
                    edge_keys.add(key)
                    edges.append(e)
                for end in (e["src"], e["dst"]):
                    if end not in seen:
                        seen[end] = level
                        nxt.append(end)
            frontier = nxt
            if not frontier:
                break
        nodes = []
        for node_ref, level in sorted(seen.items(),
                                      key=lambda kv: (kv[1], kv[0])):
            desc = self._node_descriptor(node_ref)
            desc["depth"] = level
            nodes.append(desc)
        return {"root": root, "nodes": nodes, "edges": edges}

    def find_path(self, src, dst, *, max_depth: int = 6,
                  undirected: bool = False, rels=None) -> dict:
        """Shortest directed path (BFS) between two nodes over typed
        relations; ``undirected=True`` traverses edges both ways.
        Returns ``{found, refs, edges, length}``. (Not named ``path``:
        that attribute is the database file path, existing API.)"""
        rel_filter = list(rels or [])
        for r in rel_filter:
            if r not in RELATION_TYPES:
                raise ValueError(f"unknown relation {r!r}")
        start, goal = self.resolve_ref(src), self.resolve_ref(dst)
        if start == goal:
            return {"found": True, "refs": [start], "edges": [],
                    "length": 0}
        direction = "both" if undirected else "out"
        prev: dict[str, tuple[str, dict]] = {}
        seen = {start}
        frontier = [start]
        for _level in range(max(1, int(max_depth))):
            nxt = []
            for e in self._adjacency(frontier, rel_filter, direction):
                # Traversal direction: out of a frontier node, or (when
                # undirected) into one.
                if e["src"] in frontier and e["dst"] not in seen:
                    frm, to = e["src"], e["dst"]
                elif undirected and e["dst"] in frontier \
                        and e["src"] not in seen:
                    frm, to = e["dst"], e["src"]
                else:
                    continue
                seen.add(to)
                prev[to] = (frm, e)
                if to == goal:
                    refs, edges, cur = [goal], [], goal
                    while cur != start:
                        frm, edge = prev[cur]
                        edges.append(edge)
                        refs.append(frm)
                        cur = frm
                    refs.reverse()
                    edges.reverse()
                    return {"found": True, "refs": refs, "edges": edges,
                            "length": len(edges)}
                nxt.append(to)
            frontier = nxt
            if not frontier:
                break
        return {"found": False, "refs": [], "edges": [], "length": 0}

    shortest_path = find_path

    def unresolved_intents(self, target: str | None = None,
                           hunt_id: str | None = None,
                           limit: int = 200) -> list[dict]:
        """Intents not yet done/failed/abandoned (open, running,
        blocked, stalled), oldest first — the exploration frontier's
        work queue."""
        clauses = ["kind='intent'",
                   "status IN ('', 'open', 'running', 'blocked', "
                   "'stalled')"]
        params: list = []
        if hunt_id:
            clauses.append("hunt_id=?")
            params.append(hunt_id)
        if target:
            host = host_of(target)
            clauses.append(
                "(anchor=? OR anchor LIKE ? OR hunt_id IN "
                "(SELECT id FROM hunts WHERE host=?))")
            params += [f"host:{host}", f"%:{host} %", host]
        rows = self._conn.execute(
            "SELECT * FROM exploration WHERE "
            + " AND ".join(clauses)
            + " ORDER BY created_at, id LIMIT ?",
            (*params, int(limit))).fetchall()
        return [self._exploration_dict(r) for r in rows]

    def _exploration_dict(self, row) -> dict:
        try:
            detail = json.loads(row["detail"] or "{}")
        except ValueError:
            detail = {}
        return {"id": int(row["id"]),
                "ref": exploration_ref(row["kind"], row["anchor_hash"]),
                "kind": row["kind"], "title": row["title"],
                "status": row["status"], "anchor": row["anchor"],
                "anchor_hash": row["anchor_hash"],
                "actor": row["actor"], "risk": row["risk"],
                "hunt_id": row["hunt_id"], "detail": detail,
                "dedupe_key": row["dedupe_key"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"]}

    def _finding_dict(self, row) -> dict:
        out = self._exploration_dict(row)
        detail = out.pop("detail")
        for key in ("stable_id", "severity", "classification",
                    "confidence", "category", "endpoint", "tags",
                    "identity", "module"):
            if key in detail:
                out[key] = detail[key]
        out["detail"] = detail
        return out

    def findings_by_endpoint(self, endpoint: str,
                             target: str | None = None) -> list[dict]:
        """Findings found on an endpoint path (any method), via
        ``found_on`` relations with anchor/detail fallback for
        migrated rows."""
        path = normalize_path(endpoint)
        host = host_of(target) if target else None
        ids: dict[int, object] = {}
        for r in self._conn.execute(
                "SELECT e.*, rel.dst AS endpoint_node FROM exploration e "
                "JOIN relations rel "
                "ON rel.src = 'exp:finding:' || e.anchor_hash "
                "WHERE e.kind='finding' AND rel.rel='found_on'").fetchall():
            dst = r["endpoint_node"] or ""
            if normalize_path(dst.split(" ", 2)[-1]) == path and (
                    not host or dst.startswith(f"endpoint:{host} ")):
                ids[int(r["id"])] = r
        for r in self._conn.execute(
                "SELECT * FROM exploration WHERE kind='finding'").fetchall():
            if int(r["id"]) in ids:
                continue
            try:
                detail = json.loads(r["detail"] or "{}")
            except ValueError:
                detail = {}
            anchor_path = normalize_path(
                (r["anchor"] or "").split(" ", 2)[-1]) \
                if (r["anchor"] or "").startswith("endpoint:") else None
            if path not in (detail.get("endpoint"), anchor_path):
                continue
            if host and r["anchor"] and not r["anchor"].startswith(
                    f"endpoint:{host} "):
                continue
            ids[int(r["id"])] = r
        return [self._finding_dict(ids[i]) for i in sorted(ids)]

    def findings_by_identity(self, identity: str,
                             target: str | None = None) -> list[dict]:
        """Findings observed as an identity (``observed_as`` relations,
        actor column, or detail fallback). Name only — the graph never
        holds credential material to match against."""
        name = _scrub_text(str(identity or "").strip())
        host = host_of(target) if target else None
        ids: dict[int, object] = {}
        rows = self._conn.execute(
            "SELECT e.*, rel.dst AS identity_node FROM exploration e "
            "JOIN relations rel "
            "ON rel.src = 'exp:finding:' || e.anchor_hash "
            "WHERE e.kind='finding' AND rel.rel='observed_as'").fetchall()
        for r in rows:
            node = r["identity_node"] or ""
            node_name = node.split(" ", 1)[-1] if " " in node else node
            if node_name != name:
                continue
            if host and not node.startswith(f"identity:{host} "):
                continue
            ids[int(r["id"])] = r
        for r in self._conn.execute(
                "SELECT * FROM exploration WHERE kind='finding' "
                "AND actor=?", (name,)).fetchall():
            if host and r["anchor"] and not r["anchor"].startswith(
                    f"endpoint:{host} "):
                continue
            ids.setdefault(int(r["id"]), r)
        return [self._finding_dict(ids[i]) for i in sorted(ids)]

    def coverage_matrix(self, target: str | None = None,
                        modules: list[str] | None = None,
                        actors: list[str] | None = None,
                        risks: list[str] | None = None) -> dict:
        """Surface × risk × actor coverage matrix.

        Surface = enumerated endpoint paths (the coverage()
        denominator); risk = module/risk class; actor = identity
        name (``anon`` for unauthenticated/legacy cells). Every
        combination is a cell: tested/stalled/blocked/skipped from
        the ledger, ``untested`` where no cell exists yet."""
        host = host_of(target) if target else None
        if host:
            cell_rows = self._conn.execute(
                "SELECT endpoint, module, status, actor, risk, findings,"
                " attempts FROM coverage_cells WHERE host=?",
                (host,)).fetchall()
        else:
            cell_rows = self._conn.execute(
                "SELECT endpoint, module, status, actor, risk, findings,"
                " attempts FROM coverage_cells").fetchall()
        risk_list = list(risks or modules or [])
        if not risk_list:
            risk_list = sorted({(r["risk"] or r["module"])
                                for r in cell_rows})
        if not risk_list:
            try:
                from .attack import module_names
                risk_list = module_names()
            except Exception:
                risk_list = []
        actor_list = list(actors or [])
        if not actor_list:
            actor_list = sorted({r["actor"] or "anon"
                                 for r in cell_rows} | {"anon"})
        paths = self.coverage(target, modules=[])["endpoint_paths"]
        ledger = {}
        for r in cell_rows:
            ledger[(r["endpoint"], r["risk"] or r["module"],
                    r["actor"] or "anon")] = r
            # A cell recorded under a module also answers for that
            # module as risk class (legacy risk == module).
            ledger.setdefault((r["endpoint"], r["module"],
                               r["actor"] or "anon"), r)
        cells, counts = [], {}
        for actor in actor_list:
            for risk in risk_list:
                for path in paths:
                    row = ledger.get((path, risk, actor))
                    status = row["status"] if row else "untested"
                    counts[status] = counts.get(status, 0) + 1
                    cells.append({
                        "endpoint": path, "risk": risk, "actor": actor,
                        "status": status,
                        "findings": int(row["findings"]) if row else 0,
                        "attempts": int(row["attempts"]) if row else 0})
        total = len(cells)
        tested = counts.get("tested", 0)
        by_actor, by_risk = {}, {}
        for actor in actor_list:
            mine = [c for c in cells if c["actor"] == actor]
            done = sum(1 for c in mine if c["status"] == "tested")
            by_actor[actor] = {
                "cells": len(mine), "tested": done,
                "pct": round(100.0 * done / len(mine), 1) if mine else 0.0}
        for risk in risk_list:
            mine = [c for c in cells if c["risk"] == risk]
            done = sum(1 for c in mine if c["status"] == "tested")
            by_risk[risk] = {
                "cells": len(mine), "tested": done,
                "pct": round(100.0 * done / len(mine), 1) if mine else 0.0}
        return {"target": redact_url(target) if target else None,
                "host": host, "surface": paths, "risks": risk_list,
                "actors": actor_list, "cells": cells,
                "cells_total": total, "cells_tested": tested,
                "counts": counts,
                "pct": round(100.0 * tested / total, 1) if total else 0.0,
                "by_actor": by_actor, "by_risk": by_risk}

    def frontier(self, target: str | None = None,
                 modules: list[str] | None = None,
                 actors: list[str] | None = None,
                 limit: int = 100) -> dict:
        """Exploration frontier: untested/stalled/blocked
        surface×risk×actor cells (deterministic order) plus
        unresolved intents — what a resumed hunt should work next."""
        matrix = self.coverage_matrix(target, modules=modules,
                                      actors=actors)
        open_cells = [c for c in matrix["cells"]
                      if c["status"] in ("untested", "stalled",
                                         "blocked")]
        open_cells.sort(key=lambda c: (
            {"untested": 0, "stalled": 1, "blocked": 2}[c["status"]],
            c["actor"], c["risk"], c["endpoint"]))
        intents = self.unresolved_intents(target=target)
        return {"target": matrix["target"], "host": matrix["host"],
                "cells": open_cells[:int(limit)],
                "cells_open": len(open_cells),
                "cells_total": matrix["cells_total"],
                "cells_tested": matrix["cells_tested"],
                "pct": matrix["pct"], "counts": matrix["counts"],
                "unresolved_intents": intents,
                "unresolved_intent_count": len(intents)}

    # -------------------------------------------------------------- export

    def export_graph(self, target: str | None = None,
                     hunt_id: str | None = None) -> dict:
        """JSON-serializable graph export: ``{nodes, edges, summary,
        coverage}``. Endpoint nodes carry ``coverage_pct`` for
        visualization shading. Filter by target host and/or hunt."""
        host = host_of(target) if target else None
        cov = self.coverage(target)
        per_endpoint = cov.get("per_endpoint") or {}
        nodes, refs = [], set()
        asset_sql = "SELECT * FROM asset_nodes"
        asset_params: tuple = ()
        if host:
            asset_sql += " WHERE host=?"
            asset_params = (host,)
        for r in self._conn.execute(asset_sql + " ORDER BY kind, id",
                                    asset_params).fetchall():
            desc = self._node_descriptor(r["id"])
            if r["kind"] == "endpoint":
                try:
                    attrs = json.loads(r["attrs"] or "{}")
                except ValueError:
                    attrs = {}
                path = attrs.get("path") or normalize_path(
                    r["key"].split(" ", 2)[-1])
                desc["coverage_pct"] = per_endpoint.get(
                    path, {}).get("pct", 0.0)
            nodes.append(desc)
            refs.add(r["id"])
        hunt_ids = None
        if hunt_id:
            hunt_ids = {hunt_id}
        elif host:
            hunt_ids = {r["id"] for r in self._conn.execute(
                "SELECT id FROM hunts WHERE host=?", (host,)).fetchall()}
        for r in self._conn.execute(
                "SELECT * FROM exploration ORDER BY kind, id").fetchall():
            if hunt_ids is not None and r["hunt_id"] not in hunt_ids:
                # Explicit hunt filter is strict; target-only filtering
                # also keeps hunt-less records anchored to the host
                # (e.g. ingest findings).
                anchor = r["anchor"] or ""
                if hunt_id or not (host and (anchor == f"host:{host}"
                                             or f":{host} " in anchor)):
                    continue
            desc = self._exploration_dict(r)
            desc["label"] = desc["title"]
            nodes.append(desc)
            refs.add(desc["ref"])
        edges, seen_edges = [], set()
        for rel in self.relations(limit=100000):
            if (host or hunt_id) and not (
                    rel["src"] in refs and rel["dst"] in refs):
                continue
            key = (rel["src"], rel["dst"], rel["rel"])
            seen_edges.add(key)
            edges.append({"src": rel["src"], "dst": rel["dst"],
                          "rel": rel["rel"], "hunt_id": rel["hunt_id"]})
        # Legacy asset edges with kinds outside the typed vocabulary.
        for r in self._conn.execute(
                "SELECT src, dst, kind FROM asset_edges "
                "ORDER BY kind, src, dst").fetchall():
            key = (r["src"], r["dst"], r["kind"])
            if key in seen_edges:
                continue
            if (host or hunt_id) and not (r["src"] in refs
                                          and r["dst"] in refs):
                continue
            edges.append({"src": r["src"], "dst": r["dst"],
                          "rel": r["kind"], "hunt_id": None})
        by_kind, by_status, by_rel = {}, {}, {}
        for n in nodes:
            by_kind[n["kind"]] = by_kind.get(n["kind"], 0) + 1
            if n.get("status"):
                key = f"{n['kind']}:{n['status']}"
                by_status[key] = by_status.get(key, 0) + 1
        for e in edges:
            by_rel[e["rel"]] = by_rel.get(e["rel"], 0) + 1
        matrix = self.coverage_matrix(target)
        return {
            "schema_version": SCHEMA_VERSION,
            "target": redact_url(target) if target else None,
            "host": host, "hunt_id": hunt_id,
            "nodes": nodes, "edges": edges,
            "summary": {"nodes": len(nodes), "edges": len(edges),
                        "nodes_by_kind": by_kind,
                        "exploration_by_status": by_status,
                        "edges_by_rel": by_rel,
                        "unresolved_intents":
                            len(self.unresolved_intents(
                                target=target, hunt_id=hunt_id))},
            "coverage": {"pct": cov["pct"],
                         "cells_tested": cov["cells_tested"],
                         "cells_total": cov["cells_total"],
                         "endpoints": cov["endpoints"],
                         "modules": cov["modules"],
                         "per_endpoint": per_endpoint,
                         "matrix_pct": matrix["pct"],
                         "matrix_counts": matrix["counts"],
                         "by_actor": matrix["by_actor"],
                         "by_risk": matrix["by_risk"]},
        }

    def export_json(self, target: str | None = None,
                    hunt_id: str | None = None, indent: int = 2) -> str:
        from .graph_export import to_json
        return to_json(self.export_graph(target, hunt_id), indent=indent)

    def export_dot(self, target: str | None = None,
                   hunt_id: str | None = None) -> str:
        from .graph_export import to_dot
        return to_dot(self.export_graph(target, hunt_id))


    # -------------------------------------------------------------- summary

    def summary(self, target: str | None = None) -> dict:
        host = host_of(target) if target else None
        node_counts = {}
        for kind in ASSET_KINDS:
            if host:
                row = self._conn.execute(
                    "SELECT COUNT(*) c FROM asset_nodes WHERE kind=? "
                    "AND host=?", (kind, host)).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) c FROM asset_nodes WHERE kind=?",
                    (kind,)).fetchone()
            node_counts[kind] = int(row["c"])
        edges = int(self._conn.execute(
            "SELECT COUNT(*) c FROM asset_edges").fetchone()["c"])
        exploration = {}
        for kind in EXPLORATION_KINDS:
            row = self._conn.execute(
                "SELECT COUNT(*) c FROM exploration WHERE kind=?",
                (kind,)).fetchone()
            exploration[kind] = int(row["c"])
        if host:
            hunts = [dict(r) for r in self._conn.execute(
                "SELECT id, target, host, status, started_at, finished_at "
                "FROM hunts WHERE host=? ORDER BY started_at DESC LIMIT 10",
                (host,)).fetchall()]
        else:
            hunts = [dict(r) for r in self._conn.execute(
                "SELECT id, target, host, status, started_at, finished_at "
                "FROM hunts ORDER BY started_at DESC LIMIT 10").fetchall()]
        findings = []
        for r in self._conn.execute(
                "SELECT title, anchor, status, detail, anchor_hash, "
                "actor, risk, updated_at "
                "FROM exploration WHERE kind='finding' "
                "ORDER BY updated_at DESC LIMIT 25").fetchall():
            try:
                detail = json.loads(r["detail"] or "{}")
            except ValueError:
                detail = {}
            if host and detail.get("endpoint") is not None and \
                    r["anchor"] and not r["anchor"].startswith(
                        f"endpoint:{host} "):
                continue
            findings.append({"title": r["title"], "anchor": r["anchor"],
                             "status": r["status"],
                             "ref": exploration_ref("finding",
                                                    r["anchor_hash"]),
                             "anchor_hash": r["anchor_hash"],
                             "actor": r["actor"], "risk": r["risk"],
                             **detail})
        relations_by_type = {
            r["rel"]: int(r["c"]) for r in self._conn.execute(
                "SELECT rel, COUNT(*) c FROM relations GROUP BY rel")}
        return {"path": str(self.path), "target": redact_url(target)
                if target else None, "host": host,
                "schema_version": SCHEMA_VERSION,
                "nodes": node_counts, "edges": edges,
                "relations": sum(relations_by_type.values()),
                "relations_by_type": relations_by_type,
                "exploration": exploration, "hunts": hunts,
                "findings": findings,
                "unresolved_intents": len(
                    self.unresolved_intents(target=target)),
                "coverage": self.coverage(target)}


def render_coverage(cov: dict) -> str:
    lines = [f"Coverage — {cov.get('target') or 'all targets'}: "
             f"{cov.get('pct', 0)}% "
             f"({cov.get('cells_tested', 0)}/{cov.get('cells_total', 0)} "
             f"endpoint×module cells tested, "
             f"{cov.get('endpoints', 0)} endpoint(s) × "
             f"{cov.get('modules', 0)} module(s), "
             f"{cov.get('cells_stalled', 0)} stalled)"]
    per_endpoint = cov.get("per_endpoint") or {}
    for path in sorted(per_endpoint,
                       key=lambda p: (per_endpoint[p]["pct"], p))[:15]:
        cell = per_endpoint[path]
        lines.append(f"  {path:<40} {cell['pct']:>5}% "
                     f"({cell['tested_modules']}/{cell['modules']} modules)")
    if len(per_endpoint) > 15:
        lines.append(f"  …and {len(per_endpoint) - 15} more endpoint(s)")
    if cov.get("untested_cells"):
        lines.append(f"Untested cells: {cov['untested_cells']} "
                     "(resume a hunt to work them first: "
                     "`zeroday <target> --resume`)")
    elif cov.get("cells_total"):
        lines.append("Every endpoint×module cell has been tested.")
    else:
        lines.append("No endpoints in the graph yet — run a hunt first.")
    return "\n".join(lines)


def render_graph(summary: dict) -> str:
    nodes = summary.get("nodes") or {}
    exploration = summary.get("exploration") or {}
    cov = summary.get("coverage") or {}
    lines = [f"Dual graph — {summary.get('path')}"
             + (f" · {summary['target']}" if summary.get("target") else ""),
             "asset graph: " + " · ".join(
                 f"{nodes.get(k, 0)} {k}(s)" for k in ASSET_KINDS)
             + f" · {summary.get('edges', 0)} edge(s)"
             + (f" · {summary['relations']} typed relation(s)"
                if summary.get("relations") is not None else ""),
             "exploration: " + " · ".join(
                 f"{exploration.get(k, 0)} {k}(s)"
                 for k in EXPLORATION_KINDS)
             + (f" · {summary['unresolved_intents']} unresolved intent(s)"
                if summary.get("unresolved_intents") else ""),
             f"coverage: {cov.get('pct', 0)}% "
             f"({cov.get('cells_tested', 0)}/{cov.get('cells_total', 0)} "
             "endpoint×module cells)"]
    hunts = summary.get("hunts") or []
    if hunts:
        lines.append("hunts:")
        for h in hunts[:5]:
            lines.append(f"  {h['id']}  {h['target']}  [{h['status']}]")
    findings = summary.get("findings") or []
    if findings:
        lines.append("anchored findings:")
        for f in findings[:10]:
            lines.append(f"  [{f.get('status') or '?'}] {f.get('title')} "
                         f"→ {f.get('anchor') or f.get('endpoint') or ''}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Coverage-driven dispatch (pure, deterministic)
# --------------------------------------------------------------------------- #

def endpoint_paths(endpoints=None, surface=None) -> list[str]:
    """Normalized endpoint paths from a ctx, first-seen order."""
    out: list[str] = []
    for ep in endpoints or []:
        ref = (ep.get("path") or ep.get("url") or "") \
            if isinstance(ep, dict) else str(ep)
        path = normalize_path(ref)
        if path not in out:
            out.append(path)
    for item in surface or []:
        if isinstance(item, dict):
            path = normalize_path(item.get("path") or item.get("url") or "/")
            if path not in out:
                out.append(path)
    return out


def order_modules_untested_first(names: list[str], paths: list[str],
                                 covered: set) -> list[str]:
    """Modules with the most untested surface first; ties keep the
    original plan order (stable, deterministic). No prior coverage =
    plan order unchanged."""
    if not covered or not paths:
        return list(names)
    indexed = list(enumerate(names))

    def untested(item):
        _idx, name = item
        return sum(1 for p in paths if (p, name) not in covered)

    indexed.sort(key=lambda item: (-untested(item), item[0]))
    return [name for _idx, name in indexed]


def untested_paths_for(module: str, paths: list[str],
                       covered: set) -> list[str]:
    return [p for p in paths if (p, module) not in covered]


def filter_ctx_surface(endpoints, surface, keep_paths: set):
    """(endpoints, surface) narrowed to ``keep_paths`` (resume skip)."""
    kept_endpoints = []
    for ep in endpoints or []:
        ref = (ep.get("path") or ep.get("url") or "") \
            if isinstance(ep, dict) else str(ep)
        if normalize_path(ref) in keep_paths:
            kept_endpoints.append(ep)
    kept_surface = [item for item in (surface or [])
                    if isinstance(item, dict)
                    and normalize_path(item.get("path")
                                       or item.get("url") or "/")
                    in keep_paths]
    return kept_endpoints, kept_surface


def order_surface_untested_first(endpoints, surface, covered: set):
    """Endpoints/surface with least prior coverage first (stable)."""
    if not covered:
        return list(endpoints or []), list(surface or [])
    counts: dict[str, int] = {}
    for path, _module in covered:
        counts[path] = counts.get(path, 0) + 1

    def key_ep(item):
        idx, ep = item
        ref = (ep.get("path") or ep.get("url") or "") \
            if isinstance(ep, dict) else str(ep)
        return (counts.get(normalize_path(ref), 0), idx)

    def key_surface(item):
        idx, entry = item
        ref = (entry.get("path") or entry.get("url") or "/") \
            if isinstance(entry, dict) else "/"
        return (counts.get(normalize_path(ref), 0), idx)

    eps = [ep for _i, ep in sorted(enumerate(endpoints or []), key=key_ep)]
    surf = [s for _i, s in sorted(enumerate(surface or []),
                                  key=key_surface)]
    return eps, surf
