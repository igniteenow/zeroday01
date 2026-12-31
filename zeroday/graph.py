"""Lite dual graph — asset graph + exploration graph in one SQLite file.

Phase 4 of the Beat-ARTEX roadmap. The hunt's memory used to be a flat
knowledge store; this is the queryable structure underneath it:

* **Asset graph** — ``host`` / ``service`` / ``endpoint`` / ``param``
  nodes with edges (host→service→endpoint→param), deduped by primary
  key in the database, never by an LLM. Endpoint keys are method+path
  (query values never persist, so secret-shaped params cannot leak).
* **Exploration graph** — ``goal`` / ``intent`` / ``fact`` / ``finding``
  / ``coverage`` records, each anchored to an asset node, timestamped,
  and tied to a hunt id. Findings dedupe by stable ID; coverage cells
  dedupe by (endpoint, module).
* **Coverage** — computed, not asserted: tested (endpoint × module)
  cells over the full endpoint × registered-module grid for a target,
  with per-endpoint and per-module breakdowns. Coverage drives
  dispatch (untested-surface-first, deterministic tie-breaks) and
  ``--resume`` (already-covered endpoint+module pairs are skipped).

Storage is stdlib ``sqlite3`` at ``~/.zeroday/graph.db`` (override with
``ZERODAY_GRAPH_DB``, ``--graph-db``, or the constructor — tests always
use a temp path). ``ZERODAY_GRAPH=off`` disables graph writes entirely.
Everything stored is redacted first: credential-shaped keys/values,
URL userinfo/query secrets, and evidence bodies never enter the graph.
Graph failures never fail a hunt — callers wrap writes best-effort.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .findings import REDACTED, redact_text, redact_url

ASSET_KINDS = ("host", "service", "endpoint", "param")
EXPLORATION_KINDS = ("goal", "intent", "fact", "finding", "coverage")

_SECRET_KEYS = {
    "password", "passwd", "pwd", "secret", "api_key", "apikey", "api-key",
    "access_token", "refresh_token", "auth_token", "token", "session",
    "sessionid", "session_id", "private_key", "client_secret",
    "authorization", "cookie", "set-cookie", "x-api-key",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS hunts (
    id          TEXT PRIMARY KEY,
    target      TEXT NOT NULL,
    host        TEXT NOT NULL,
    goal        TEXT,
    status      TEXT NOT NULL DEFAULT 'open',
    started_at  REAL NOT NULL,
    finished_at REAL
);
CREATE TABLE IF NOT EXISTS asset_nodes (
    id          TEXT PRIMARY KEY,   -- kind:key, dedupe is the PK
    kind        TEXT NOT NULL,      -- host|service|endpoint|param
    key         TEXT NOT NULL,
    label       TEXT NOT NULL,
    host        TEXT NOT NULL DEFAULT '',
    attrs       TEXT NOT NULL DEFAULT '{}',
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS asset_edges (
    src         TEXT NOT NULL,
    dst         TEXT NOT NULL,
    kind        TEXT NOT NULL,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    PRIMARY KEY (src, dst, kind)
);
CREATE TABLE IF NOT EXISTS exploration (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    hunt_id     TEXT,
    kind        TEXT NOT NULL,      -- goal|intent|fact|finding|coverage
    anchor      TEXT,               -- asset node id
    title       TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '{}',
    status      TEXT NOT NULL DEFAULT '',
    dedupe_key  TEXT UNIQUE,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS coverage_cells (
    endpoint_id TEXT NOT NULL,      -- asset node id
    endpoint    TEXT NOT NULL,      -- normalized path
    module      TEXT NOT NULL,
    host        TEXT NOT NULL DEFAULT '',
    hunt_id     TEXT,
    status      TEXT NOT NULL DEFAULT 'tested',  -- tested|stalled
    findings    INTEGER NOT NULL DEFAULT 0,
    attempts    INTEGER NOT NULL DEFAULT 0,
    first_tested REAL NOT NULL,
    last_tested  REAL NOT NULL,
    PRIMARY KEY (endpoint_id, module)
);
CREATE INDEX IF NOT EXISTS idx_nodes_host_kind ON asset_nodes(host, kind);
CREATE INDEX IF NOT EXISTS idx_edges_src ON asset_edges(src);
CREATE INDEX IF NOT EXISTS idx_explore_kind ON exploration(kind, hunt_id);
CREATE INDEX IF NOT EXISTS idx_explore_anchor ON exploration(anchor);
CREATE INDEX IF NOT EXISTS idx_coverage_host ON coverage_cells(host, module);
CREATE TABLE IF NOT EXISTS module_runs (
    host        TEXT NOT NULL,
    module      TEXT NOT NULL,
    label       TEXT NOT NULL DEFAULT 'attack',
    surface     TEXT NOT NULL DEFAULT '[]',  -- JSON sorted dispatched paths
    authenticated INTEGER NOT NULL DEFAULT 0,
    status      TEXT NOT NULL DEFAULT 'done', -- done|stalled
    findings    INTEGER NOT NULL DEFAULT 0,
    hunt_id     TEXT,
    updated_at  REAL NOT NULL,
    PRIMARY KEY (host, module, label, authenticated)
);
"""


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

    # ------------------------------------------------------------- hunts

    def start_hunt(self, target: str, goal: str | None = None,
                   hunt_id: str | None = None) -> str:
        hunt_id = hunt_id or ("hunt-" + uuid.uuid4().hex[:12])
        now = time.time()
        self._conn.execute(
            "INSERT INTO hunts (id, target, host, goal, status, started_at) "
            "VALUES (?, ?, ?, ?, 'open', ?) "
            "ON CONFLICT(id) DO UPDATE SET target=excluded.target, "
            "host=excluded.host, goal=COALESCE(excluded.goal, hunts.goal)",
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
        self._conn.execute(
            "UPDATE hunts SET status=?, finished_at=? WHERE id=?",
            (status, time.time(), hunt_id))
        self._conn.execute(
            "UPDATE exploration SET status=?, updated_at=? "
            "WHERE dedupe_key=?", (status, time.time(), f"goal:{hunt_id}"))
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
            "first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen, "
            "label=excluded.label, attrs=excluded.attrs",
            (node_id, kind, key, _scrub_text(label or key),
             (host or "").lower(), _json(merged), now, now))
        if commit:
            self._conn.commit()
        return node_id

    def record_edge(self, src: str, dst: str, kind: str,
                    commit: bool = True) -> None:
        now = time.time()
        self._conn.execute(
            "INSERT INTO asset_edges (src, dst, kind, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(src, dst, kind) "
            "DO UPDATE SET last_seen=excluded.last_seen",
            (src, dst, kind, now, now))
        if commit:
            self._conn.commit()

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
                           commit: bool = True) -> int:
        if kind not in EXPLORATION_KINDS:
            raise ValueError(f"unknown exploration kind {kind!r}")
        now = time.time()
        title = _scrub_text(str(title or ""))[:500]
        if dedupe_key:
            self._conn.execute(
                "INSERT INTO exploration (hunt_id, kind, anchor, title, "
                "detail, status, dedupe_key, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(dedupe_key) DO UPDATE SET "
                "hunt_id=COALESCE(excluded.hunt_id, exploration.hunt_id), "
                "anchor=COALESCE(excluded.anchor, exploration.anchor), "
                "title=excluded.title, detail=excluded.detail, "
                "status=excluded.status, updated_at=excluded.updated_at",
                (hunt_id, kind, anchor, title, _json(detail), status,
                 dedupe_key, now, now))
            if commit:
                self._conn.commit()
            row = self._conn.execute(
                "SELECT id FROM exploration WHERE dedupe_key=?",
                (dedupe_key,)).fetchone()
            return int(row["id"]) if row else 0
        cur = self._conn.execute(
            "INSERT INTO exploration (hunt_id, kind, anchor, title, "
            "detail, status, dedupe_key, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)",
            (hunt_id, kind, anchor, title, _json(detail), status, now, now))
        if commit:
            self._conn.commit()
        return int(cur.lastrowid or 0)

    def record_fact(self, title: str, *, anchor=None, hunt_id=None,
                    detail=None, status="confirmed",
                    dedupe_key=None) -> int:
        return self.record_exploration(
            "fact", title, anchor=anchor, hunt_id=hunt_id, detail=detail,
            status=status, dedupe_key=dedupe_key)

    def record_intent(self, title: str, *, anchor=None, hunt_id=None,
                      detail=None, status="open", dedupe_key=None) -> int:
        return self.record_exploration(
            "intent", title, anchor=anchor, hunt_id=hunt_id, detail=detail,
            status=status, dedupe_key=dedupe_key)

    def record_finding(self, finding, *, target: str = "",
                       hunt_id: str | None = None) -> int:
        """Anchor a finding to its endpoint node. Title/severity/
        classification/stable-id only — evidence bodies and credentials
        never enter the graph."""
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
        return self.record_exploration(
            "finding", getattr(finding, "title", "?"), anchor=anchor,
            hunt_id=hunt_id,
            detail={"stable_id": stable,
                    "severity": getattr(finding, "severity", "info"),
                    "classification": getattr(finding, "classification", ""),
                    "confidence": getattr(finding, "confidence", ""),
                    "category": getattr(finding, "category", ""),
                    "endpoint": normalize_path(endpoint_ref),
                    "tags": [t for t in (getattr(finding, "tags", []) or [])
                             if not str(t).startswith("gate:")]},
            status=getattr(finding, "classification", "")
            or getattr(finding, "confidence", ""),
            dedupe_key=f"finding:{host}:{stable}" if stable else None)

    def search_exploration(self, query: str, limit: int = 50) -> list[dict]:
        """Cross-worker trace search over exploration records (goals,
        intents, facts, findings, coverage): what sibling workers and
        prior hunts already did, source-tagged for the unified search."""
        like = f"%{query}%"
        rows = self._conn.execute(
            "SELECT hunt_id, kind, anchor, title, detail, status, updated_at"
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
            })
        return out

    # ------------------------------------------------------------ coverage

    def record_coverage(self, target: str, endpoint_ref: str, module: str,
                        *, hunt_id: str | None = None,
                        status: str = "tested", findings: int = 0,
                        method: str = "GET", commit: bool = True) -> None:
        host = host_of(target)
        path = normalize_path(endpoint_ref)
        node = self.endpoint_node(target, path, method, source="coverage",
                                  commit=False)
        now = time.time()
        self._conn.execute(
            "INSERT INTO coverage_cells (endpoint_id, endpoint, module, "
            "host, hunt_id, status, findings, attempts, first_tested, "
            "last_tested) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?) "
            "ON CONFLICT(endpoint_id, module) DO UPDATE SET "
            "hunt_id=COALESCE(excluded.hunt_id, coverage_cells.hunt_id), "
            "status=excluded.status, "
            "findings=MAX(coverage_cells.findings, excluded.findings), "
            "attempts=coverage_cells.attempts + 1, "
            "last_tested=excluded.last_tested",
            (node, path, module, host, hunt_id, status,
             int(findings or 0), now, now))
        self.record_exploration(
            "coverage", f"{module} tested {path}", anchor=node,
            hunt_id=hunt_id, status=status,
            detail={"module": module, "endpoint": path,
                    "findings": int(findings or 0)},
            dedupe_key=f"coverage:{host}:{path}:{module}", commit=False)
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
        surface = sorted({normalize_path(p) for p in (paths or [])})
        # Merge with any prior surface: coverage only grows.
        prior = self.module_run(target, module, label=label,
                                authenticated=authenticated)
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
                "SELECT title, anchor, status, detail, updated_at "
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
                             "status": r["status"], **detail})
        return {"path": str(self.path), "target": redact_url(target)
                if target else None, "host": host,
                "nodes": node_counts, "edges": edges,
                "exploration": exploration, "hunts": hunts,
                "findings": findings,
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
             + f" · {summary.get('edges', 0)} edge(s)",
             "exploration: " + " · ".join(
                 f"{exploration.get(k, 0)} {k}(s)"
                 for k in EXPLORATION_KINDS),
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
