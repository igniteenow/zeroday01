"""Scorecard #14: dual-graph richness.

Typed relations (asset/asset, asset/exploration, finding-endpoint/
param/identity, intent-finding, fact supports/refutes, chains),
CHECK-constrained state machines with trigger-enforced transitions,
v1->v2 migration, stable content-hash anchors, query API (neighbors,
path, surface x risk x actor coverage, frontier, unresolved intents,
findings by endpoint/identity) and JSON/DOT coverage-viz export.
Localhost/demo data only.
"""
import json
import sqlite3

import pytest

from zeroday.findings import Evidence, Finding
from zeroday.graph import (RELATION_TYPES, DualGraph, content_anchor,
                           exploration_ref)
from zeroday.graph_export import export_dot, export_json, write_export

TARGET = "http://127.0.0.1:5001"
HOST = "127.0.0.1"


def _finding(title="SQL injection", endpoint="/search?q=1",
             classification="confirmed", tags=None, category="injection"):
    f = Finding(
        title=title, severity="critical", category=category,
        endpoint=f"{TARGET}{endpoint}", description="d",
        remediation="r", confidence="confirmed",
        evidence=Evidence(method="GET", url=f"{TARGET}{endpoint}",
                          status=200, response_body="error"),
        tags=list(tags or []))
    f.classification = classification
    return f


def _seed(graph, hunt_id=None):
    hunt = graph.start_hunt(TARGET, goal="hunt demo", hunt_id=hunt_id)
    graph.record_surface(
        TARGET, endpoints=["/", "/search?q=hello"],
        surface=[{"method": "POST", "path": "/login",
                  "params": ["email"]}])
    intent = graph.record_intent(
        "attack module sqli", anchor=f"host:{HOST}", hunt_id=hunt,
        detail={"module": "sqli"}, dedupe_key=f"intent:{hunt}:sqli")
    finding = _finding()
    fid = graph.record_finding(finding, target=TARGET, hunt_id=hunt,
                               identity="userA", module="sqli")
    return hunt, intent, finding, fid


# ------------------------------------------------------------------ edges

def test_typed_relations_all_families(tmp_path):
    with DualGraph(tmp_path / "g.db") as g:
        hunt, intent, finding, fid = _seed(g)
        fref = g.exploration_anchor(fid)
        rels = {(r["src"], r["rel"], r["dst"]) for r in g.relations()}
        # asset <-> asset
        assert (f"host:{HOST}", "hosts",
                f"service:http://{HOST}:5001") in rels
        assert any(r[1] == "serves" and r[2].endswith("GET /search")
                   for r in rels)
        assert any(r[1] == "has_param" and r[2].endswith("?q")
                   for r in rels)
        # exploration -> asset
        assert (fref, "anchored_to",
                f"endpoint:{HOST} GET /search") in rels
        assert (g.exploration_anchor(intent), "targets",
                f"host:{HOST}") in rels
        # finding -> endpoint / param / identity
        assert (fref, "found_on", f"endpoint:{HOST} GET /search") in rels
        assert (fref, "found_in_param",
                f"param:{HOST} GET /search ?q") in rels
        assert (fref, "observed_as", f"identity:{HOST} userA") in rels
        # intent -> finding (via module match)
        assert (g.exploration_anchor(intent), "produced", fref) in rels
        # fact supports / refutes
        g.record_fact("error-based oracle reproduced", hunt_id=hunt,
                      supports=fref, dedupe_key="fact:oracle")
        g.record_fact("WAF blocks quote payloads", hunt_id=hunt,
                      refutes=fid, dedupe_key="fact:waf")
        rels = {(r["src"], r["rel"], r["dst"]) for r in g.relations()}
        assert any(r[1] == "supports" and r[2] == fref for r in rels)
        assert any(r[1] == "refutes" and r[2] == fref for r in rels)
        # coverage -> endpoint + identity
        g.record_coverage(TARGET, "/search", "sqli", hunt_id=hunt,
                          actor="userA")
        rels = {(r["src"], r["rel"], r["dst"]) for r in g.relations()}
        assert any(r[1] == "covers"
                   and r[2] == f"endpoint:{HOST} GET /search"
                   for r in rels)
        assert any(r[1] == "observed_as"
                   and r[2] == f"identity:{HOST} userA" for r in rels)
        # summary exposes the typed layer
        summary = g.summary(TARGET)
        assert summary["relations"] == len(g.relations())
        assert summary["relations_by_type"]["found_on"] == 1
        assert summary["nodes"]["identity"] == 1
        assert summary["schema_version"] == 2


def test_chain_relations_and_tag_linking(tmp_path):
    with DualGraph(tmp_path / "g.db") as g:
        hunt = g.start_hunt(TARGET)
        parent = _finding("IDOR on profile", "/api/users/1?id=1",
                          category="authz")
        pid = g.record_finding(parent, target=TARGET, hunt_id=hunt)
        child = _finding("Admin via chained IDOR", "/admin",
                         category="authz",
                         tags=[f"chain:{parent.stable_id}"])
        cid = g.record_finding(child, target=TARGET, hunt_id=hunt)
        rels = {(r["src"], r["rel"], r["dst"]) for r in g.relations()}
        assert (g.exploration_anchor(cid), "chained_from",
                g.exploration_anchor(pid)) in rels
        chain = g.record_chain([pid, cid], title="IDOR -> admin chain",
                               hunt_id=hunt)
        assert chain["chain"].startswith("exp:finding:")
        rels = {(r["src"], r["rel"], r["dst"]) for r in g.relations()}
        assert (g.exploration_anchor(pid), "chain_link",
                g.exploration_anchor(cid)) in rels
        assert (chain["chain"], "chained_from",
                g.exploration_anchor(pid)) in rels
        assert (chain["chain"], "chained_from",
                g.exploration_anchor(cid)) in rels
        with pytest.raises(ValueError):
            g.record_chain([pid], title="too short")
        with pytest.raises(ValueError):
            g.record_chain([pid, f"host:{HOST}"])


def test_link_validation_and_legacy_edge(tmp_path):
    with DualGraph(tmp_path / "g.db") as g:
        hunt, intent, finding, fid = _seed(g)
        with pytest.raises(ValueError):
            g.link(f"host:{HOST}", f"host:{HOST}", "teleports_to")
        with pytest.raises(ValueError):  # supports must come from a fact
            g.link(f"endpoint:{HOST} GET /search",
                   g.exploration_anchor(fid), "supports")
        with pytest.raises(ValueError):  # found_on must land on endpoint
            g.link(g.exploration_anchor(fid), f"host:{HOST}", "found_on")
        fact = g.record_fact("oracle", hunt_id=hunt,
                             dedupe_key="fact:self")
        with pytest.raises(ValueError):  # no self-support
            g.link(fact, fact, "supports")
        # Legacy free-form asset edge still works, stays out of relations.
        g.record_edge(f"host:{HOST}", f"endpoint:{HOST} GET /search",
                      "custom_legacy_kind")
        assert not g.relations(rel="hosts", src=f"endpoint:{HOST} GET /")
        assert all(r["rel"] in RELATION_TYPES for r in g.relations())
        # Typed asset link dual-writes the legacy table.
        g.link(f"endpoint:{HOST} GET /search",
               f"endpoint:{HOST} POST /login", "links_to")
        assert g.relations(rel="links_to")
        assert g.summary(TARGET)["edges"] >= 1


# ----------------------------------------------------------------- anchors

def test_stable_content_hash_anchors(tmp_path):
    anchors = []
    for name in ("a.db", "b.db"):
        with DualGraph(tmp_path / name) as g:
            hunt, intent, finding, fid = _seed(g, hunt_id="hunt-fixed")
            anchors.append((
                g.anchor_of(f"endpoint:{HOST} GET /search"),
                g.anchor_of(fid),
                g.anchor_of(intent),
                g.exploration_anchor(fid)))
    # Same identity content in a fresh DB -> identical anchors.
    assert anchors[0] == anchors[1]
    assert anchors[0][3] == exploration_ref("finding", anchors[0][1])
    assert content_anchor("endpoint", f"{HOST} GET /search") \
        == anchors[0][0]
    with DualGraph(tmp_path / "a.db") as g:
        # Title/status edits under a dedupe key never move the anchor.
        before = g.anchor_of(f"intent:{'x'}:sqli")  # unknown -> ''
        assert before == ""
        rows = g.unresolved_intents(target=TARGET)
        intent_ref = rows[0]["ref"]
        g.record_intent("renamed intent", status="running",
                        dedupe_key=rows[0]["dedupe_key"])
        assert g.resolve_ref(rows[0]["dedupe_key"]) == intent_ref
        # Resolution by bare hash, dedupe key, and numeric id agree.
        assert g.resolve_ref(rows[0]["anchor_hash"]) == intent_ref
        assert g.resolve_ref(rows[0]["id"]) == intent_ref
        # Different content -> different anchor.
        other = g.record_fact("a different fact", dedupe_key="fact:other")
        assert g.anchor_of(other) != rows[0]["anchor_hash"]


# ------------------------------------------------------------ state machines

def test_state_machine_rejection(tmp_path):
    with DualGraph(tmp_path / "g.db") as g:
        hunt = g.start_hunt(TARGET)
        with pytest.raises(ValueError):
            g.record_intent("x", status="bogus", hunt_id=hunt)
        with pytest.raises(ValueError):
            g.record_coverage(TARGET, "/", "sqli", status="bogus")
        with pytest.raises(ValueError):
            g.record_module_run(TARGET, "sqli", ["/"], status="bogus")
        with pytest.raises(ValueError):
            g.finish_hunt(hunt, status="bogus")
        # Legal walk, then illegal jump out of a terminal-ish state.
        g.record_intent("attack sqli", status="open", hunt_id=hunt,
                        dedupe_key="intent:t:sqli")
        g.record_intent("attack sqli", status="running", hunt_id=hunt,
                        dedupe_key="intent:t:sqli")
        g.record_intent("attack sqli", status="done", hunt_id=hunt,
                        dedupe_key="intent:t:sqli")
        with pytest.raises(ValueError):
            g.record_intent("attack sqli", status="stalled",
                            hunt_id=hunt, dedupe_key="intent:t:sqli")
        # Reopen is legal.
        g.record_intent("attack sqli", status="open", hunt_id=hunt,
                        dedupe_key="intent:t:sqli")
        # Finding lifecycle: lead -> confirmed -> fixed -> regressed,
        # but lead -> fixed (never proven) is rejected.
        fid = g.record_finding(
            _finding(classification="lead"), target=TARGET, hunt_id=hunt)
        with pytest.raises(ValueError):
            g.set_status(fid, "fixed")
        assert g.set_status(fid, "confirmed")["status"] == "confirmed"
        assert g.set_status(fid, "fixed")["previous_status"] == "confirmed"
        assert g.set_status(fid, "regressed")["status"] == "regressed"
        with pytest.raises(ValueError):
            g.set_status(fid, "hardening")
        # Legacy aliases normalize instead of crashing.
        iid = g.record_intent("legacy", status="completed", hunt_id=hunt,
                              dedupe_key="intent:t:legacy")
        assert g._node_descriptor(g.exploration_anchor(iid))["status"] \
            == "done"
        # Retest fact states are in-vocabulary.
        g.record_fact("retest ZD-x: fixed", status="fixed",
                      dedupe_key="retest:x:1")


def test_check_constraints_and_triggers_raw_sql(tmp_path):
    path = tmp_path / "g.db"
    with DualGraph(path) as g:
        hunt, intent, finding, fid = _seed(g)
        g.record_intent("attack module sqli", status="done",
                        hunt_id=hunt, dedupe_key=f"intent:{hunt}:sqli")
    conn = sqlite3.connect(str(path))
    # CHECK: bogus finding status cannot be inserted by raw SQL.
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO exploration (kind, title, status, created_at,"
            " updated_at) VALUES ('finding', 'x', 'bogus', 0, 0)")
    conn.rollback()
    # CHECK: bogus relation type.
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO relations (src, dst, rel, first_seen, last_seen)"
            " VALUES ('a', 'b', 'teleports_to', 0, 0)")
    conn.rollback()
    # CHECK: bogus asset kind / coverage status.
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO asset_nodes (id, kind, key, label, first_seen,"
            " last_seen) VALUES ('widget:x', 'widget', 'x', 'x', 0, 0)")
    conn.rollback()
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO coverage_cells (endpoint_id, endpoint, module,"
            " status, first_tested, last_tested)"
            " VALUES ('e', '/', 'sqli', 'bogus', 0, 0)")
    conn.rollback()
    # Trigger: illegal transition done -> stalled rejected by the DB.
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "UPDATE exploration SET status='stalled'"
            " WHERE kind='intent' AND status='done'")
    conn.rollback()
    # Trigger: exploration kind is immutable.
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "UPDATE exploration SET kind='fact' WHERE kind='intent'")
    conn.rollback()
    conn.close()


# ---------------------------------------------------------------- migration

_V1_SCHEMA = """
CREATE TABLE hunts (id TEXT PRIMARY KEY, target TEXT NOT NULL,
    host TEXT NOT NULL, goal TEXT,
    status TEXT NOT NULL DEFAULT 'open', started_at REAL NOT NULL,
    finished_at REAL);
CREATE TABLE asset_nodes (id TEXT PRIMARY KEY, kind TEXT NOT NULL,
    key TEXT NOT NULL, label TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '', attrs TEXT NOT NULL DEFAULT '{}',
    first_seen REAL NOT NULL, last_seen REAL NOT NULL);
CREATE TABLE asset_edges (src TEXT NOT NULL, dst TEXT NOT NULL,
    kind TEXT NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
    PRIMARY KEY (src, dst, kind));
CREATE TABLE exploration (id INTEGER PRIMARY KEY AUTOINCREMENT,
    hunt_id TEXT, kind TEXT NOT NULL, anchor TEXT, title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT '',
    dedupe_key TEXT UNIQUE, created_at REAL NOT NULL,
    updated_at REAL NOT NULL);
CREATE TABLE coverage_cells (endpoint_id TEXT NOT NULL,
    endpoint TEXT NOT NULL, module TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '', hunt_id TEXT,
    status TEXT NOT NULL DEFAULT 'tested',
    findings INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    first_tested REAL NOT NULL, last_tested REAL NOT NULL,
    PRIMARY KEY (endpoint_id, module));
CREATE TABLE module_runs (host TEXT NOT NULL, module TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT 'attack',
    surface TEXT NOT NULL DEFAULT '[]',
    authenticated INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'done',
    findings INTEGER NOT NULL DEFAULT 0, hunt_id TEXT,
    updated_at REAL NOT NULL,
    PRIMARY KEY (host, module, label, authenticated));
"""


def _make_v1_db(path):
    conn = sqlite3.connect(str(path))
    conn.executescript(_V1_SCHEMA)
    conn.execute("INSERT INTO hunts VALUES ('h1', ?, ?, 'goal',"
                 " 'completed', 1, 2)", (TARGET, HOST))
    conn.execute("INSERT INTO hunts VALUES ('h2', ?, ?, NULL,"
                 " 'weird-status', 1, 2)", (TARGET, HOST))
    for node_id, kind, key in [
            (f"host:{HOST}", "host", HOST),
            (f"service:http://{HOST}:5001", "service",
             f"http://{HOST}:5001"),
            (f"endpoint:{HOST} GET /search", "endpoint",
             f"{HOST} GET /search"),
            (f"param:{HOST} GET /search ?q", "param",
             f"{HOST} GET /search ?q"),
            ("widget:x", "widget", "x")]:
        conn.execute(
            "INSERT INTO asset_nodes VALUES (?, ?, ?, ?, ?, '{}', 1, 1)",
            (node_id, kind, key, key, HOST))
    conn.execute("INSERT INTO asset_edges VALUES (?, ?, 'hosts', 1, 1)",
                 (f"host:{HOST}", f"service:http://{HOST}:5001"))
    conn.execute("INSERT INTO asset_edges VALUES (?, ?, 'serves', 1, 1)",
                 (f"service:http://{HOST}:5001",
                  f"endpoint:{HOST} GET /search"))
    conn.execute(
        "INSERT INTO asset_edges VALUES (?, ?, 'custom_legacy', 1, 1)",
        (f"host:{HOST}", f"endpoint:{HOST} GET /search"))
    rows = [
        ("h1", "goal", f"host:{HOST}", "hunt demo", "{}", "completed",
         "goal:h1"),
        ("h1", "intent", f"host:{HOST}", "attack module sqli",
         '{"module": "sqli"}', "pending", "intent:h1:sqli"),
        ("h1", "intent", f"host:{HOST}", "attack module xss", "{}",
         "done", "intent:h1:xss"),
        ("h1", "fact", f"host:{HOST}", "fingerprint: demo", "{}",
         "observed", "fact:fp:h1"),
        ("h1", "finding", f"endpoint:{HOST} GET /search",
         "SQL injection",
         '{"stable_id": "ZD-abc", "module": "sqli",'
         ' "endpoint": "/search", "severity": "critical"}',
         "confirmed", "finding:127.0.0.1:ZD-abc"),
        ("h1", "finding", None, "mystery", "{}", "whatever", None),
        ("h1", "note", None, "unknown kind row", "{}", "", None),
        ("h1", "coverage", f"endpoint:{HOST} GET /search",
         "sqli tested /search", '{"module": "sqli"}', "tested",
         "coverage:127.0.0.1:/search:sqli"),
    ]
    for hunt_id, kind, anchor, title, detail, status, dedupe in rows:
        conn.execute(
            "INSERT INTO exploration (hunt_id, kind, anchor, title,"
            " detail, status, dedupe_key, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1)",
            (hunt_id, kind, anchor, title, detail, status, dedupe))
    conn.execute(
        "INSERT INTO coverage_cells VALUES (?, '/search', 'sqli', ?,"
        " 'h1', 'tested', 1, 2, 1, 1)",
        (f"endpoint:{HOST} GET /search", HOST))
    conn.execute(
        "INSERT INTO coverage_cells VALUES (?, '/search', 'xss', ?,"
        " 'h1', 'mystery', 0, 1, 1, 1)",
        (f"endpoint:{HOST} GET /search", HOST))
    conn.execute(
        "INSERT INTO module_runs VALUES (?, 'sqli', 'attack',"
        " '[\"/search\"]', 0, 'done', 1, 'h1', 1)", (HOST,))
    conn.execute(
        "INSERT INTO module_runs VALUES (?, 'xss', 'attack', '[]', 0,"
        " 'mystery', 0, 'h1', 1)", (HOST,))
    conn.commit()
    conn.close()


def test_migration_v1_to_v2(tmp_path):
    path = tmp_path / "legacy.db"
    _make_v1_db(path)
    with DualGraph(path) as g:
        summary = g.summary(TARGET)
        # Data preserved; unknown-kind rows dropped, not crashed on.
        assert summary["nodes"]["host"] == 1
        assert summary["nodes"]["endpoint"] == 1
        assert summary["exploration"]["finding"] == 2
        assert summary["exploration"]["intent"] == 2
        assert summary["hunts"][0]["status"] in ("completed",)
        # Resume semantics preserved: only the tested cell counts.
        assert g.covered_pairs(TARGET) == {("/search", "sqli")}
        # Statuses normalized to nearest legal state, never upgraded.
        intents = {i["title"]: i["status"]
                   for i in g.unresolved_intents(target=TARGET)}
        assert intents == {"attack module sqli": "open"}  # pending->open
        findings = g.findings_by_endpoint("/search", target=TARGET)
        assert [f["stable_id"] for f in findings] == ["ZD-abc"]
        assert findings[0]["status"] == "confirmed"
        assert findings[0]["anchor_hash"]
        # Relations backfilled from edges + anchors + intent module.
        rels = {(r["src"], r["rel"], r["dst"]) for r in g.relations()}
        assert (f"host:{HOST}", "hosts",
                f"service:http://{HOST}:5001") in rels
        assert any(r[1] == "found_on" for r in rels)
        assert any(r[1] == "covers" for r in rels)
        assert any(r[1] == "produced" for r in rels)
        assert all(r[1] in RELATION_TYPES for r in rels)
        # Legacy custom edge preserved in asset_edges only.
        assert summary["edges"] == 3
        # Module-run mystery status -> stalled (resume will not skip).
        assert g.module_run(TARGET, "xss")["status"] == "stalled"
        assert g.module_run(TARGET, "sqli")["status"] == "done"
        rel_count = len(g.relations())
    conn = sqlite3.connect(str(path))
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
    # Unknown coverage status -> untested (never counted as tested).
    assert conn.execute(
        "SELECT status FROM coverage_cells WHERE module='xss'"
    ).fetchone()[0] == "untested"
    # CHECKs live after migration.
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO exploration (kind, title, status, created_at,"
            " updated_at) VALUES ('intent', 'x', 'bogus', 0, 0)")
    conn.rollback()
    conn.close()
    # Reopen is idempotent: no duplicate relations, same anchors.
    with DualGraph(path) as g:
        assert len(g.relations()) == rel_count
        assert g.findings_by_endpoint("/search", target=TARGET)[0][
            "anchor_hash"] == findings[0]["anchor_hash"]
        # Migrated graph keeps accepting v2 writes.
        g.record_coverage(TARGET, "/search", "xss", actor="userA")
        assert g.coverage_matrix(
            TARGET, modules=["xss"], actors=["userA"])["pct"] == 100.0


# ------------------------------------------------------------------ queries

def test_neighbors_and_path(tmp_path):
    with DualGraph(tmp_path / "g.db") as g:
        hunt, intent, finding, fid = _seed(g)
        endpoint = f"endpoint:{HOST} GET /search"
        hood = g.neighbors(endpoint, depth=1)
        kinds = {n["kind"] for n in hood["nodes"]}
        assert {"endpoint", "service", "param", "finding"} <= kinds
        assert hood["root"] == endpoint
        out = g.neighbors(g.exploration_anchor(fid), direction="out")
        assert {e["rel"] for e in out["edges"]} >= {
            "found_on", "found_in_param", "observed_as", "anchored_to"}
        only = g.neighbors(endpoint, rel="found_on", direction="in")
        assert [n["kind"] for n in only["nodes"]] == ["endpoint",
                                                      "finding"]
        # intent -> finding -> endpoint, directed.
        p = g.find_path(intent, endpoint)
        assert p["found"] and p["length"] == 2
        assert [e["rel"] for e in p["edges"]] == ["produced", "found_on"]
        # Reverse is not a directed path, but is undirected.
        assert not g.find_path(endpoint, intent)["found"]
        assert g.find_path(endpoint, intent, undirected=True)["length"] == 2
        # host -> service -> endpoint chain.
        assert g.find_path(f"host:{HOST}", endpoint)["length"] == 2
        assert g.find_path(endpoint, endpoint)["length"] == 0
        with pytest.raises(ValueError):
            g.neighbors(endpoint, direction="sideways")


def test_coverage_matrix_frontier_unresolved(tmp_path):
    with DualGraph(tmp_path / "g.db") as g:
        hunt, intent, finding, fid = _seed(g)
        g.record_coverage(TARGET, "/search", "sqli", hunt_id=hunt)
        g.record_coverage(TARGET, "/search", "sqli", hunt_id=hunt,
                          actor="userA")
        g.record_coverage(TARGET, "/", "sqli", hunt_id=hunt,
                          status="stalled", actor="userA")
        matrix = g.coverage_matrix(TARGET, modules=["sqli", "xss"],
                                   actors=["anon", "userA"])
        # 3 surface paths x 2 risks x 2 actors
        assert matrix["cells_total"] == 12
        assert matrix["cells_tested"] == 2
        assert matrix["counts"]["stalled"] == 1
        assert matrix["by_actor"]["userA"]["tested"] == 1
        assert matrix["by_risk"]["xss"]["pct"] == 0.0
        cell = next(c for c in matrix["cells"]
                    if c["endpoint"] == "/search"
                    and c["risk"] == "sqli" and c["actor"] == "userA")
        assert cell["status"] == "tested"
        frontier = g.frontier(TARGET, modules=["sqli", "xss"],
                              actors=["anon", "userA"])
        assert frontier["cells_open"] == 10  # 12 - 2 tested
        assert frontier["cells"][0]["status"] == "untested"
        assert frontier["unresolved_intent_count"] == 1
        assert frontier["unresolved_intents"][0]["title"] \
            == "attack module sqli"
        # Completing the intent removes it from the frontier queue.
        g.record_intent("attack module sqli", status="done",
                        hunt_id=hunt, dedupe_key=f"intent:{hunt}:sqli")
        assert g.unresolved_intents(target=TARGET) == []
        # Legacy coverage() semantics unchanged by actor cells.
        cov = g.coverage(TARGET, modules=["sqli", "xss"])
        assert cov["cells_tested"] == 1  # only /search x sqli


def test_findings_by_endpoint_and_identity(tmp_path):
    with DualGraph(tmp_path / "g.db") as g:
        hunt, intent, finding, fid = _seed(g)
        other = _finding("XSS", "/search?q=<script>",
                         classification="lead", category="xss")
        g.record_finding(other, target=TARGET, hunt_id=hunt,
                         identity="admin")
        by_ep = g.findings_by_endpoint("/search", target=TARGET)
        assert {f["title"] for f in by_ep} == {"SQL injection", "XSS"}
        assert g.findings_by_endpoint("/nope", target=TARGET) == []
        by_id = g.findings_by_identity("userA", target=TARGET)
        assert [f["title"] for f in by_id] == ["SQL injection"]
        assert by_id[0]["identity"] == "userA"
        assert [f["title"] for f in
                g.findings_by_identity("admin")] == ["XSS"]
        assert g.findings_by_identity("nobody") == []


# ---------------------------------------------------------------------- viz

def test_export_json_and_dot(tmp_path):
    with DualGraph(tmp_path / "g.db") as g:
        hunt, intent, finding, fid = _seed(g)
        g.record_coverage(TARGET, "/search", "sqli", hunt_id=hunt)
        g.record_fact('quote " and \\ backslash', hunt_id=hunt,
                      dedupe_key="fact:quote")
        export = g.export_graph(TARGET)
        assert export["schema_version"] == 2
        assert export["summary"]["nodes"] == len(export["nodes"])
        assert export["summary"]["edges"] == len(export["edges"])
        assert export["summary"]["edges_by_rel"]["found_on"] == 1
        assert export["summary"]["unresolved_intents"] == 1
        endpoint = next(n for n in export["nodes"]
                        if n.get("ref") == f"endpoint:{HOST} GET /search")
        assert endpoint["coverage_pct"] > 0
        assert export["coverage"]["by_actor"]
        # JSON round-trips.
        parsed = json.loads(g.export_json(TARGET))
        assert parsed["summary"] == export["summary"]
        assert json.loads(export_json(g, TARGET))["host"] == HOST
        # DOT: structure, coverage shading, escaped labels.
        dot = g.export_dot(TARGET)
        assert dot.startswith("digraph dual_graph {")
        assert dot.rstrip().endswith("}")
        assert 'label="found_on"' in dot
        assert "coverage" in dot and "fillcolor=" in dot
        assert '\\"' in dot  # quote in fact title escaped
        assert export_dot(g, TARGET) == dot
        # write_export both formats + bad format rejected.
        jp = write_export(g, tmp_path / "out" / "graph.json",
                          target=TARGET)
        assert json.loads(jp.read_text())["host"] == HOST
        dp = write_export(g, tmp_path / "out" / "graph.dot", fmt="dot",
                          target=TARGET)
        assert dp.read_text().startswith("digraph")
        with pytest.raises(ValueError):
            write_export(g, tmp_path / "x", fmt="png")
        # Hunt-filtered export keeps that hunt's exploration nodes.
        hunt_export = g.export_graph(TARGET, hunt_id=hunt)
        assert any(n["kind"] == "finding"
                   for n in hunt_export["nodes"])
        empty = g.export_graph(TARGET, hunt_id="hunt-nope")
        assert not any(n["kind"] == "finding" for n in empty["nodes"])
