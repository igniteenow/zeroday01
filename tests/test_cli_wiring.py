"""CLI + chat wiring for planner steering, graph export, proxy rules
and evidence verification.

Hermetic: HOME and every ZERODAY_* state path point into tmp_path
(conftest already redirects Path.home); no network, no live proxy
(the --target path is exercised with a fake RecordingProxy).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import sys

import pytest

from zeroday import cli
from zeroday.agent_chat import AgentChat, parse_intent
from zeroday.graph import DualGraph
from zeroday.planner import TodoStore
from zeroday.traffic import EvidenceBlobStore, TrafficStore

_STATE_ENVS = ("ZERODAY_PLANNER_DB", "ZERODAY_GRAPH_DB",
               "ZERODAY_TRAFFIC_DB", "ZERODAY_TRAFFIC_BLOB_DIR",
               "ZERODAY_PROXY_RULES", "ZERODAY_AGENT_CHAT_APPROVAL")


@pytest.fixture(autouse=True)
def _state_env(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in _STATE_ENVS:
        monkeypatch.delenv(name, raising=False)
    # Approval prompts must never block on a real terminal.
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    return tmp_path


def run_cli(capsys, argv):
    rc = cli._main_impl(argv)
    out, err = capsys.readouterr()
    return rc, out, err


def seed_planner(db=None):
    store = TodoStore(db)
    hi, _ = store.add_intent("hunt-1", "schema_dump", title="dump schema",
                             endpoint="/login?next=/x", priority=80,
                             host="127.0.0.1")
    lo, _ = store.add_intent("hunt-2", "frontier", endpoint="/admin",
                             priority=10)
    store.close()
    return hi, lo


def seed_graph(db=None):
    graph = DualGraph(db)
    hunt_id = graph.start_hunt("http://127.0.0.1:5001")
    graph.record_asset("endpoint", "GET /login", host="127.0.0.1")
    graph.close()
    return hunt_id


def seed_traffic(db=None):
    store = TrafficStore(db)
    ex = store.record(method="GET", url="http://127.0.0.1/login",
                      status=200, response_body="ok")
    store.close()
    return ex


def make_ctl(tmp_path, **kw):
    kw.setdefault("session_dir", False)
    kw.setdefault("out_dir", str(tmp_path / "chat-out"))
    return AgentChat(**kw)


# --------------------------------------------------------------------- #
# zeroday planner
# --------------------------------------------------------------------- #

def test_planner_list_empty_and_seeded(tmp_path, capsys):
    rc, out, _ = run_cli(capsys, ["planner", "list"])
    assert rc == 0 and "No planner intents" in out
    assert str(tmp_path / ".zeroday" / "planner.db") in out

    hi, lo = seed_planner()
    rc, out, _ = run_cli(capsys, ["planner", "list"])
    assert rc == 0
    # Global priority order across hunts (hi before lo despite hunt-2
    # being touched last), query values never persisted/shown.
    assert out.index(f"#{hi.id}") < out.index(f"#{lo.id}")
    assert "/login" in out and "next=" not in out

    rc, out, _ = run_cli(capsys, ["planner", "list", "--json",
                                  "--limit", "1"])
    data = json.loads(out)
    assert rc == 0 and data["hunts"] == ["hunt-2", "hunt-1"]
    assert [i["id"] for i in data["intents"]] == [hi.id]
    assert data["intents"][0]["hunt_id"] == "hunt-1"

    rc, out, _ = run_cli(capsys, ["planner", "list", "--hunt", "hunt-2",
                                  "--state", "pending",
                                  "--kind", "frontier"])
    assert rc == 0 and f"#{lo.id}" in out and f"#{hi.id}" not in out


def test_planner_env_db_and_awkward_path(tmp_path, capsys, monkeypatch):
    db = tmp_path / "state #1?x" / "planner.db"
    hi, _lo = seed_planner(db)
    monkeypatch.setenv("ZERODAY_PLANNER_DB", str(db))
    rc, out, _ = run_cli(capsys, ["planner", "list"])
    assert rc == 0 and f"#{hi.id}" in out


def test_planner_steer_both_word_orders(tmp_path, capsys):
    hi, _lo = seed_planner()
    # Flags first, bare note words after (argparse nargs="*" trap).
    rc, out, _ = run_cli(capsys, ["planner", "steer", str(hi.id),
                                  "--priority", "95", "focus", "login"])
    assert rc == 0 and "prio=95" in out and "note: focus login" in out
    # Note words first, flags after.
    rc, out, _ = run_cli(capsys, ["planner", "steer", str(hi.id),
                                  "focus", "first", "--priority", "90",
                                  "--endpoint", "/api/users?id=1",
                                  "--json"])
    data = json.loads(out)
    assert rc == 0 and data["priority"] == 90
    assert data["endpoint"] == "/api/users"
    assert data["steer_note"] == "focus first"


def test_planner_steer_usage_errors(tmp_path, capsys):
    hi, _lo = seed_planner()
    rc, _out, err = run_cli(capsys, ["planner", "steer", str(hi.id)])
    assert rc == 2 and "usage:" in err
    rc, _out, err = run_cli(capsys, ["planner", "steer", str(hi.id),
                                     "--priority", "101"])
    assert rc == 2 and "0..100" in err
    rc, _out, err = run_cli(capsys, ["planner", "steer", "999",
                                     "--priority", "1"])
    assert rc == 2 and "no planner intent #999" in err
    with pytest.raises(SystemExit) as exc:
        cli._main_impl(["planner", "list", "--bogus"])
    assert exc.value.code == 2


def test_planner_pause_resume_kill_approval(tmp_path, capsys):
    hi, lo = seed_planner()
    rc, out, _ = run_cli(capsys, ["planner", "pause", str(hi.id)])
    assert rc == 0 and "[paused]" in out
    rc, _out, err = run_cli(capsys, ["planner", "pause", str(hi.id)])
    assert rc == 1 and "does not apply" in err
    rc, out, _ = run_cli(capsys, ["planner", "resume", str(hi.id)])
    assert rc == 0 and "[pending]" in out

    # Kill without --yes on a non-tty: refused, nothing changed.
    rc, _out, err = run_cli(capsys, ["planner", "kill", str(lo.id)])
    assert rc == 2 and "not approved" in err
    store = TodoStore()
    assert store.get(lo.id).state == "pending"
    store.close()

    rc, out, _ = run_cli(capsys, ["planner", "kill", str(lo.id),
                                  "--yes", "--reason", "duplicate"])
    assert rc == 0 and "[cancelled]" in out
    rc, _out, _err = run_cli(capsys, ["planner", "kill", str(lo.id),
                                      "--yes"])
    assert rc == 1  # terminal


# --------------------------------------------------------------------- #
# zeroday proxy rules
# --------------------------------------------------------------------- #

def test_proxy_rules_add_list_remove(tmp_path, capsys):
    rules_file = tmp_path / ".zeroday" / "proxy_rules.json"
    rc, out, _ = run_cli(capsys, ["proxy", "rules", "list"])
    assert rc == 0 and "No proxy intercept rules" in out

    # Add without --yes (non-tty): refused, no file written.
    rc, _out, err = run_cli(
        capsys, ["proxy", "rules", "add", "--id", "block-admin",
                 "--path", "/admin/*", "--action", "drop",
                 "--drop-status", "403"])
    assert rc == 2 and "not approved" in err
    assert not rules_file.exists()

    rc, out, _ = run_cli(
        capsys, ["proxy", "rules", "add", "--id", "block-admin",
                 "--path", "/admin/*", "--action", "drop",
                 "--drop-status", "403", "--yes"])
    assert rc == 0 and "block-admin [drop]" in out
    assert stat.S_IMODE(rules_file.stat().st_mode) == 0o600
    saved = json.loads(rules_file.read_text())
    assert saved["rules"][0]["match"] == {"path": "/admin/*"}

    # JSON rule + flag override + modify headers.
    rc, out, _ = run_cli(capsys, [
        "proxy", "rules", "add",
        '{"id":"tag","match":{"host":"*.example.com","methods":["get"],'
        '"headers":{"X-A":"1"}},"action":"modify"}',
        "--set-request-header", "X-Tag: yes", "--priority", "5",
        "--yes", "--json"])
    data = json.loads(out)
    assert rc == 0 and data["rule"]["priority"] == 5
    assert data["rule"]["match"]["methods"] == ["GET"]
    assert data["rule"]["modify_request"]["headers"] == {"X-Tag": "yes"}

    rc, out, _ = run_cli(capsys, ["proxy", "rules", "list", "--json"])
    assert [r["id"] for r in json.loads(out)["rules"]] == \
        ["block-admin", "tag"]  # priority order

    rc, _out, err = run_cli(capsys, ["proxy", "rules", "add",
                                     "--id", "tag", "--yes"])
    assert rc == 2 and "duplicate" in err
    rc, _out, _err = run_cli(capsys, ["proxy", "rules", "remove",
                                      "nope", "--yes"])
    assert rc == 1
    rc, _out, err = run_cli(capsys, ["proxy", "rules", "remove", "tag"])
    assert rc == 2 and "not approved" in err
    rc, out, _ = run_cli(capsys, ["proxy", "rules", "remove", "tag",
                                  "--yes"])
    assert rc == 0 and "removed proxy rule 'tag'" in out
    assert [r["id"] for r in
            json.loads(rules_file.read_text())["rules"]] == \
        ["block-admin"]


def test_proxy_rules_auto_id_and_env_path(tmp_path, capsys, monkeypatch):
    rules_file = tmp_path / "elsewhere" / "rules.json"
    monkeypatch.setenv("ZERODAY_PROXY_RULES", str(rules_file))
    rc, out, _ = run_cli(capsys, ["proxy", "rules", "add", "--yes"])
    assert rc == 0 and "rule-1" in out and rules_file.exists()


@pytest.mark.parametrize("rule_json", [
    "not json",
    '["not", "an", "object"]',
    '{"id":"bad","match":"nope"}',
    '{"id":"bad","match":{"headers":[]}}',
    '{"id":"bad","modify_request":"x"}',
    '{"id":"bad","priority":{"x":1}}',
    '{"id":"bad","drop_headers":"x"}',
    '{"id":"bad","action":"explode"}',
])
def test_proxy_rules_add_invalid_is_clean_refusal(tmp_path, capsys,
                                                  rule_json):
    rc, _out, err = run_cli(capsys, ["proxy", "rules", "add", rule_json,
                                     "--set-request-header", "X-A: 1",
                                     "--match-header", "X-B: 2",
                                     "--yes"])
    assert rc == 2 and ("invalid" in err or "must be" in err)
    assert not (tmp_path / ".zeroday" / "proxy_rules.json").exists()


@pytest.mark.parametrize("content", [
    "not json",
    '{"rules":[{"id":"x","priority":{"a":1}}]}',
    '{"rules":[{"id":"x","drop_headers":"nope"}]}',
    '{"rules":[{"id":"x","match":{"headers":{"Bad Name":"1"}}}]}',
])
def test_proxy_rules_invalid_file_fail_closed(tmp_path, capsys, content):
    rules_file = tmp_path / ".zeroday" / "proxy_rules.json"
    rules_file.parent.mkdir(parents=True)
    rules_file.write_text(content)
    for argv in (["proxy", "rules", "list"],
                 ["proxy", "rules", "add", "--id", "y", "--yes"],
                 ["proxy", "rules", "remove", "x", "--yes"]):
        rc, _out, err = run_cli(capsys, argv)
        assert rc == 2 and "invalid" in err
        assert rules_file.read_text() == content  # never touched


def test_proxy_target_watches_rules_file(tmp_path, capsys, monkeypatch):
    """--target passes the shared rules file to RecordingProxy (created
    empty if absent); --no-rules passes None; a bad file refuses start."""
    import time as time_mod
    captured = {}

    class FakeStore:
        def close(self):
            pass

    class FakeProxy:
        def __init__(self, target, **kw):
            captured.update(kw)
            captured["target"] = target
            self.url = "http://127.0.0.1:0"
            self.captured = self.blocked = 0
            self.store = FakeStore()

        def list_intercept_rules(self):
            return cli._load_proxy_rules(captured["intercept_rules_file"]) \
                if captured["intercept_rules_file"] else []

        def start(self):
            return self

        def stop(self):
            pass

    monkeypatch.setattr("zeroday.proxy.RecordingProxy", FakeProxy)

    def _interrupt(_seconds):
        raise KeyboardInterrupt
    monkeypatch.setattr(time_mod, "sleep", _interrupt)

    rc, out, _ = run_cli(capsys, ["proxy", "--target",
                                  "http://127.0.0.1:9", "--port", "0"])
    rules_file = tmp_path / ".zeroday" / "proxy_rules.json"
    assert rc == 0
    assert captured["intercept_rules_file"] == rules_file
    assert json.loads(rules_file.read_text()) == {"rules": []}
    assert "intercept rules: 0 live" in out

    rc, _out, _ = run_cli(capsys, ["proxy", "--target",
                                   "http://127.0.0.1:9", "--no-rules"])
    assert rc == 0 and captured["intercept_rules_file"] is None

    rules_file.write_text("not json")
    # Real RecordingProxy would raise on load; the fake must too.
    def _bad_init(self, target, **kw):
        raise ValueError("bad rules file")
    monkeypatch.setattr(FakeProxy, "__init__", _bad_init)
    rc, _out, err = run_cli(capsys, ["proxy", "--target",
                                     "http://127.0.0.1:9"])
    assert rc == 2 and "proxy:" in err


# --------------------------------------------------------------------- #
# zeroday proxy verify
# --------------------------------------------------------------------- #

def test_proxy_verify_ok_paths(tmp_path, capsys):
    ex = seed_traffic()
    for argv in (["proxy", "verify"],
                 ["proxy", "verify", ex.evidence_sha256],
                 ["proxy", "verify", ex.evidence_sha256.upper()],
                 ["proxy", "verify", str(ex.id)],
                 ["proxy", "verify", ex.exchange_id]):
        rc, out, _ = run_cli(capsys, argv)
        assert rc == 0 and "OK" in out, argv
    rc, out, _ = run_cli(capsys, ["proxy", "verify", "--json"])
    data = json.loads(out)
    assert rc == 0 and data["ok"] and data["verified"] == 1

    blob = tmp_path / "myblob"
    payload = b"hello evidence"
    blob.write_bytes(payload)
    sha = hashlib.sha256(payload).hexdigest()
    rc, out, _ = run_cli(capsys, ["proxy", "verify", str(blob),
                                  "--sha", sha])
    assert rc == 0 and "OK" in out
    named = tmp_path / sha
    named.write_bytes(payload)
    rc, out, _ = run_cli(capsys, ["proxy", "verify", str(named)])
    assert rc == 0 and "OK" in out


def test_proxy_verify_failures_and_not_found(tmp_path, capsys):
    ex = seed_traffic()
    rc, _out, err = run_cli(capsys, ["proxy", "verify", "0" * 64])
    assert rc == 2 and "missing" in err
    rc, out, _ = run_cli(capsys, ["proxy", "verify", "9999", "--json"])
    assert rc == 2 and json.loads(out)["errors"]

    # Tamper with the stored blob: every selector reports FAILED (1),
    # and nothing is healed.
    blob_path = EvidenceBlobStore(
        tmp_path / ".zeroday" / "traffic" / "blobs").path_for(
            ex.evidence_sha256)
    os.chmod(blob_path, 0o600)
    blob_path.write_bytes(b"tampered")
    for argv in (["proxy", "verify"],
                 ["proxy", "verify", ex.evidence_sha256],
                 ["proxy", "verify", str(ex.id)]):
        rc, _out, err = run_cli(capsys, argv)
        assert rc == 1 and "FAILED" in err, argv
    assert blob_path.read_bytes() == b"tampered"


def test_proxy_verify_missing_db_creates_nothing(tmp_path, capsys):
    missing = tmp_path / "nope" / "traffic.db"
    rc, _out, err = run_cli(capsys, ["proxy", "verify",
                                     "--traffic-db", str(missing)])
    assert rc == 2 and "not found" in err
    rc, _out, _err = run_cli(capsys, ["proxy", "verify", "1",
                                      "--traffic-db", str(missing)])
    assert rc == 2
    assert not missing.exists()


# --------------------------------------------------------------------- #
# zeroday graph export
# --------------------------------------------------------------------- #

def test_graph_export_stdout_and_files(tmp_path, capsys):
    hunt_id = seed_graph()
    rc, out, _ = run_cli(capsys, ["graph", "export"])
    data = json.loads(out)
    assert rc == 0 and data["summary"]["nodes"] >= 2
    assert any(n["kind"] == "endpoint" for n in data["nodes"])

    rc, out, _ = run_cli(capsys, ["graph", "export", "--format", "dot"])
    assert rc == 0 and out.startswith("digraph dual_graph")

    dest = tmp_path / "sub" / "g.json"
    rc, out, _ = run_cli(capsys, ["graph", "export",
                                  "http://127.0.0.1:5001",
                                  "--out", str(dest)])
    assert rc == 0 and "graph export (json)" in out
    assert json.loads(dest.read_text())["host"] == "127.0.0.1"

    dest_dot = tmp_path / "g.dot"
    rc, out, _ = run_cli(capsys, ["graph", "export", "--format", "dot",
                                  "--target", "127.0.0.1",
                                  "--hunt", hunt_id,
                                  "-o", str(dest_dot)])
    assert rc == 0 and dest_dot.read_text().startswith("digraph")

    # Other hosts filter to an empty export, not an error.
    rc, out, _ = run_cli(capsys, ["graph", "export", "example.com"])
    assert rc == 0 and json.loads(out)["summary"]["nodes"] == 0

    with pytest.raises(SystemExit) as exc:
        cli._main_impl(["graph", "export", "http://"])
    assert exc.value.code == 2


def test_graph_export_env_db(tmp_path, capsys, monkeypatch):
    db = tmp_path / "elsewhere" / "graph.db"
    seed_graph(db)
    monkeypatch.setenv("ZERODAY_GRAPH_DB", str(db))
    rc, out, _ = run_cli(capsys, ["graph", "export"])
    assert rc == 0 and json.loads(out)["summary"]["nodes"] >= 2


# --------------------------------------------------------------------- #
# Chat intents
# --------------------------------------------------------------------- #

@pytest.mark.parametrize("text,intent", [
    ("planner list", "planner_list"),
    ("list planner intents pending", "planner_list"),
    ("show intents", "planner_list"),
    ("steer intent 3 priority 90 focus login", "planner_steer"),
    ("steer intent 3 focus on login", "planner_steer"),
    ("kill intent 3 because duplicate", "planner_kill"),
    ("cancel intent 3", "planner_kill"),
    ("pause intent 3", "planner_pause"),
    ("resume intent 3", "planner_resume"),
    ("export graph", "graph_export"),
    ("export graph as dot to /tmp/g.dot", "graph_export"),
    ("graph export json", "graph_export"),
    ("proxy rules", "proxy_rules"),
    ("list proxy rules", "proxy_rules"),
    ("add proxy rule block-admin drop /admin/* status 403",
     "proxy_rules"),
    ("remove proxy rule block-admin", "proxy_rules"),
    ("proxy rules remove block-admin", "proxy_rules"),
    ("proxy verify", "proxy_verify"),
    ("verify evidence", "proxy_verify"),
    ("verify exchange 3", "proxy_verify"),
    # Pre-existing intents keep winning their own phrasing.
    ("resume hunt", "hunt"),
    ("cancel job abc", "cancel_job"),
    ("intercept rules", "intercept_rules"),
    ("graph", "graph"),
    ("traffic", "traffic"),
])
def test_chat_parse_intents(text, intent):
    assert parse_intent(text).name == intent


def test_chat_parse_intent_args():
    intent = parse_intent("steer intent 3 priority 90 focus login")
    assert intent.args == {"intent_id": 3, "priority": 90,
                           "note": "focus login"}
    intent = parse_intent("export graph as dot to /tmp/g.dot")
    assert intent.args["format"] == "dot"
    assert intent.args["out"] == "/tmp/g.dot"
    intent = parse_intent(
        "add proxy rule block-admin drop /admin/* status 403")
    assert intent.args["rule"] == {
        "id": "block-admin", "action": "drop",
        "match": {"path": "/admin/*"}, "drop_status": 403}
    sha = "a" * 64
    assert parse_intent(f"verify evidence {sha}").args["selector"] == sha


def test_chat_planner_flow_and_kill_approval(tmp_path):
    hi, lo = seed_planner()
    ctl = make_ctl(tmp_path)
    r = ctl.handle("planner list")
    assert r.ok and r.intent == "planner_list"
    assert f"#{hi.id}" in r.text and "schema_dump" in r.text

    r = ctl.handle(f"steer intent {hi.id} priority 95 focus login")
    assert r.ok and "prio=95" in r.text and "focus login" in r.text
    assert ctl.handle(f"pause intent {hi.id}").ok
    assert ctl.handle(f"resume intent {hi.id}").ok

    # Kill asks approval; "no" leaves the intent untouched.
    r = ctl.handle(f"kill intent {lo.id}")
    assert r.needs_approval and r.approval.action == "planner_kill"
    assert ctl.handle("no").intent == "deny"
    store = TodoStore()
    assert store.get(lo.id).state == "pending"
    store.close()

    r = ctl.handle(f"kill intent {lo.id}")
    assert r.needs_approval
    r = ctl.handle("yes")
    assert r.ok and r.intent == "planner_kill" and "Killed" in r.text

    # Unknown id errors immediately — no approval prompt first.
    r = ctl.handle("kill intent 999")
    assert not r.ok and not r.needs_approval
    assert "no planner intent #999" in r.text


def test_chat_kill_no_approval_mode_and_callback(tmp_path):
    hi, lo = seed_planner()
    # Planner kill is dangerous: prompts in EVERY mode, including
    # autonomous (require_approval=False legacy alias).
    ctl = make_ctl(tmp_path, require_approval=False)
    r = ctl.handle(f"kill intent {hi.id}")
    assert r.needs_approval
    r = ctl.handle("yes")
    assert r.ok

    ctl = make_ctl(tmp_path, approve=lambda req: False)
    r = ctl.handle(f"kill intent {lo.id}")
    assert not r.ok and "denied" in r.text


def test_chat_graph_export(tmp_path):
    seed_graph()
    ctl = make_ctl(tmp_path)
    r = ctl.handle("export graph")
    assert r.ok and r.intent == "graph_export"
    dest = tmp_path / "chat-out" / "graph.json"
    assert r.data["path"] == str(dest)
    assert json.loads(dest.read_text())["summary"]["nodes"] >= 2

    r = ctl.handle("export graph as dot")
    assert r.ok and (tmp_path / "chat-out" / "graph.dot") \
        .read_text().startswith("digraph")

    explicit = tmp_path / "mine.json"
    # Explicit export path prompts (dangerous category) in every mode.
    r = ctl.handle(f"export graph to {explicit}")
    assert r.needs_approval and not explicit.exists()
    r = ctl.handle("yes")
    assert r.ok and explicit.exists()


def test_chat_proxy_rules_approval(tmp_path):
    ctl = make_ctl(tmp_path)
    r = ctl.handle("proxy rules")
    assert r.ok and "No proxy intercept rules" in r.text

    r = ctl.handle("add proxy rule block-admin drop /admin/* status 403")
    assert r.needs_approval
    assert r.approval.action == "proxy_rule_add"
    assert ctl.handle("no").intent == "deny"
    assert "No proxy intercept rules" in ctl.handle("proxy rules").text

    ctl.handle("add proxy rule block-admin drop /admin/* status 403")
    r = ctl.handle("yes")
    assert r.ok and "block-admin" in r.text
    r = ctl.handle("proxy rules")
    assert "`block-admin` [drop] path=/admin/*" in r.text

    # JSON form, then duplicate errors without an approval prompt.
    ctl.handle('add proxy rule {"id":"tag","action":"modify",'
               '"match":{"path":"/api/*"}}')
    assert ctl.handle("yes").ok
    r = ctl.handle("add proxy rule tag drop /x/*")
    assert not r.ok and not r.needs_approval and "duplicate" in r.text

    r = ctl.handle("remove proxy rule block-admin")
    assert r.needs_approval
    assert r.approval.action == "proxy_rule_remove"
    r = ctl.handle("yes")
    assert r.ok and "Removed proxy rule" in r.text
    r = ctl.handle("remove proxy rule block-admin")
    assert not r.ok and not r.needs_approval


def test_chat_proxy_verify(tmp_path):
    ex = seed_traffic()
    ctl = make_ctl(tmp_path)
    for text in ("proxy verify", f"verify exchange {ex.id}",
                 f"verify evidence {ex.evidence_sha256}"):
        r = ctl.handle(text)
        assert r.ok and r.intent == "proxy_verify" and "OK" in r.text
    r = ctl.handle("verify exchange 999")
    assert not r.ok and "FAILED" in r.text
    assert r.data["not_found"] is True


def test_chat_llm_tool_gate_and_schemas(tmp_path):
    """A model-supplied approved=true is not operator approval."""
    hi, _lo = seed_planner()
    ctl = make_ctl(tmp_path)
    gate = ctl._maybe_gate_tool(
        "planner_kill", {"intent_id": hi.id, "approved": True})
    assert gate is not None and gate.needs_approval
    ctl._pending = None
    gate = ctl._maybe_gate_tool(
        "proxy_rules", {"action": "add", "approved": True,
                        "rule": {"id": "x", "action": "drop"}})
    assert gate is not None and gate.needs_approval
    ctl._pending = None
    gate = ctl._maybe_gate_tool(
        "graph_export", {"out": "/tmp/evil.json", "approved": True})
    assert gate is not None and gate.needs_approval
    ctl._pending = None
    # Read-only tools are not gated.
    assert ctl._maybe_gate_tool("planner_list", {}) is None
    assert ctl._maybe_gate_tool("proxy_rules",
                                {"action": "list"}) is None
    assert ctl._maybe_gate_tool("proxy_verify", {}) is None
    assert ctl._maybe_gate_tool("graph_export",
                                {"format": "json"}) is None

    names = {s["function"]["name"] for s in ctl._tool_schemas()}
    assert {"planner_list", "planner_steer", "planner_kill",
            "planner_pause", "planner_resume", "graph_export",
            "proxy_rules", "proxy_verify"} <= names
    assert "planner list" in ctl.handle("help").text


def test_chat_llm_loop_kill_gate(tmp_path):
    """Model tool call -> approval gate -> operator yes -> resume runs."""
    hi, _lo = seed_planner()

    class FakeLLM:
        enabled = True
        model = "fake-1"
        last_error = None

        def chat(self, messages, tools=None, **kw):
            return {"choices": [{"message": {
                "content": "",
                "tool_calls": [{"id": "c1", "function": {
                    "name": "planner_kill",
                    "arguments": json.dumps(
                        {"intent_id": hi.id, "approved": True})}}]}}]}

    ctl = make_ctl(tmp_path, llm=FakeLLM())
    r = ctl.handle("please clean up that queued intent for me")
    assert r.needs_approval and r.approval.action == "planner_kill"
    store = TodoStore()
    assert store.get(hi.id).state == "pending"  # not yet killed
    store.close()
    r = ctl.handle("yes")
    assert r.ok and r.intent == "planner_kill" and "Killed" in r.text


def test_subcommand_help_never_opens_tui_or_wizard(capsys):
    """Phase 3 verify: `zeroday chat --help` used to open the TUI and
    `setup --help` the wizard; daemon/oast --help exited 2."""
    from zeroday.cli import _main_impl
    for argv, needle in [
            (["setup", "--help"], "zeroday setup"),
            (["chat", "--help"], "zeroday chat"),
            (["agent-chat", "--help"], "zeroday agent-chat"),
            (["daemon", "--help"], "zeroday daemon"),
            (["oast", "--help"], "zeroday oast")]:
        assert _main_impl(argv) == 0, argv
        assert needle in capsys.readouterr().out
