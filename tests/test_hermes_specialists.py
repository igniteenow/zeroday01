"""Hermes shell + five specialists + tool-building + whitebox +
snapshot diffing + prior-work recall/revalidation."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import asyncio

import pytest


# ------------------------------------------------------------- snapshots

def test_snapshot_diff_config_endpoints_schema(tmp_path):
    from zeroday.snapshots import (diff_snapshot, make_artifact,
                                   record_snapshot,
                                   render_diff_narration)
    store = str(tmp_path / "snap.json")
    old_cfg = json.dumps({"frontend": {
        "ASTRO_EnvApiRoot": "https://old.example.com/api",
        "pad": "x" * 6500}})
    record_snapshot("https://example.com", [
        make_artifact("config", "appsettings.json", old_cfg),
        make_artifact("endpoints", "inventory",
                      endpoints=["/a", "/b"]),
        make_artifact("graphql", "schema", schema={
            "data": {"__schema": {"types": [
                {"name": "Query", "fields": [{"name": "me"}]}]}}}),
    ], store_path=store)
    new_cfg = json.dumps({"frontend": {
        "ASTRO_EnvApiRoot": "https://api.example.com/v2",
        "newKey": True, "pad": "x" * 8700}})
    diff = diff_snapshot("https://example.com", [
        make_artifact("config", "appsettings.json", new_cfg),
        make_artifact("endpoints", "inventory",
                      endpoints=["/a", "/c"]),
        make_artifact("graphql", "schema", schema={
            "data": {"__schema": {"types": [
                {"name": "Query",
                 "fields": [{"name": "me"}, {"name": "admin"}]},
                {"name": "Secret",
                 "fields": [{"name": "flag"}]}]}}}),
    ], store_path=store)
    assert diff["has_prior"]
    assert diff["new_endpoints"] == ["/c"]
    assert diff["removed_endpoints"] == ["/b"]
    assert any("ASTRO_EnvApiRoot" in r for r in diff["new_api_roots"])
    assert diff["config_changes"][0]["new_size"] > \
        diff["config_changes"][0]["old_size"]
    text = render_diff_narration(diff)
    assert "appsettings.json" in text and "ASTRO_EnvApiRoot" in text
    assert "/c" in text


def test_snapshot_fresh_no_prior(tmp_path):
    from zeroday.snapshots import diff_snapshot, make_artifact
    diff = diff_snapshot("https://new.example.com",
                         [make_artifact("endpoints", "inventory",
                                        endpoints=["/a"])],
                         store_path=str(tmp_path / "s.json"))
    assert not diff["has_prior"]


# ----------------------------------------------------------- specialists

def test_five_agents_concurrent_with_status():
    from zeroday.specialists import SPECIALISTS, run_specialists
    assert list(SPECIALISTS) == ["recon", "surface", "auth",
                                 "injection", "validator"]
    events = []

    def executor(agent, task, context):
        assert context["agent"] == agent
        assert context["objective"] == SPECIALISTS[agent]["objective"]
        assert context["tools"]
        time.sleep(0.25)
        return {"findings": [], "narration": f"{agent} slice checked"}

    tasks = {a: ["t"] for a in SPECIALISTS if a != "validator"}
    started = time.monotonic()
    out = run_specialists(tasks, executor, on_event=events.append,
                          validator=lambda f: {"confirmed": 0,
                                               "leads": 0})
    wall = time.monotonic() - started
    assert wall < 0.9, f"not concurrent: {wall:.2f}s for 4x0.25s"
    assert out["concurrent_agents"] == 5
    agent_lines = [e["text"] for e in events
                   if e.get("type") == "agent"]
    for name in SPECIALISTS:
        assert any(f"Agent {name}:" in t for t in agent_lines), name
    assert any("probing session handling" in t for t in agent_lines)


def test_agent_for_mapping():
    from zeroday.specialists import agent_for
    assert agent_for("sqli") == "injection"
    assert agent_for("jwt") == "auth"
    assert agent_for("graphql") == "surface"
    assert agent_for("hidden_routes") == "recon"
    assert agent_for("something_new") == "surface"


# ----------------------------------------------------------- toolbuilder

@pytest.fixture()
def reflect_server():
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            from urllib.parse import parse_qs, urlparse
            q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
            body = f"<html>results for {q}</html>".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_tool_gap_built_runs_saved_reused(tmp_path, monkeypatch,
                                         reflect_server):
    monkeypatch.setenv("ZERODAY_TOOLS_DIR", str(tmp_path / "tools"))
    from zeroday.toolbuilder import build_and_run, fitting_module
    assert fitting_module({"kind": "sqli"}) == "sqli"
    hyp = {"kind": "custom widget reflection",
           "endpoint": f"{reflect_server}/search", "param": "q"}
    out = build_and_run(hyp, scope_hosts=["127.0.0.1"])
    assert out["gap"] and not out["reused"]
    assert out["found"] is True
    assert out["verdict"]["control_clean"] is True
    assert Path(out["tool"]["path"]).exists()
    assert (tmp_path / "tools" / "index.json").exists()
    out2 = build_and_run(hyp, scope_hosts=["127.0.0.1"])
    assert out2["reused"] is True and out2["found"] is True
    # Fitting module short-circuits; out-of-scope refused.
    assert build_and_run({"kind": "xss"})["gap"] is False
    refused = build_and_run(
        {"kind": "custom widget reflection",
         "endpoint": "https://evil.example.com/search", "param": "q"},
        scope_hosts=["127.0.0.1"])
    assert refused["refused"] == "out of scope"


# -------------------------------------------------------------- whitebox

def _fixture_repo(tmp_path):
    repo = tmp_path / "repo"
    (repo / "node_modules" / "dep").mkdir(parents=True)
    (repo / "node_modules" / "dep" / "index.js").write_text(
        "eval(req.query.x)\n")
    (repo / "logo.png").write_bytes(b"\x89PNG\x00\x01")
    (repo / "app.py").write_text(
        "from flask import Flask, request\n"
        "import requests\n"
        "app = Flask(__name__)\n"
        "API_KEY = 'sk-live-1234567890abcdef'\n"
        "@app.route('/search')\n"
        "def search():\n"
        "    q = request.args.get('q')\n"
        "    db.execute(f\"SELECT * FROM t WHERE x='{q}'\")\n"
        "    return f'<html>{q}</html>'\n"
        "@app.route('/fetch')\n"
        "def fetch():\n"
        "    return requests.get(request.args.get('url')).text\n"
        "DEBUG_AUTH = password == 'hunter2secret'\n")
    (repo / "util.js").write_text(
        "el.innerHTML = req.query.name;\n")
    return repo


def test_whitebox_coverage_findings_redaction(tmp_path):
    from zeroday.whitebox_campaign import run_whitebox
    repo = _fixture_repo(tmp_path)
    out = run_whitebox(str(repo))
    assert out["coverage_pct"] < 100
    skipped = {s["path"]: s["reason"] for s in out["skipped"]}
    assert any("node_modules" in p for p in skipped)
    assert skipped.get("logo.png") == "binary"
    classes = {f["class"] for f in out["findings"]}
    assert {"sqli", "ssrf", "xss"} <= classes
    assert all(f["classification"] == "suspected"
               for f in out["findings"])
    blob = json.dumps(out["findings"])
    assert "sk-live-1234567890abcdef" not in blob
    assert any(f["file"] == "app.py" and f["line"] for f in
               out["findings"])
    assert out["total_lines"] > 10
    assert "/search" in {r["route"] for r in out["routes"]}


def test_whitebox_dynamic_confirmation(tmp_path, reflect_server):
    from zeroday.whitebox_campaign import run_whitebox
    repo = _fixture_repo(tmp_path)
    out = run_whitebox(str(repo), target=reflect_server,
                       scope_hosts=["127.0.0.1"])
    confirmed = [f for f in out["findings"]
                 if f["classification"] == "confirmed"]
    # /search reflects raw on the fixture server; control clean.
    assert confirmed
    assert all("canary" in f["dynamic"] for f in confirmed)


def test_whitebox_har_and_clone_refusal(tmp_path):
    from zeroday.whitebox_campaign import clone_github, run_whitebox
    har = tmp_path / "cap.har"
    har.write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET",
                     "url": "https://example.com/api/users?id=1",
                     "headers": [{"name": "Authorization",
                                  "value": "Bearer SECRET"}],
                     "queryString": [{"name": "id"}]},
         "response": {"status": 200}}]}}))
    out = run_whitebox(str(har))
    assert out["kind"] == "har" and out["hosts"] == ["example.com"]
    assert out["endpoints"][0]["auth"] is True
    assert "SECRET" not in json.dumps(out)
    assert not clone_github("https://evil.example.com/x/y")["ok"]
    assert not clone_github("git@github.com:o/r.git")["ok"]


def test_whitebox_chat_intent(tmp_path):
    from zeroday.agent_chat import AgentChat
    repo = _fixture_repo(tmp_path)
    ctl = AgentChat(session_dir=str(tmp_path / "s"),
                    out_dir=str(tmp_path / "o"))
    r = ctl.handle(f"whitebox {repo}")
    assert r.intent == "whitebox" and not r.needs_approval
    assert "coverage" in r.text and "sqli" in r.text


# ------------------------------------------------- prior work + revalidate

def test_prior_work_recall_and_fresh(tmp_path, monkeypatch):
    from zeroday.agent_chat import AgentChat
    from zeroday.snapshots import make_artifact, record_snapshot
    monkeypatch.setenv("ZERODAY_SNAPSHOT_STORE",
                       str(tmp_path / "snap.json"))
    record_snapshot("https://example.com", [
        make_artifact("endpoints", "inventory",
                      endpoints=["/old"])])
    ctl = AgentChat(session_dir=str(tmp_path / "s"),
                    out_dir=str(tmp_path / "o"))
    ctl.session.surface["endpoints"] = ["/old", "/new"]
    ctl.session.findings = [{"title": "Old XSS",
                             "classification": "confirmed"}]
    text, data = ctl._prior_work("https://example.com")
    assert "prior session" in text and "re-tread" in text
    assert data["snapshot_diff"]["new_endpoints"] == ["/new"]
    text2, _ = ctl._prior_work("https://fresh.example.org")
    assert "Fresh start" in text2


# ------------------------------------------------------------------ TUI

def test_tui_startup_panel_no_activity(tmp_path, monkeypatch):
    asyncio.run(_test_tui_startup_panel_no_activity(tmp_path, monkeypatch))


async def _test_tui_startup_panel_no_activity(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    from zeroday.agent_chat import AgentChat
    from zeroday.tui import Deck
    from textual.widgets import Tree
    ctl = AgentChat(session_dir=str(tmp_path / "s"),
                    out_dir=str(tmp_path / "o"))
    app = Deck(agent_chat=ctl)
    async with app.run_test(size=(160, 45)) as pilot:
        await pilot.pause()
        welcome = app.query_one("#welcome")._raw
        assert "Available Tools" in welcome
        assert "Available Skills" in welcome
        assert "autonomous (dangerous only)" in welcome
        assert "/help" in welcome
        assert "What are we hunting today?" in welcome
        assert app.query_one("#activity", Tree).display is False
        await pilot.press("f2")
        await pilot.pause()
        assert app.query_one("#activity", Tree).display is True
        footer = str(app.query_one("#footer").render())
        assert "ctrl+c stop" in footer  # calm footer, no ctx wall


def test_tui_interrupt_and_queue(tmp_path, monkeypatch):
    asyncio.run(_test_tui_interrupt_and_queue(tmp_path, monkeypatch))


async def _test_tui_interrupt_and_queue(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    from zeroday.agent_chat import AgentChat
    from zeroday.tui import Deck
    handled = []

    class SlowChat(AgentChat):
        def handle(self, text, on_event=None):
            handled.append(text)
            if text == "whitebox /tmp":
                for _ in range(100):
                    if self._cancel.is_set():
                        break
                    time.sleep(0.05)
            from zeroday.agent_chat import AgentChatResult
            return AgentChatResult(f"did {text}", intent="chat")

    ctl = SlowChat(session_dir=str(tmp_path / "s"),
                   out_dir=str(tmp_path / "o"))
    app = Deck(agent_chat=ctl)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        box = app.query_one("#composer")
        box.text = "whitebox /tmp"
        await pilot.press("enter")
        await pilot.pause(0.3)
        assert app._busy
        # Tab queues.
        box.text = "five agents"
        await pilot.press("tab")
        await pilot.pause()
        assert app._queued == ["five agents"]
        # Enter redirects (cancels slow, runs redirect, then queue).
        box.text = "approval mode"
        await pilot.press("enter")
        for _ in range(60):
            await pilot.pause(0.2)
            if not app._busy and len(handled) >= 3:
                break
        assert handled[0] == "whitebox /tmp"
        assert "approval mode" in handled
        assert "five agents" in handled


def test_tui_approval_keys(tmp_path, monkeypatch):
    asyncio.run(_test_tui_approval_keys(tmp_path, monkeypatch))


async def _test_tui_approval_keys(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    from zeroday.agent_chat import AgentChat
    from zeroday.tui import Deck
    ctl = AgentChat(session_dir=str(tmp_path / "s"),
                    out_dir=str(tmp_path / "o"),
                    approval_mode="manual")
    app = Deck(agent_chat=ctl)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        r = ctl.handle("hunt https://example.com")
        assert r.needs_approval
        app._paint_footer()
        await pilot.press("n")          # n denies immediately
        for _ in range(30):
            await pilot.pause(0.2)
            if ctl.pending_approval is None and not app._busy:
                break
        assert ctl.pending_approval is None
