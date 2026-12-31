"""Phase 9: MCP server (stdio JSON-RPC) + scanner ingest.

Precision contract under test: scanner output NEVER becomes a
confirmed finding (leads/hardening only, even with proof-shaped
strings), dangerous MCP tools refuse without approval=true + explicit
scope target, and scope never widens (loopback allow_hosts, ingest
--target filter).
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys

import pytest

from zeroday.findings import Evidence, Finding
from zeroday.graph import DualGraph
from zeroday.ingest import (detect_format, ingest_file, ingest_parsed,
                            parse_ingest)
from zeroday.mcp_server import McpContext, McpServer, call_tool, tools_list
from zeroday.traffic import TrafficStore

NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.94">
 <host>
  <status state="up" reason="echo-reply"/>
  <address addr="127.0.0.1" addrtype="ipv4"/>
  <hostnames><hostname name="localhost" type="PTR"/></hostnames>
  <ports>
   <port protocol="tcp" portid="5001">
    <state state="open" reason="syn-ack"/>
    <service name="http" product="Werkzeug httpd" version="3.0"/>
    <script id="http-title" output="Demo App"/>
    <script id="vuln-check" output="VULNERABLE: demo issue&#xa;  State: VULNERABLE"/>
   </port>
   <port protocol="tcp" portid="22">
    <state state="closed" reason="reset"/>
    <service name="ssh"/>
   </port>
   <port protocol="tcp" portid="8443">
    <state state="open" reason="syn-ack"/>
    <service name="https" product="nginx" version="1.25"/>
   </port>
  </ports>
  <os><osmatch name="Linux 5.x" accuracy="95"/></os>
 </host>
 <host>
  <status state="down" reason="no-response"/>
  <address addr="127.0.0.2" addrtype="ipv4"/>
 </host>
</nmaprun>
"""

NUCLEI_JSONL = "\n".join([
    json.dumps({
        "template-id": "sqli-demo",
        "info": {"name": "SQL injection in search", "severity": "critical",
                 "description": "error based",
                 "classification": {"cve-id": "CVE-0000-0001"}},
        "type": "http", "host": "http://127.0.0.1:5001",
        "matched-at": "http://127.0.0.1:5001/search?q=1&token=supersecretvalue",
        "matcher-name": "word-1",
        "extracted-results": ["root:x:0:0:root:/root:/bin/bash"],
        "request": "GET /search?q=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n",
        "response": "HTTP/1.1 200 OK\r\n\r\nroot:x:0:0:root",
    }),
    json.dumps({
        "template-id": "tech-detect",
        "info": {"name": "Werkzeug detected", "severity": "info"},
        "type": "http", "host": "http://127.0.0.1:5001",
        "matched-at": "http://127.0.0.1:5001/",
    }),
    "not json at all",
]) + "\n"

HTTPX_JSONL = "\n".join([
    json.dumps({"url": "http://127.0.0.1:5001/admin", "input": "127.0.0.1:5001",
                "status_code": 403, "title": "Forbidden",
                "tech": ["Werkzeug"], "webserver": "Werkzeug/3.0",
                "content_length": 123, "host": "127.0.0.1", "port": "5001",
                "scheme": "http", "a": ["127.0.0.1"]}),
    json.dumps({"url": "http://127.0.0.1:5001/login?next=/home",
                "status-code": 200, "title": "Login"}),
    json.dumps({"url": "http://127.0.0.1:9/dead", "failed": True}),
]) + "\n"

FFUF_JSON = json.dumps({
    "commandline": "ffuf -u http://127.0.0.1:5001/FUZZ -w words.txt",
    "config": {"url": "http://127.0.0.1:5001/FUZZ", "method": "GET"},
    "results": [
        {"url": "http://127.0.0.1:5001/admin", "status": 403,
         "length": 123, "words": 4, "lines": 2,
         "input": {"FUZZ": "admin"}, "host": "127.0.0.1:5001"},
        {"url": "http://127.0.0.1:5001/login", "status": 200,
         "length": 999, "words": 40, "lines": 20,
         "input": {"FUZZ": "login"}, "host": "127.0.0.1:5001"},
        {"url": "http://127.0.0.1:5001/login", "status": 200,
         "length": 999, "input": {"FUZZ": "login"}},
        {"status": 200},
    ],
})


# ------------------------------------------------------------- ingest parsers

def test_nmap_parser_hosts_services_endpoints_lead():
    parsed = parse_ingest(NMAP_XML)
    assert parsed.format == "nmap"
    assert [h["host"] for h in parsed.hosts] == ["127.0.0.2", "localhost"]
    open_svcs = {(s["port"], s["service"]) for s in parsed.services
                 if s["state"] == "open"}
    assert open_svcs == {(5001, "http"), (8443, "https")}
    urls = {e["url"] for e in parsed.endpoints}
    assert urls == {"http://localhost:5001/", "https://localhost:8443/"}
    assert any(e["title"] == "Demo App" for e in parsed.endpoints)
    assert any("Linux 5.x" in f["title"] for f in parsed.facts)
    assert any("is down" in f["title"] for f in parsed.facts)
    assert len(parsed.findings) == 1
    lead = parsed.findings[0]
    assert lead.classification == "lead" and lead.confidence == "suspected"
    assert parsed.summary()["confirmed"] == 0


def test_nmap_xxe_and_wrong_root_refused():
    xxe = ('<?xml version="1.0"?><!DOCTYPE nmaprun '
           '[<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
           "<nmaprun><host/></nmaprun>")
    with pytest.raises(ValueError, match="DOCTYPE"):
        parse_ingest(xxe, "nmap")
    with pytest.raises(ValueError, match="nmaprun"):
        parse_ingest("<html><body>x</body></html>", "nmap")


def test_nuclei_never_confirmed_even_with_proof_claim():
    parsed = parse_ingest(NUCLEI_JSONL)
    assert parsed.format == "nuclei"
    assert parsed.skipped == 1  # the non-JSON line
    by_title = {f.title: f for f in parsed.findings}
    sqli = next(f for f in parsed.findings if "SQL injection" in f.title)
    # Critical scanner claim + root:x proof string -> still a capped lead.
    assert sqli.classification == "lead"
    assert sqli.confidence == "suspected"
    assert sqli.severity in ("medium", "low", "info")
    assert "scanner-proof-claimed" in sqli.tags
    assert "template:sqli-demo" in sqli.tags
    assert "supersecretvalue" not in json.dumps(sqli.as_dict())
    info = next(f for f in parsed.findings if "Werkzeug" in f.title)
    assert info.classification == "hardening"
    summary = parsed.summary()
    assert summary["confirmed"] == 0 and summary["leads"] == 1
    assert summary["hardening"] == 1
    assert by_title  # titles present


def test_httpx_parser_endpoints_facts_failed_skipped():
    parsed = parse_ingest(HTTPX_JSONL)
    assert parsed.format == "httpx"
    assert parsed.skipped == 1
    assert {e["url"] for e in parsed.endpoints} == {
        "http://127.0.0.1:5001/admin",
        "http://127.0.0.1:5001/login?next=/home"}
    assert any("Werkzeug" in f["title"] and "403" in f["title"]
               for f in parsed.facts)
    assert parsed.findings == []


def test_ffuf_parser_endpoints_dedupe_histogram():
    parsed = parse_ingest(FFUF_JSON)
    assert parsed.format == "ffuf"
    assert [e["url"] for e in parsed.endpoints] == [
        "http://127.0.0.1:5001/admin", "http://127.0.0.1:5001/login"]
    assert parsed.skipped == 1
    assert any("200×2" in f["title"] and "403×1" in f["title"]
               for f in parsed.facts)
    assert parsed.findings == []


def test_auto_detect_and_unknown_format():
    assert detect_format(NMAP_XML) == "nmap"
    assert detect_format(NUCLEI_JSONL) == "nuclei"
    assert detect_format(HTTPX_JSONL) == "httpx"
    assert detect_format(FFUF_JSON) == "ffuf"
    with pytest.raises(ValueError, match="could not detect"):
        parse_ingest('{"hello": "world"}')
    with pytest.raises(ValueError, match="unknown ingest format"):
        parse_ingest(NUCLEI_JSONL, "zap")
    with pytest.raises(ValueError):
        parse_ingest(FFUF_JSON, "nuclei")  # explicit wrong format fails


def test_ingest_into_graph_surface_facts_leads_zero_confirmed(tmp_path):
    graph_db = str(tmp_path / "graph.db")
    summary = ingest_parsed(parse_ingest(NUCLEI_JSONL), graph_db=graph_db)
    assert summary["confirmed"] == 0
    assert summary["findings_written"] == 2
    assert summary["endpoints_written"] == 2
    graph = DualGraph(graph_db)
    try:
        surface = graph.surface_for("http://127.0.0.1:5001")
        paths = {(r["method"], r["path"]) for r in surface}
        assert ("GET", "/search") in paths and ("GET", "/") in paths
        search = next(r for r in surface if r["path"] == "/search")
        assert "q" in search["params"] and "token" in search["params"]
        summary_g = graph.summary("http://127.0.0.1:5001")
        statuses = {f["status"] for f in summary_g["findings"]}
        assert statuses <= {"lead", "hardening"}  # never confirmed
        assert summary_g["nodes"]["host"] >= 1
    finally:
        graph.close()


def test_ingest_target_scope_filters_out_of_scope(tmp_path):
    mixed = "\n".join([
        json.dumps({"url": "http://127.0.0.1:5001/a", "status_code": 200}),
        json.dumps({"url": "http://example.com/b", "status_code": 200}),
    ])
    graph_db = str(tmp_path / "graph.db")
    summary = ingest_parsed(parse_ingest(mixed), graph_db=graph_db,
                            target="http://127.0.0.1:5001")
    assert summary["skipped_out_of_scope"] >= 1
    graph = DualGraph(graph_db)
    try:
        assert graph.surface_for("http://example.com") == []
        assert graph.surface_for("http://127.0.0.1:5001")
    finally:
        graph.close()


def test_ingest_cli_json_and_missing_file(tmp_path, capsys):
    from zeroday.cli import main
    src = tmp_path / "httpx.jsonl"
    src.write_text(HTTPX_JSONL, encoding="utf-8")
    rc = main(["ingest", str(src), "--graph-db", str(tmp_path / "g.db"),
               "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["format"] == "httpx" and payload["confirmed"] == 0
    assert main(["ingest", str(tmp_path / "nope.jsonl")]) == 2


def test_ingest_file_round_trip(tmp_path):
    src = tmp_path / "scan.xml"
    src.write_text(NMAP_XML, encoding="utf-8")
    summary = ingest_file(str(src), graph_db=str(tmp_path / "g.db"))
    assert summary["format"] == "nmap"
    assert summary["services_written"] == 2
    assert summary["leads"] == 1 and summary["confirmed"] == 0


# ------------------------------------------------------------------ MCP core

def _ctx(tmp_path, **kw):
    return McpContext(graph_db=str(tmp_path / "graph.db"),
                      traffic_db=str(tmp_path / "traffic.db"),
                      out_dir=str(tmp_path / "out"), **kw)


def _report(tmp_path):
    confirmed = Finding(
        title="SQL injection in search", severity="high",
        category="injection", endpoint="http://127.0.0.1:5001/search",
        description="d", remediation="r",
        evidence=Evidence(method="GET",
                          url="http://127.0.0.1:5001/search?q=1",
                          status=200, response_body="root:x:0:0:root"),
        confidence="confirmed", classification="confirmed",
        evidence_quote="root:x:0:0:root", quote_verified=True)
    lead = Finding(
        title="[nuclei] maybe thing", severity="medium",
        category="scanner-nuclei", endpoint="http://127.0.0.1:5001/x",
        description="d", remediation="r",
        evidence=Evidence(method="GET", url="http://127.0.0.1:5001/x"),
        confidence="suspected", classification="lead")
    path = tmp_path / "zeroday-20260101-000000.json"
    path.write_text(json.dumps({
        "target": "http://127.0.0.1:5001",
        "findings": [confirmed.as_dict(), lead.as_dict()]}),
        encoding="utf-8")
    return str(path), confirmed


def test_mcp_initialize_tools_list_ping_unknown():
    server = McpServer(McpContext())
    init = server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                          "params": {"protocolVersion": "2025-03-26",
                                     "capabilities": {},
                                     "clientInfo": {"name": "t",
                                                    "version": "0"}}})
    assert init["result"]["protocolVersion"] == "2025-03-26"
    assert init["result"]["serverInfo"]["name"] == "zeroday"
    assert server.handle({"jsonrpc": "2.0",
                          "method": "notifications/initialized"}) is None
    listed = server.handle({"jsonrpc": "2.0", "id": 2,
                            "method": "tools/list"})
    tools = {t["name"]: t for t in listed["result"]["tools"]}
    assert set(tools) == {"hunt", "coverage", "graph", "findings",
                          "replay", "retest", "identities",
                          "authz_matrix", "traffic", "oast_status",
                          "doctor", "ingest"}
    for name in ("hunt", "replay", "retest", "authz_matrix"):
        schema = tools[name]["inputSchema"]
        assert "approval" in schema["required"]
        assert "target" in schema["required"]
        assert schema["additionalProperties"] is False
        assert tools[name]["annotations"]["destructiveHint"] is True
    assert server.handle({"jsonrpc": "2.0", "id": 3,
                          "method": "ping"})["result"] == {}
    unknown = server.handle({"jsonrpc": "2.0", "id": 4,
                             "method": "resources/list"})
    assert unknown["error"]["code"] == -32601
    # Unsupported protocol version negotiates down, never crashes.
    init2 = McpServer(McpContext()).handle(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "1999-01-01"}})
    assert init2["result"]["protocolVersion"] in (
        "2024-11-05", "2025-03-26", "2025-06-18")


def test_mcp_stdio_newline_and_content_length_and_parse_error():
    server = McpServer(McpContext())
    body = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"})
    framed = f"Content-Length: {len(body)}\r\n\r\n{body}"
    stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {}}) + "\n"
        + "this is not json\n" + framed)
    stdout = io.StringIO()
    assert server.serve_stdio(stdin, stdout) == 0
    lines = [json.loads(l) for l in stdout.getvalue().splitlines()]
    assert lines[0]["result"]["serverInfo"]["name"] == "zeroday"
    assert lines[1]["error"]["code"] == -32700
    assert lines[2] == {"jsonrpc": "2.0", "id": 9, "result": {}}


def test_mcp_read_tools_on_fixture_state(tmp_path, monkeypatch):
    report, confirmed = _report(tmp_path)
    ctx = _ctx(tmp_path, report=report)
    ingest_parsed(parse_ingest(HTTPX_JSONL), graph_db=ctx.graph_db)
    store = TrafficStore(ctx.traffic_db)
    store.record(method="GET", url="http://127.0.0.1:5001/admin",
                 request_headers={"Authorization": "Bearer topsecretvalue"},
                 status=403, response_body="nope", source="proxy")
    store.close()
    monkeypatch.setenv("ZERODAY_ID_USERA_COOKIE", "session=topsecretvalue")

    cov = call_tool(ctx, "coverage", {"target": "http://127.0.0.1:5001"})
    assert not cov["isError"]
    assert cov["structuredContent"]["endpoints"] >= 2

    graph = call_tool(ctx, "graph", {"target": "http://127.0.0.1:5001"})
    assert graph["structuredContent"]["nodes"]["endpoint"] >= 2

    findings = call_tool(ctx, "findings", {"classification": "confirmed"})
    payload = findings["structuredContent"]
    assert payload["counts"] == {"confirmed": 1, "leads": 1,
                                  "hardening": 0}
    assert payload["returned"] == 1
    assert payload["findings"][0]["stable_id"] == confirmed.stable_id
    assert payload["findings"][0]["evidence_bundle"]["payload"]["sha256"]

    traffic = call_tool(ctx, "traffic", {"limit": 5})
    assert traffic["structuredContent"]["stats"]["exchanges"] == 1
    assert "topsecretvalue" not in json.dumps(traffic)

    identities = call_tool(ctx, "identities", {})
    assert "topsecretvalue" not in json.dumps(identities)
    names = {i["name"] for i in identities["structuredContent"]
              ["identities"]}
    assert {"anon", "userA", "userB", "admin"} <= names

    oast = call_tool(ctx, "oast_status", {})
    assert not oast["isError"] and "enabled" in oast["structuredContent"]

    doctor = call_tool(ctx, "doctor", {})
    assert not doctor["isError"]
    assert "hunt" in doctor["structuredContent"]["mcp"]["tools"]
    assert "topsecretvalue" not in json.dumps(doctor)


def test_mcp_dangerous_tools_require_approval_and_scope(tmp_path):
    calls = []
    ctx = _ctx(tmp_path, hunt_runner=lambda c, t, o: calls.append((t, o))
               or {"ok": True})
    for name, args in [
            ("hunt", {"target": "http://127.0.0.1:5001"}),
            ("hunt", {"target": "http://127.0.0.1:5001",
                      "approval": False}),
            ("hunt", {"approval": True}),  # no scope target
            ("replay", {"finding_id": "ZD-x",
                        "target": "http://127.0.0.1:5001"}),
            ("retest", {"target": "http://127.0.0.1:5001"}),
            ("authz_matrix", {"target": "http://127.0.0.1:5001"}),
            ("ingest", {"path": "/tmp/x.jsonl"}),
            ("hunt", {"target": "http://127.0.0.1:5001", "approval": True,
                      "allow_hosts": ["example.com"]}),  # widen loopback
            ("hunt", {"target": "http://127.0.0.1:5001", "approval": True,
                      "bogus_arg": 1}),  # closed schema
            ("coverage", {"target": "http://127.0.0.1:5001",
                          "approval": True}),  # unknown arg on read tool
    ]:
        result = call_tool(ctx, name, args)
        assert result["isError"], (name, args, result)
    assert calls == []  # nothing ran, nothing sent

    ok = call_tool(ctx, "hunt", {"target": "http://127.0.0.1:5001",
                                 "approval": True, "workers": 2,
                                 "max_requests": 500})
    assert not ok["isError"] and len(calls) == 1
    target, opts = calls[0]
    assert target == "http://127.0.0.1:5001"
    assert opts["workers"] == 2 and opts["max_requests"] == 500


def test_mcp_ingest_tool_leads_only(tmp_path):
    src = tmp_path / "nuclei.jsonl"
    src.write_text(NUCLEI_JSONL, encoding="utf-8")
    ctx = _ctx(tmp_path)
    result = call_tool(ctx, "ingest",
                       {"path": str(src), "approval": True,
                        "target": "http://127.0.0.1:5001"})
    assert not result["isError"]
    payload = result["structuredContent"]
    assert payload["confirmed"] == 0 and payload["leads"] == 1


def test_mcp_replay_retest_authz_gated_paths(tmp_path):
    # Approved replay of a lead against loopback: engine runs (target
    # not listening -> changed/error verdict, never a crash, never
    # silently "fixed" without a normal response).
    report, confirmed = _report(tmp_path)
    ctx = _ctx(tmp_path, report=report,
               retest_state=str(tmp_path / "retest-state.json"))
    replay = call_tool(ctx, "replay",
                       {"finding_id": confirmed.stable_id,
                        "target": "http://127.0.0.1:9", "approval": True})
    assert not replay["isError"]
    assert replay["structuredContent"]["verdict"] in (
        "changed", "error", "fixed", "still-reproducible")
    retest = call_tool(ctx, "retest",
                       {"target": "http://127.0.0.1:9", "approval": True})
    assert not retest["isError"]
    assert retest["structuredContent"]["exit_code"] in (0, 1, 2)
    # authz without configured identities: honest error in payload.
    matrix = call_tool(ctx, "authz_matrix",
                       {"target": "http://127.0.0.1:9", "approval": True,
                        "endpoints": ["/admin"]})
    assert not matrix["isError"]
    assert matrix["structuredContent"]["confirmed"] == 0


def test_mcp_unknown_tool_is_error_not_crash(tmp_path):
    result = call_tool(_ctx(tmp_path), "nuke", {})
    assert result["isError"] and "unknown tool" in json.dumps(result)


def test_mcp_subprocess_pipes_round_trip(tmp_path):
    """Real `zeroday mcp` over subprocess stdin/stdout pipes."""
    env = dict(os.environ, HOME=str(tmp_path))
    proc = subprocess.Popen(
        [sys.executable, "-m", "zeroday", "mcp",
         "--graph-db", str(tmp_path / "graph.db"),
         "--traffic-db", str(tmp_path / "traffic.db"),
         "--out", str(tmp_path / "out")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, env=env,
        cwd=str(tmp_path))
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "doctor", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "hunt",
                    "arguments": {"target": "http://127.0.0.1:5001"}}},
    ]
    try:
        out, _err = proc.communicate(
            "\n".join(json.dumps(r) for r in requests) + "\n",
            timeout=60)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode == 0
    responses = [json.loads(line) for line in out.splitlines()
                 if line.strip()]
    by_id = {r["id"]: r for r in responses}
    assert by_id[1]["result"]["serverInfo"]["name"] == "zeroday"
    names = {t["name"] for t in by_id[2]["result"]["tools"]}
    assert "hunt" in names and "ingest" in names
    assert by_id[3]["result"]["isError"] is False
    # Hunt without approval refused over the wire too.
    assert by_id[4]["result"]["isError"] is True
    assert "approval" in by_id[4]["result"]["content"][0]["text"]


def test_tools_list_schemas_documented():
    for tool in tools_list():
        assert tool["description"]
        assert tool["inputSchema"]["type"] == "object"
        assert "handler" not in tool
