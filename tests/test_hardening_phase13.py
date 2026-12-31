"""Phase 13 hardening: sandbox, secrets env-ref, redaction audit, resume.

The redaction audit plants canary secrets in every serialization surface
(report JSON/MD/HTML/dashboard/exports, dual graph, traffic store/HAR,
console payloads/feed, MCP payloads) and asserts none survive.
"""
import json
import os
import sys

import pytest

from zeroday.sandbox import clamp_timeout, run_sandboxed, scrub_env

CANARIES = [
    "sk-canary1234567890abcdef",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.canarysignature123",
    "canary-session-value-987",
    "canary-password-456",
    "ghp_canary1234567890abcd",
]


# ------------------------------------------------------------------ sandbox

def test_sandbox_env_scrub_drops_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", CANARIES[0])
    monkeypatch.setenv("ZERODAY_ID_USERA_COOKIE", CANARIES[2])
    env = scrub_env({"MY_TOKEN": "x", "PLAIN": "y"}, jail=str(tmp_path))
    assert "DEEPSEEK_API_KEY" not in env
    assert "ZERODAY_ID_USERA_COOKIE" not in env
    assert "MY_TOKEN" not in env          # extras cannot smuggle secrets
    assert env["PLAIN"] == "y"
    assert env["HOME"] == str(tmp_path)
    code = ("import os,json;print(json.dumps(sorted(os.environ)))")
    out = run_sandboxed([sys.executable, "-c", code],
                        jail_root=str(tmp_path))
    assert out["exit"] == 0
    assert "DEEPSEEK_API_KEY" not in out["stdout"]
    assert CANARIES[0] not in out["stdout"]


def test_sandbox_timeout_clamped_and_enforced(tmp_path):
    assert clamp_timeout(10 ** 9) == 600
    assert clamp_timeout(0) == 1
    assert clamp_timeout("junk") == 120
    out = run_sandboxed(
        [sys.executable, "-c", "import time;time.sleep(30)"],
        jail_root=str(tmp_path), timeout=1)
    assert out["exit"] == -1 and "timed out after 1s" in out["error"]


def test_sandbox_cwd_jail_and_approval(tmp_path):
    jail = tmp_path / "jail"
    out = run_sandboxed("echo hi", jail_root=str(jail), cwd="/etc")
    assert out.get("blocked") and "jail" in out["error"]
    out = run_sandboxed("echo hi", jail_root=str(jail),
                        approve=lambda req: False)
    assert out.get("blocked") and "approval" in out["error"]
    seen = []
    out = run_sandboxed("echo approved-canary", jail_root=str(jail),
                        approve=lambda req: seen.append(req) or True)
    assert out["exit"] == 0 and "approved-canary" in out["stdout"]
    assert seen and seen[0]["command"] == "echo approved-canary"
    # A broken approval hook fails closed.
    out = run_sandboxed("echo hi", jail_root=str(jail),
                        approve=lambda req: 1 / 0)
    assert out.get("blocked")


def test_run_command_and_create_tool_are_sandboxed(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", CANARIES[0])
    from zeroday.agent import PentestAgent
    from zeroday.agent_shell import ToolExecutor
    agent = PentestAgent("http://127.0.0.1:1", out_dir=str(tmp_path),
                         use_toolchain=False, enable_browser=False)
    ex = ToolExecutor(agent)
    cmd = f'{sys.executable} -c "import os;print(os.environ.get(\'OPENAI_API_KEY\'))"'
    result = json.loads(ex.call("run_command", {"command": cmd}))
    assert result["sandboxed"] is True
    assert CANARIES[0] not in result["stdout"]
    assert "None" in result["stdout"]
    result = json.loads(ex.call("create_tool", {
        "name": "probe", "code": "import os;print(os.environ.get('OPENAI_API_KEY'))"}))
    assert result["sandboxed"] is True
    assert CANARIES[0] not in result["stdout"]


# ------------------------------------------------------------- secrets env-ref

def test_config_api_key_env_ref(tmp_path, monkeypatch):
    import zeroday.config as config
    monkeypatch.setattr(config, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "config.json")
    monkeypatch.setenv("MY_LLM_KEY", CANARIES[0])
    cfg = {"provider": "deepseek", "model": "deepseek-chat",
           "api_key": "env:MY_LLM_KEY"}
    config.save_config(cfg)
    on_disk = (tmp_path / "config.json").read_text()
    assert CANARIES[0] not in on_disk
    assert "MY_LLM_KEY" in on_disk and '"api_key": ""' in on_disk
    loaded = config.load_config()
    assert loaded["api_key_env"] == "MY_LLM_KEY"
    assert config.resolve_api_key(loaded) == CANARIES[0]
    # apply bridges the resolved value into env, never back to disk.
    monkeypatch.delenv("PENTEST_LLM_API_KEY", raising=False)
    monkeypatch.delenv("PENTEST_LLM_DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("PENTEST_LLM_PROVIDER", raising=False)
    config.apply_llm_config(loaded)
    assert os.environ["PENTEST_LLM_API_KEY"] == CANARIES[0]
    # apply_llm_config writes os.environ directly; clean up so later
    # tests do not inherit a configured brain.
    for var in ("PENTEST_LLM_API_KEY", "PENTEST_LLM_DEEPSEEK_API_KEY",
                "PENTEST_LLM_PROVIDER", "PENTEST_LLM_MODEL"):
        os.environ.pop(var, None)
    assert CANARIES[0] not in (tmp_path / "config.json").read_text()


# ------------------------------------------------------------- redaction audit

def _canary_finding():
    from zeroday.findings import Evidence, Finding
    blob = (f"{CANARIES[0]} {CANARIES[1]} session={CANARIES[2]} "
            f"password={CANARIES[3]} {CANARIES[4]}")
    f = Finding(
        title=f"SQL injection {CANARIES[0]}", severity="critical",
        category="injection",
        endpoint=f"http://127.0.0.1/search?token={CANARIES[2]}",
        description=f"leaked {blob} password={CANARIES[3]}",
        remediation="fix it", confidence="confirmed",
        poc=f"curl -H 'Authorization: Bearer {CANARIES[1]}' http://127.0.0.1/",
        evidence_quote=CANARIES[4],
        evidence=Evidence(
            method="GET",
            url=f"http://127.0.0.1/search?api_key={CANARIES[0]}",
            request_headers={"Authorization": f"Bearer {CANARIES[1]}",
                             "Cookie": f"sessionid={CANARIES[2]}"},
            request_body=json.dumps({"password": CANARIES[3],
                                     "access_token": CANARIES[2]}),
            status=200,
            response_headers={"Set-Cookie": f"session={CANARIES[2]}"},
            response_body=f"rows {blob} token={CANARIES[2]}"))
    f.classification = "confirmed"
    return f


def _assert_clean(blob: str, surface: str):
    for canary in CANARIES:
        assert canary not in blob, f"{surface} leaked {canary[:12]}…"


def test_redaction_audit_report_surfaces(tmp_path):
    from zeroday.dashboard import render_dashboard
    from zeroday.exports import export_report
    from zeroday.report import to_html, to_json, to_markdown
    f = _canary_finding()
    info = {"target": "http://127.0.0.1"}
    payload = to_json([f], info, "http://127.0.0.1")
    _assert_clean(payload, "report json")
    _assert_clean(to_markdown([f], info, "http://127.0.0.1"), "report md")
    _assert_clean(to_html([f], info, "http://127.0.0.1"), "report html")
    _assert_clean(render_dashboard(json.loads(payload)), "dashboard")
    report_path = tmp_path / "report.json"
    report_path.write_text(payload, encoding="utf-8")
    for fmt in ("jira", "github", "csv"):
        summary = export_report(report_path, fmt, tmp_path / fmt)
        for path in summary["files"]:
            _assert_clean(open(path, encoding="utf-8").read(),
                          f"export {fmt}")


def test_redaction_audit_graph_traffic_console_mcp(tmp_path):
    from zeroday.graph import DualGraph
    f = _canary_finding()
    with DualGraph(tmp_path / "graph.db") as graph:
        graph.start_hunt("http://127.0.0.1", goal=f"hunt {CANARIES[0]}")
        graph.record_finding(f, target="http://127.0.0.1")
        graph.record_fact(f"fact {CANARIES[1]} token={CANARIES[2]}")
        _assert_clean(json.dumps(graph.summary("http://127.0.0.1")),
                      "graph summary")
    _assert_clean((tmp_path / "graph.db").read_bytes().decode(
        "utf-8", "ignore"), "graph db bytes")

    from zeroday.traffic import TrafficStore
    store = TrafficStore(tmp_path / "traffic.db")
    store.record(method="GET",
                 url=f"http://127.0.0.1/x?token={CANARIES[2]}",
                 request_headers={"Authorization": f"Bearer {CANARIES[1]}",
                                  "Cookie": f"sessionid={CANARIES[2]}"},
                 request_body=f"password={CANARIES[3]}",
                 status=200, response_body=(
                     f"{CANARIES[0]} {CANARIES[1]} session={CANARIES[2]} "
                     f"password={CANARIES[3]} {CANARIES[4]}"))
    from dataclasses import asdict
    from zeroday.traffic import export_har, render_traffic
    exchanges = store.list()
    _assert_clean(json.dumps([asdict(e) for e in exchanges]), "traffic list")
    _assert_clean(render_traffic(exchanges), "traffic render")
    _assert_clean(json.dumps(export_har(exchanges)), "traffic har")
    _assert_clean((tmp_path / "traffic.db").read_bytes().decode(
        "utf-8", "ignore"), "traffic db bytes")

    from zeroday.console import ConsoleApp, FeedBuffer
    feed = FeedBuffer()
    feed.append(f"step {CANARIES[0]} {CANARIES[1]} {CANARIES[4]} "
                f"token={CANARIES[2]} password={CANARIES[3]}")
    _assert_clean(json.dumps(feed.since(0)), "console feed")
    from zeroday.mcp_server import McpContext
    app = ConsoleApp(McpContext(out_dir=str(tmp_path)))
    _assert_clean(json.dumps(app.dashboard()), "console dashboard")

    from zeroday.mcp_server import _scrub
    _assert_clean(json.dumps(_scrub({"x": f"{CANARIES[0]} {CANARIES[1]} "
                                     f"{CANARIES[4]} session={CANARIES[2]} "
                                     f"password={CANARIES[3]}",
                                     "url": f"http://127.0.0.1/?token={CANARIES[2]}"})),
                  "mcp scrub")


def test_redact_text_new_shapes():
    from zeroday.findings import redact_text, redact_url
    assert CANARIES[1] not in redact_text(f"jwt {CANARIES[1]}")
    pem = ("-----BEGIN RSA PRIVATE KEY-----\ncanary\n"
           "-----END RSA PRIVATE KEY-----")
    assert "canary" not in redact_text(pem)
    assert CANARIES[2] not in redact_text(f"sessionid={CANARIES[2]}")
    assert CANARIES[2] not in redact_url(
        f"http://127.0.0.1/cb#access_token={CANARIES[2]}&state=ok")


# --------------------------------------------------------------------- resume

def test_resume_skips_wave1_when_coverage_cells_sparse(tmp_path, monkeypatch):
    """The Juice resume bug: fixed-path modules send no requests to the
    dispatched surface, so coverage cells stay empty and wave 1 reran.
    Module-run records must skip it anyway; new surface narrows."""
    import zeroday.agent as agent_mod
    from types import SimpleNamespace

    calls = []

    class SparseEngine:
        errors = {}
        attempts = {}
        failed_attempts = {}

        def run(self, ctx, names=None, on_module=None, on_module_start=None):
            for name in names or []:
                calls.append((name, list(ctx.endpoints)))
                if on_module_start:
                    on_module_start(name)
                # Probes only fixed paths, never the dispatched surface.
                agent.client.transcript.append(
                    SimpleNamespace(url="http://127.0.0.1:5001/.env"))
                if on_module:
                    on_module(name, [])
            return []

        def run_module(self, name, ctx):
            return []

    monkeypatch.setattr(agent_mod, "AttackEngine", SparseEngine)

    def make(resume):
        a = agent_mod.PentestAgent(
            "http://127.0.0.1:5001", out_dir=str(tmp_path),
            use_toolchain=False, enable_browser=False,
            graph_db=str(tmp_path / "graph.db"), resume=resume,
            auto_skill=False, workers=1)
        a.info["endpoints"] = ["/a", "/b"]
        a.info["surface"] = [{"method": "GET", "path": "/a", "params": []},
                             {"method": "GET", "path": "/b", "params": []}]
        return a

    agent = make(False)
    agent.run_modules(["sqli", "xss"], label="attack")
    assert [c[0] for c in calls] == ["sqli", "xss"]
    # Coverage cells are sparse/empty — the old skip condition.
    assert agent.graph.covered_pairs("http://127.0.0.1:5001") == set()

    calls.clear()
    resumed = make(True)
    agent = resumed
    resumed.run_modules(["sqli", "xss"], label="attack")
    assert calls == []  # wave 1 skipped in full
    assert resumed._module_ledger["sqli"]["skipped_resume"] == 1
    assert resumed._module_ledger["xss"]["skipped_resume"] == 1

    # New endpoint appears: rerun narrowed to just the new surface.
    calls.clear()
    grown = make(True)
    agent = grown
    grown.info["endpoints"] = ["/a", "/b", "/new"]
    grown.info["surface"] = grown.info["surface"] + [
        {"method": "GET", "path": "/new", "params": []}]
    grown.run_modules(["sqli"], label="attack")
    assert calls == [("sqli", ["/new"])]


def test_feed_detail_counts_classes_separately():
    from zeroday.agent import _feed_detail
    from zeroday.findings import Finding

    def mk(cls):
        from zeroday.findings import Evidence
        f = Finding(title="t", severity="high", category="x",
                    endpoint="http://127.0.0.1/", description="d",
                    remediation="r", confidence="suspected",
                    evidence=Evidence(method="GET",
                                      url="http://127.0.0.1/"))
        f.classification = cls
        return f

    detail = _feed_detail([mk("lead"), mk("lead"), mk("hardening")])
    assert detail == "finding(s): 2 lead, 1 hardening"
    assert "confirmed" not in detail
