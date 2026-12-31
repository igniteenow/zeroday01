"""Tests for the interactive agent shell: tool registry, ReAct loop, REPL.

No live network — the loop's deterministic fallback and the LLM path are
exercised with mocks, and the shell tool runs a trivial cross-platform command.
"""

from __future__ import annotations

import json
from unittest import mock

import pytest

from zeroday.agent import PentestAgent
from zeroday.agent_shell import (
    AgentLoop,
    AgentShell,
    ToolExecutor,
    build_tool_schemas,
)
from zeroday.attack import OWASP_TOP10, AttackEngine, module_names


# --------------------------------------------------------------------------- #
# Tool registry
# --------------------------------------------------------------------------- #

EXPECTED_TOOLS = {
    "recon", "subdomain_enum", "port_scan", "collect_urls", "dork",
    "send_request", "create_tool", "enumerate", "list_modules", "attack",
    "pivot", "exploit", "run_command", "get_findings", "report",
    "list_skills", "load_skill", "create_skill", "recall",
    "run_tool", "audit_source",
    "web_research", "encode_payload", "read_code", "list_source",
}


def test_tool_schemas_expose_the_agent_surface():
    schemas = build_tool_schemas()
    names = {s["function"]["name"] for s in schemas}
    assert names == EXPECTED_TOOLS
    # Every schema is well-formed for OpenAI function calling.
    for s in schemas:
        fn = s["function"]
        assert s["type"] == "function"
        assert fn["name"] and fn["description"]
        assert fn["parameters"]["type"] == "object"
        assert "properties" in fn["parameters"]


def test_list_modules_covers_every_attack_module():
    executor = ToolExecutor(PentestAgent("http://127.0.0.1:1", use_toolchain=False, enable_browser=False))
    result = json.loads(executor.call("list_modules", {}))
    listed = {m["name"] for m in result["modules"]}
    assert listed == set(module_names())


def test_owasp_mapping_is_a_valid_contract():
    # Invariant: every module maps only to known OWASP categories, and the four
    # categories a web-app scanner must exercise are all covered by >=1 module.
    for name in module_names():
        from zeroday.attack import get_module
        mod = get_module(name)
        assert mod and set(mod.owasp) <= set(OWASP_TOP10), name
    cov = AttackEngine().owasp_coverage()
    for cat in ("A01", "A03", "A05", "A10"):
        assert cov.get(cat), f"OWASP {cat} must be covered by at least one module"


def test_unknown_tool_returns_error_not_exception():
    executor = ToolExecutor(PentestAgent("http://127.0.0.1:1", use_toolchain=False, enable_browser=False))
    out = executor.call("does_not_exist", {})
    assert json.loads(out)["error"].startswith("unknown tool")


def test_run_command_is_cross_platform():
    executor = ToolExecutor(PentestAgent("http://127.0.0.1:1", use_toolchain=False, enable_browser=False))
    result = json.loads(executor.call("run_command", {"command": "echo robo-canary"}))
    assert "robo-canary" in result["stdout"]
    assert result["exit"] == 0
    # The command is recorded for attribution.
    assert any(c["command"] == "echo robo-canary" for c in executor.command_history)


def test_run_command_timeout_is_handled():
    import sys

    executor = ToolExecutor(PentestAgent("http://127.0.0.1:1", use_toolchain=False, enable_browser=False))
    cmd = f'{sys.executable} -c "import time;time.sleep(30)"'
    result = json.loads(executor.call(
        "run_command", {"command": cmd, "timeout": 1}))
    assert result["exit"] == -1
    assert "timed out" in result["error"]


# --------------------------------------------------------------------------- #
# Destructive-command gate
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("cmd", [
    "rm -rf /",
    "rm -rf /*",
    "mkfs /dev/sda1",
    "dd if=/dev/zero of=/dev/sda",
    "shutdown -h now",
    "reboot",
    ":(){ :|:& };:",
    "wipefs -a /dev/sda",
])
def test_run_command_refuses_destructive(cmd):
    executor = ToolExecutor(PentestAgent("http://127.0.0.1:1", use_toolchain=False, enable_browser=False))
    result = json.loads(executor.call("run_command", {"command": cmd}))
    assert result.get("blocked") is True
    assert "destructive" in result["error"]
    # Refusals are recorded for the report.
    assert executor.agent.info.get("command_blocks")


@pytest.mark.parametrize("cmd", [
    "nmap -sV 127.0.0.1",
    "curl -s http://127.0.0.1:1/api",
    "rm -rf ./build",          # destructive-ish but local and relative: allowed
    "python -c 'print(1)'",
])
def test_run_command_allows_legitimate(cmd):
    executor = ToolExecutor(PentestAgent("http://127.0.0.1:1", use_toolchain=False, enable_browser=False))
    result = json.loads(executor.call("run_command", {"command": cmd}))
    assert not result.get("blocked")


# --------------------------------------------------------------------------- #
# Recon scope gate
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("tool,args", [
    ("subdomain_enum", {"domain": "attacker.net"}),
    ("port_scan", {"host": "attacker.net"}),
    ("collect_urls", {"domain": "attacker.net"}),
    ("dork", {"domain": "attacker.net"}),
])
def test_recon_tools_refuse_out_of_scope_host(tool, args):
    # Loopback scope is loopback-only: an out-of-scope domain must be blocked
    # before any network call happens.
    executor = ToolExecutor(PentestAgent("http://127.0.0.1:1", use_toolchain=False, enable_browser=False))
    result = json.loads(executor.call(tool, args))
    assert result.get("blocked") is True
    assert executor.agent.info.get("scope_blocks")


# --------------------------------------------------------------------------- #
# Agent loop
# --------------------------------------------------------------------------- #

def _bare_agent(tmp_path) -> PentestAgent:
    return PentestAgent(
        "http://127.0.0.1:1",
        out_dir=str(tmp_path),
        use_toolchain=False,
        enable_browser=False,
        enable_smuggling=False,
        enable_race=False,
    )


def test_loop_falls_back_to_autopilot_without_llm(tmp_path, monkeypatch):
    agent = _bare_agent(tmp_path)
    loop = AgentLoop(agent, llm=None)
    fake = {"findings": [], "info": {}, "paths": {"json": "x.json"}}
    monkeypatch.setattr(agent, "run", lambda: fake)
    result = loop.run_goal("scan the target")
    assert result["tool_trace"] == ["autopilot"]
    assert result["paths"] == fake["paths"]
    assert "autopilot" in result["final"]


def test_loop_drives_tools_with_llm(tmp_path, monkeypatch):
    agent = _bare_agent(tmp_path)
    # Prevent finalize from doing real file I/O during this unit test.
    monkeypatch.setattr(agent, "finalize", lambda: {"findings": [], "info": {}, "paths": {}})

    llm = mock.Mock()
    llm.enabled = True
    responses = iter([
        {"choices": [{"message": {
            "content": "",
            "tool_calls": [{"id": "c1", "function": {"name": "list_modules", "arguments": "{}"}}],
        }}]},
        {"choices": [{"message": {"content": "", "tool_calls": [
            {"id": "c2", "function": {"name": "get_findings", "arguments": "{}"}},
        ]}}]},
        {"choices": [{"message": {"content": "Engagement complete."}}]},
    ])
    llm.chat.side_effect = lambda *a, **k: next(responses)

    loop = AgentLoop(agent, llm)
    result = loop.run_goal("inspect and report")
    assert result["tool_trace"] == ["list_modules", "get_findings"]
    assert result["final"] == "Engagement complete."
    assert result["iterations"] == 2


def test_shell_constructs_from_target(tmp_path):
    shell = AgentShell(_bare_agent(tmp_path), llm=None)
    assert shell.loop.llm is None
    assert shell.executor is shell.loop.executor
