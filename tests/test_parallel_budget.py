"""Phase 6: parallelism + noise governor + budgets (mandatory).

Governor spacing/burst/jitter/429-503 backoff proved with a mock clock
(deterministic, no real waiting) and a counting local server; budget
stops wrap up with a report; parallel hunt finds the same confirmed
set as serial on the vuln demo; benign fixture stays 0 confirmed.
"""
import importlib.util
import json
import random
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from zeroday.governor import (Budget, BudgetExceeded, NoiseGovernor,
                              parse_duration, parse_rate)
from zeroday.http_client import HttpClient

ROOT = Path(__file__).resolve().parent.parent


def _serve_demo(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "demo" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


@pytest.fixture(scope="module")
def vuln():
    httpd, base = _serve_demo("app")
    yield base
    httpd.shutdown()


@pytest.fixture(scope="module")
def benign():
    httpd, base = _serve_demo("benign_app")
    yield base
    httpd.shutdown()


class _Clock:
    def __init__(self):
        self.now = 1000.0
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


# ------------------------------------------------------------------ governor

def test_governor_spacing_and_burst_mock_clock():
    clock = _Clock()
    gov = NoiseGovernor(10.0, burst=2, jitter=0.0,
                        clock=clock, sleep=clock.sleep)
    waits = [gov.acquire("http://127.0.0.1/a") for _ in range(5)]
    # Burst of 2 free, then 0.1s spacing reservations.
    assert waits[0] == 0 and waits[1] == 0
    assert waits[2] == pytest.approx(0.1)
    assert waits[3] == pytest.approx(0.1)
    assert waits[4] == pytest.approx(0.1)
    # Per-host: a different host has its own bucket.
    assert gov.acquire("http://127.0.0.2/a") == 0
    assert gov.snapshot()["acquired"] == 6


def test_governor_jitter_bounded():
    clock = _Clock()
    gov = NoiseGovernor(10.0, burst=1, jitter=0.5,
                        clock=clock, sleep=clock.sleep,
                        rng=random.Random(7))
    gov.acquire("http://h/")
    wait = gov.acquire("http://h/")
    # spacing 0.1 + jitter in [0, 0.5/10]
    assert 0.1 <= wait <= 0.15


def test_governor_429_backoff_and_retry_after():
    clock = _Clock()
    events = []
    gov = NoiseGovernor(100.0, burst=10, jitter=0.0, backoff_base=0.5,
                        clock=clock, sleep=clock.sleep,
                        on_event=events.append)
    assert gov.note_response("http://h/", 200) == 0
    penalty = gov.note_response("http://h/", 429, {"Retry-After": "2"})
    assert penalty == 2.0  # server ask honoured over base backoff
    wait = gov.acquire("http://h/")
    assert wait == pytest.approx(2.0)
    # Second strike without Retry-After: exponential 0.5 * 2 = 1.0.
    assert gov.note_response("http://h/", 503) == pytest.approx(1.0)
    # A normal response resets strikes.
    assert gov.note_response("http://h/", 200) == 0
    assert gov.note_response("http://h/", 429) == pytest.approx(0.5)
    assert gov.snapshot()["backoffs"] == 3
    assert any(e["type"] == "governor" for e in events)


def test_parse_rate_and_duration():
    assert parse_rate("0.15") == (0.15, None)
    assert parse_rate("10/s") == (None, 10.0)
    assert parse_rate("10rps") == (None, 10.0)
    assert parse_rate("off") == (None, None)
    assert parse_duration("90") == 90
    assert parse_duration("10m") == 600
    assert parse_duration("1h") == 3600
    assert parse_duration(None) is None


# -------------------------------------------------------------------- budget

def test_budget_requests_time_tokens():
    clock = _Clock()
    budget = Budget(max_requests=2, max_time=10, max_tokens=100,
                    clock=clock)
    budget.consume_request()
    budget.consume_request()
    with pytest.raises(BudgetExceeded) as exc:
        budget.consume_request()
    assert exc.value.kind == "requests"
    clock.now += 11
    with pytest.raises(BudgetExceeded) as exc:
        budget.check_time()
    assert exc.value.kind == "time"
    assert budget.check_tokens(50)
    budget.consume_tokens(60)
    assert not budget.check_tokens(50)  # 60+50 > 100
    snap = budget.snapshot()
    assert snap["requests_used"] == 2 and snap["tokens_used"] == 60
    assert snap["exhausted"] and "budget:" in budget.usage_line()


def test_http_client_budget_stop_and_governor_central():
    hits = {"n": 0, "times": []}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits["n"] += 1
            hits["times"].append(time.monotonic())
            body = b"ok"
            self.send_response(429 if hits["n"] == 1 else 200)
            self.send_header("Retry-After", "0.2")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        budget = Budget(max_requests=3)
        gov = NoiseGovernor(50.0, burst=5, jitter=0.0, backoff_base=0.05)
        client = HttpClient(base, rate_limit=0.02, governor=gov,
                            budget=budget)
        # Distinct paths: identical GETs are probe-cache hits and
        # correctly consume no wire budget.
        assert client.get(base + "/a").status_code == 429
        # 429 penalty (Retry-After 0.2) delays the next request even
        # though the token bucket has headroom.
        assert client.get(base + "/b").status_code == 200
        assert hits["times"][1] - hits["times"][0] >= 0.18
        assert gov.snapshot()["backoffs"] == 1
        assert client.get(base + "/c").status_code == 200
        with pytest.raises(BudgetExceeded):
            client.get(base + "/d")
        assert hits["n"] == 3  # budget stop: nothing more hit the wire
        assert budget.requests == 3
    finally:
        httpd.shutdown()


def test_llm_token_budget_degrades(monkeypatch):
    import zeroday.llm as llm_mod
    calls = {"n": 0}

    class _Resp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"choices": [{"message": {"content": "hi"}}],
                    "usage": {"total_tokens": 80}}

    def fake_post(*args, **kwargs):
        calls["n"] += 1
        return _Resp()

    monkeypatch.setattr(llm_mod.requests, "post", fake_post)
    budget = Budget(max_tokens=100)
    llm = llm_mod.LLM(api_key="test-key", provider="custom")
    llm.set_budget(budget)
    assert llm.complete("sys", "hello", max_tokens=10) == "hi"
    assert budget.tokens == 80  # provider usage recorded
    # Next call would exceed: degrades to None, no wire call.
    assert llm.complete("sys", "hello again", max_tokens=50) is None
    assert calls["n"] == 1
    assert "token budget" in (llm.last_error or "")


# ------------------------------------------------------- parallel vs serial

MODULES = ["sqli", "reflected_xss", "path_traversal", "ssti",
           "xpath_injection", "ldap_injection", "open_redirect",
           "command_injection"]
SURFACE = [{"method": "GET", "path": "/search", "params": ["q"]},
           {"method": "GET", "path": "/echo", "params": ["q"]},
           {"method": "GET", "path": "/files", "params": ["path"]},
           {"method": "GET", "path": "/template", "params": ["name"]},
           {"method": "GET", "path": "/xpath", "params": ["q"]},
           {"method": "GET", "path": "/ldap", "params": ["user"]},
           {"method": "GET", "path": "/redirect", "params": ["url"]},
           {"method": "GET", "path": "/ping", "params": ["host"]}]


def _run_subset(base, tmp_path, workers):
    from zeroday.agent import PentestAgent
    agent = PentestAgent(base, rate_limit=0, out_dir=str(tmp_path),
                         use_toolchain=False, enable_browser=False,
                         auto_skill=False, workers=workers,
                         graph_db=str(tmp_path / f"g{workers}.db"))
    agent.info["endpoints"] = [s["path"] for s in SURFACE]
    agent.info["surface"] = SURFACE
    started = time.monotonic()
    findings = agent.run_modules(MODULES, label="attack")
    return agent, findings, time.monotonic() - started


def _confirmed_set(findings, base):
    return sorted((f.title, f.endpoint.split(base)[-1].split("?")[0])
                  for f in findings if f.classification == "confirmed")


def test_parallel_same_confirmed_set_as_serial(vuln, tmp_path):
    _a1, serial, serial_s = _run_subset(vuln, tmp_path, workers=1)
    agent4, parallel, parallel_s = _run_subset(vuln, tmp_path, workers=4)
    assert _confirmed_set(parallel, vuln) == _confirmed_set(serial, vuln)
    assert len(_confirmed_set(parallel, vuln)) >= 10
    # Deterministic ordering: same title sequence both ways.
    assert [f.title for f in parallel] == [f.title for f in serial]
    # Speedup is real on the demo (generous bound for CI noise).
    assert parallel_s < serial_s
    waves = agent4.info["parallel_waves"]
    assert waves and waves[-1]["workers"] == 4


def test_benign_zero_confirmed_parallel(benign, tmp_path):
    _agent, findings, _dur = _run_subset(benign, tmp_path, workers=4)
    assert _confirmed_set(findings, benign) == []


# ------------------------------------------------------------ budget wrap-up

def test_budget_stop_wraps_up_with_report(vuln, tmp_path):
    from zeroday.agent import PentestAgent
    events = []
    agent = PentestAgent(vuln, rate_limit=0, out_dir=str(tmp_path),
                         use_toolchain=False, enable_browser=False,
                         auto_skill=False, workers=4, max_requests=40,
                         graph_db=str(tmp_path / "g.db"),
                         on_event=events.append)
    result = agent.run()
    assert agent.budget.requests <= 40
    assert result["info"]["budget"]["requests_used"] <= 40
    assert result["info"]["budget"]["max_requests"] == 40
    assert result["info"].get("budget_wrap_up")
    assert Path(result["paths"]["json"]).is_file()
    md = Path(result["paths"]["markdown"]).read_text()
    assert "Budget, noise governor, parallelism" in md
    assert "Budget wrap-up" in md
    assert any(e.get("type") == "budget" for e in events)


def test_max_time_wraps_up(vuln, tmp_path):
    from zeroday.agent import PentestAgent
    agent = PentestAgent(vuln, rate_limit=0, out_dir=str(tmp_path),
                         use_toolchain=False, enable_browser=False,
                         auto_skill=False, workers=2, max_time=0.05,
                         graph_db=str(tmp_path / "g.db"))
    result = agent.run()
    assert result["info"].get("budget_wrap_up", {}).get("kind") == "time"
    assert Path(result["paths"]["json"]).is_file()


def test_chat_set_budget_and_hunt_limits():
    from zeroday.agent_chat import AgentChat, parse_intent
    intent = parse_intent(
        "set budget max-requests 500 max-time 10m workers 4 rate 10/s")
    assert intent.name == "set_limits"
    assert intent.args["limits"]["max_requests"] == 500
    hunt = parse_intent("hunt http://127.0.0.1:5001 workers 2 "
                        "max-requests 100")
    assert hunt.name == "hunt" and hunt.args["limits"]["workers"] == 2
    chat = AgentChat(session_dir=False)
    result = chat.handle("set budget max-requests 500 workers 2 rate 10/s")
    assert result.intent == "set_limits"
    assert "max-requests 500" in result.text
    kwargs = chat._limits_kwargs()
    assert kwargs["workers"] == 2 and kwargs["max_requests"] == 500
    assert kwargs["rate_rps"] == 10.0
    assert "workers 2" in chat.handle("budget").text
