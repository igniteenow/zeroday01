"""Phase 5: retest / regression.

All confirmed findings replayed (leads/hardening skipped), verdicts
still-vulnerable/fixed/changed/error, lifecycle confirmed->fixed->
regressed persisted, scheduler retest jobs run by the daemon ticker,
CLI + chat surfaces. Benign fixture = fixed; vuln demo = still-vulnerable.
"""
import importlib.util
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from zeroday.findings import Evidence, Finding, attach_evidence_bundle
from zeroday.http_client import HttpClient
from zeroday.report import to_json
from zeroday.retest import RetestState, run_retest

ROOT = Path(__file__).resolve().parent.parent


def _serve(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "demo" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


@pytest.fixture(scope="module")
def vuln():
    httpd, base = _serve("app")
    yield base
    httpd.shutdown()


@pytest.fixture(scope="module")
def benign():
    httpd, base = _serve("benign_app")
    yield base
    httpd.shutdown()


def _sqli_finding(vuln):
    client = HttpClient(vuln, rate_limit=0)
    client.get(f"{vuln}/search?q=zd-benign-control")
    url = f"{vuln}/search?q=%27"
    resp = client.get(url)
    f = Finding(title="SQL injection (error-based, confirmed)",
                severity="critical", category="sql-injection", endpoint=url,
                description="d", remediation="r", confidence="confirmed",
                evidence=Evidence(method="GET", url=url,
                                  status=resp.status_code,
                                  response_body=resp.text))
    attach_evidence_bundle(f, client.transcript)
    f.classification = "confirmed"
    return f


def _lead(vuln):
    f = Finding(title="Possible thing (unverified)", severity="medium",
                category="xss", endpoint=f"{vuln}/search?q=x",
                description="d", remediation="r", confidence="suspected",
                evidence=Evidence(method="GET", url=f"{vuln}/search?q=x",
                                  status=200, response_body="hello"))
    f.classification = "lead"
    return f


def _report(tmp_path, vuln, findings=None):
    findings = findings if findings is not None else [
        _sqli_finding(vuln), _lead(vuln)]
    path = tmp_path / "zeroday-test.json"
    path.write_text(to_json(findings, {}, vuln), encoding="utf-8")
    return path, findings


def test_retest_still_vulnerable_on_vuln_demo(vuln, tmp_path):
    path, findings = _report(tmp_path, vuln)
    events = []
    report = run_retest(str(path), out_dir=str(tmp_path / "out"),
                        state_path=tmp_path / "state.json",
                        on_event=events.append)
    assert report.counts == {"still-vulnerable": 1, "fixed": 0,
                             "changed": 0, "error": 0, "regressed": 0,
                             "total": 1}
    assert report.skipped_unconfirmed == 1  # lead never retested
    assert report.exit_code == 1
    entry = report.entries[0]
    assert entry.finding_id == findings[0].stable_id
    assert entry.previous_state == "confirmed" and entry.state == "confirmed"
    assert any(e.get("type") == "retest" for e in events)
    assert any("still-vulnerable" in line for line in report.feed)
    # Reports written, JSON + MD agree.
    data = json.loads(Path(report.paths["json"]).read_text())
    assert data["kind"] == "zeroday-retest"
    assert data["findings"][0]["verdict"] == "still-vulnerable"
    md = Path(report.paths["markdown"]).read_text()
    assert "still-vulnerable" in md and findings[0].stable_id in md


def test_retest_fixed_on_benign_and_lifecycle_persists(vuln, benign,
                                                       tmp_path):
    path, findings = _report(tmp_path, vuln)
    state = tmp_path / "state.json"
    report = run_retest(str(path), target_base=benign,
                        out_dir=str(tmp_path / "out"), state_path=state)
    assert report.counts["fixed"] == 1 and report.exit_code == 0
    assert report.entries[0].state == "fixed"
    # Persisted: a fresh state object sees fixed + history.
    loaded = RetestState(state)
    row = loaded.get(findings[0].stable_id)
    assert row["state"] == "fixed" and row["last_verdict"] == "fixed"
    assert len(row["history"]) == 1


def test_regression_flip_fixed_then_vulnerable(vuln, benign, tmp_path):
    path, findings = _report(tmp_path, vuln)
    state = tmp_path / "state.json"
    out = str(tmp_path / "out")
    run_retest(str(path), target_base=benign, out_dir=out, state_path=state)
    # The bug comes back: fixed -> still-vulnerable is a REGRESSION.
    events = []
    report = run_retest(str(path), out_dir=out, state_path=state,
                        on_event=events.append)
    entry = report.entries[0]
    assert entry.verdict == "still-vulnerable"
    assert entry.previous_state == "fixed" and entry.state == "regressed"
    assert entry.regression is True
    assert report.counts["regressed"] == 1 and report.exit_code == 1
    assert any("REGRESSION" in line for line in report.feed)
    row = RetestState(state).get(findings[0].stable_id)
    assert row["state"] == "regressed" and row["regressions"] == 1
    assert [h["verdict"] for h in row["history"]] == [
        "fixed", "still-vulnerable"]
    # Fixing a regressed finding returns it to fixed (no new regression).
    report = run_retest(str(path), target_base=benign, out_dir=out,
                        state_path=state)
    assert report.entries[0].state == "fixed"
    assert report.entries[0].regression is False


def test_retest_error_never_moves_lifecycle(vuln, benign, tmp_path):
    path, findings = _report(tmp_path, vuln)
    state = tmp_path / "state.json"
    out = str(tmp_path / "out")
    run_retest(str(path), target_base=benign, out_dir=out, state_path=state)
    # Non-loopback without approval: error verdict, lifecycle stays fixed.
    report = run_retest(str(path), target_base="https://203.0.113.10",
                        approved=False, out_dir=out, state_path=state)
    assert report.entries[0].verdict == "error"
    assert report.entries[0].state == "fixed"
    assert report.exit_code == 2
    assert RetestState(state).state_of(findings[0].stable_id) == "fixed"


def test_cli_retest_exit_codes(vuln, benign, tmp_path, monkeypatch):
    monkeypatch.setenv("ZERODAY_RETEST_STATE",
                       str(tmp_path / "state.json"))
    from zeroday.cli import main
    path, _findings = _report(tmp_path, vuln)
    out = str(tmp_path / "out")
    assert main(["retest", str(path), "--out", out]) == 1
    assert main(["retest", str(path), "--target", benign,
                 "--out", out]) == 0
    assert main(["retest", str(tmp_path / "nope.json"),
                 "--out", out]) == 2
    assert list((tmp_path / "out").glob("zeroday-retest-*.json"))
    assert list((tmp_path / "out").glob("zeroday-retest-*.md"))


def test_scheduler_retest_job_and_daemon_tick(vuln, benign, tmp_path,
                                              monkeypatch):
    monkeypatch.setenv("ZERODAY_RETEST_STATE",
                       str(tmp_path / "state.json"))
    from zeroday.scheduler import Scheduler, add_retest_job, load_jobs
    path, _findings = _report(tmp_path, vuln)
    jobs_path = tmp_path / "jobs.json"
    job = add_retest_job(str(path), "every 24h", path=jobs_path,
                         target=benign, out_dir=str(tmp_path / "sched"))
    assert job and job["kind"] == "retest"
    assert job["every_seconds"] == 24 * 3600
    assert job["report"] == str(path.resolve())
    assert add_retest_job(str(tmp_path / "missing.json"), "every 24h",
                          path=jobs_path) is None
    # Daemon ticker runs it (subprocess retest against the benign copy:
    # fixed, exit 0, done — no backoff).
    events = Scheduler(path=jobs_path).tick_once()
    assert any("retest fired" in e for e in events)
    assert any("retest done" in e and "fixed=1" in e for e in events)
    stored = load_jobs(jobs_path)[0]
    assert stored["last_status"].startswith("done")
    assert stored["fail_count"] == 0 and len(stored["history"]) == 1
    assert list((tmp_path / "sched").glob("zeroday-retest-*.json"))


def test_cli_schedule_retest(vuln, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    from zeroday.cli import main
    path, _findings = _report(tmp_path, vuln)
    # jobs.json lives under Path.home()/.zeroday — hermetic via conftest.
    assert main(["schedule", "add", "--retest", str(path),
                 "--every", "24h"]) == 0
    out = capsys.readouterr().out
    assert "retest" in out and str(path) in out
    assert main(["schedule", "list"]) == 0
    assert "retest" in capsys.readouterr().out


def test_chat_retest_and_schedule_retest(vuln, tmp_path, monkeypatch):
    monkeypatch.setenv("ZERODAY_RETEST_STATE",
                       str(tmp_path / "state.json"))
    from zeroday.agent_chat import AgentChat, parse_intent
    assert parse_intent("retest").name == "retest"
    sched = parse_intent("schedule retest every 24h")
    assert sched.name == "schedule_retest"
    assert sched.args["every"] == "every 24h"
    path, _findings = _report(tmp_path, vuln)
    chat = AgentChat(session_dir=False, target=vuln,
                     out_dir=str(tmp_path / "chat-out"),
                     jobs_path=tmp_path / "jobs.json")
    chat.session.last_report = {"json": str(path)}
    events = []
    result = chat.handle("retest", on_event=events.append)
    assert result.intent == "retest"
    assert "still-vulnerable" in result.text
    assert any(e.get("type") == "retest" for e in events)
    result = chat.handle("schedule retest every 24h")
    assert result.intent == "schedule_retest"
    assert "retest" in result.text.lower()
    from zeroday.scheduler import load_jobs
    jobs = load_jobs(tmp_path / "jobs.json")
    assert jobs and jobs[0]["kind"] == "retest"
    assert "retest" in chat.handle("jobs").text
