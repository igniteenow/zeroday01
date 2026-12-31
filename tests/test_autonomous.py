"""Autonomous 24/7 layer: banner, cron, backoff/history, daemon, CLI, chat."""
import os
from datetime import datetime

from zeroday.banner import engine_status, startup_banner
from zeroday.scheduler import (Scheduler, add_job, cancel_job, cron_matches,
                               daemon_status, due_jobs, load_jobs,
                               next_cron_run, parse_cron)


def test_banner_engines_and_no_color(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    b = startup_banner()
    assert "ZERODAY" not in b  # ascii art, not text
    assert "#####" in b and "What are we hunting today?" in b
    for name in ("reasoning", "decision", "attack"):
        assert name in b
    assert "\x1b[" not in b
    assert [n for n, _ in engine_status()] == ["reasoning", "decision", "attack"]
    assert "LLM-augmented" in startup_banner(brain_on=True)


def test_cron_parse_match_next():
    assert parse_cron("0 3 * * *")
    assert parse_cron("*/15 9-17 * * 1-5")
    assert parse_cron("99 * * * *") is None
    assert parse_cron("* * * *") is None
    assert cron_matches("0 3 * * *", datetime(2026, 1, 1, 3, 0))
    assert not cron_matches("0 3 * * *", datetime(2026, 1, 1, 4, 0))
    nxt = next_cron_run("0 3 * * *",
                        after=datetime(2026, 1, 1, 4, 0).timestamp())
    assert datetime.fromtimestamp(nxt) == datetime(2026, 1, 2, 3, 0)


def test_job_lifecycle_cancel_and_authorization(tmp_path):
    p = tmp_path / "jobs.json"
    job = add_job("http://127.0.0.1:5001", "every 2h", path=p)
    assert job["id"] and job["authorized_by"] == "operator"
    assert due_jobs(load_jobs(p), now=job["added"] + 1)
    cron_job = add_job("http://127.0.0.1:5001", path=p, cron="0 3 * * *")
    assert cron_job["cron"] == "0 3 * * *"
    assert add_job("http://x", path=p, cron="bad") is None
    removed = cancel_job(job["id"], path=p)
    assert removed["id"] == job["id"]
    assert len(load_jobs(p)) == 1
    assert cancel_job("nope", path=p) is None


def test_scheduler_history_and_backoff(tmp_path):
    p = tmp_path / "jobs.json"
    add_job("http://127.0.0.1:5001", "every 1h", path=p)
    sched = Scheduler(path=p, runner=lambda job: "failed · 0 findings")
    import time as _t
    base = _t.time() + 10
    sched.tick_once(now=base)
    job = load_jobs(p)[0]
    assert job["fail_count"] == 1
    assert job["next_run"] == base + 300  # 5m backoff
    assert job["history"] and job["history"][0]["status"].startswith("failed")
    sched2 = Scheduler(path=p, runner=lambda job: "done · 3 findings")
    sched2.tick_once(now=job["next_run"] + 1)
    job = load_jobs(p)[0]
    assert job["fail_count"] == 0
    assert job["next_run"] > job["last_run"] + 3500  # back to hourly


def test_daemon_status_shape(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    st = daemon_status()
    assert st["running"] is False and "log" in st and "jobs" in st


def test_cli_schedule_roundtrip(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    from zeroday.cli import main
    assert main(["schedule", "add", "http://127.0.0.1:5001",
                 "--every", "2h"]) == 0
    assert main(["schedule", "list"]) == 0
    out = capsys.readouterr().out
    assert "127.0.0.1:5001" in out
    job_id = load_jobs(tmp_path / ".zeroday" / "jobs.json")[0]["id"]
    assert main(["schedule", "cancel", job_id]) == 0
    assert main(["daemon", "status"]) == 0


def test_chat_cancel_job(tmp_path):
    from zeroday.agent_chat import AgentChat
    ctl = AgentChat(jobs_path=tmp_path / "jobs.json")
    r = ctl.handle("schedule http://127.0.0.1:3000 every 2h")
    assert r.ok
    job_id = load_jobs(tmp_path / "jobs.json")[0]["id"]
    r = ctl.handle(f"cancel job {job_id}")
    assert r.ok and "Cancelled" in r.text
    assert load_jobs(tmp_path / "jobs.json") == []
