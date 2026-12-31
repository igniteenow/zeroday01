"""zeroday's 24/7 scheduler — hunts on a clock, even when nobody is watching.

Jobs live in ~/.zeroday/jobs.json and survive restarts. A job is created only
by the operator (chat, deck, or CLI) for a target they authorize at schedule
time; that authorization is recorded on the job and the scheduler never
expands scope on its own. Each run is a SUBPROCESS engagement — a crashed
hunt can never take the daemon/console down with it.

Two job kinds: ``hunt`` (recurring full engagement) and ``retest``
(recurring replay of every confirmed finding in a named hunt report —
phase 5 regression watch; the recorded report + optional rebase origin
are the whole scope, never widened).

Schedules: interval ("30m", "every 2h", "1d") or a 5-field cron expression
("0 3 * * *" = daily 03:00 local). Failed runs back off exponentially
(5m, 10m, 20m ... capped 6h). Run history (last 20) kept on the job.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path

_INTERVAL_RE = re.compile(
    r"^(?:every\s+)?(\d+)\s*(s|sec|m|min|h|hr|hour|d|day)s?\b", re.IGNORECASE)
_UNIT_SECONDS = {"s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600, "hr": 3600,
                 "hour": 3600, "d": 86400, "day": 86400}
_BACKOFF_BASE = 300
_BACKOFF_CAP = 6 * 3600
_HISTORY_CAP = 20


def parse_interval(text: str) -> int | None:
    """'every 2h' -> 7200 (seconds). None when unparseable."""
    m = _INTERVAL_RE.match(text.strip())
    if not m:
        return None
    return int(m.group(1)) * _UNIT_SECONDS[m.group(2).lower()]


def _cron_field(spec: str, lo: int, hi: int) -> set[int] | None:
    out: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        step = 1
        if "/" in part:
            part, _, s = part.partition("/")
            if not s.isdigit() or int(s) == 0:
                return None
            step = int(s)
        if part == "*":
            start, end = lo, hi
        elif "-" in part:
            a, _, b = part.partition("-")
            if not (a.isdigit() and b.isdigit()):
                return None
            start, end = int(a), int(b)
        elif part.isdigit():
            start = end = int(part)
        else:
            return None
        if start < lo or end > hi or start > end:
            return None
        out.update(range(start, end + 1, step))
    return out or None


def parse_cron(expr: str) -> list[set[int]] | None:
    """Validate a 5-field cron expression. None when invalid."""
    fields = expr.strip().split()
    if len(fields) != 5:
        return None
    bounds = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
    parsed = [_cron_field(f, lo, hi) for f, (lo, hi) in zip(fields, bounds)]
    if any(p is None for p in parsed):
        return None
    parsed[4] = {0 if d == 7 else d for d in parsed[4]}
    return parsed


def cron_matches(expr: str, when: datetime) -> bool:
    p = parse_cron(expr)
    if p is None:
        return False
    dow = (when.weekday() + 1) % 7
    dom_ok, dow_ok = when.day in p[2], dow in p[4]
    day_ok = (dom_ok or dow_ok) if (len(p[2]) < 31 and len(p[4]) < 7) \
        else (dom_ok and dow_ok)
    return (when.minute in p[0] and when.hour in p[1]
            and when.month in p[3] and day_ok)


def next_cron_run(expr: str, after: float | None = None) -> float | None:
    if parse_cron(expr) is None:
        return None
    t = datetime.fromtimestamp(after if after is not None else time.time())
    t = t.replace(second=0, microsecond=0) + timedelta(minutes=1)
    for _ in range(60 * 24 * 366):
        if cron_matches(expr, t):
            return t.timestamp()
        t += timedelta(minutes=1)
    return None


def state_dir() -> Path:
    p = Path.home() / ".zeroday"
    p.mkdir(parents=True, exist_ok=True)
    return p


def jobs_path() -> Path:
    return state_dir() / "jobs.json"


def load_jobs(path: Path | None = None) -> list[dict]:
    p = path or jobs_path()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_jobs(jobs: list[dict], path: Path | None = None) -> None:
    p = path or jobs_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(jobs, indent=2), encoding="utf-8")
    tmp.replace(p)


def add_job(target: str, every: str | None = None, path: Path | None = None,
            *, cron: str | None = None, authorized_by: str = "operator",
            out_dir: str = "./reports/scheduled", kind: str = "hunt",
            report: str | None = None,
            retest_target: str | None = None) -> dict | None:
    """Record a recurring hunt (or retest); scheduling it IS the operator
    authorization, stored on the job and never widened later."""
    secs = parse_interval(every) if every else None
    if cron is not None and parse_cron(cron) is None:
        return None
    if secs is None and cron is None:
        return None
    jobs = load_jobs(path)
    now = time.time()
    job = {"id": uuid.uuid4().hex[:8], "kind": kind, "target": target,
           "report": report, "retest_target": retest_target,
           "every_seconds": secs, "cron": cron, "added": now,
           "authorized_by": authorized_by, "authorized_at": now,
           "enabled": True, "last_run": 0.0, "last_status": "never",
           "fail_count": 0, "next_run": now, "out_dir": out_dir,
           "history": []}
    if cron:
        job["next_run"] = next_cron_run(cron, after=now - 60) or now
    jobs.append(job)
    save_jobs(jobs, path)
    return job


def add_retest_job(report: str, every: str | None = None,
                   path: Path | None = None, *, cron: str | None = None,
                   target: str | None = None,
                   authorized_by: str = "operator",
                   out_dir: str = "./reports/scheduled") -> dict | None:
    """Record a recurring retest of a hunt report's confirmed findings.

    The report path is stored absolute so the daemon finds it from any
    cwd; ``target`` (optional rebase origin) is the only origin the
    retest may touch besides the report's own target. Scheduling is the
    operator authorization, exactly like a hunt job.
    """
    if not report or not Path(report).expanduser().is_file():
        return None
    report_abs = str(Path(report).expanduser().resolve())
    # Job "target" stays the effective origin for list/cancel compat;
    # fall back to the report's recorded target when not rebasing.
    origin = target or ""
    if not origin:
        try:
            origin = str(json.loads(
                Path(report_abs).read_text(encoding="utf-8")).get("target")
                or "")
        except Exception:
            origin = ""
    return add_job(origin or report_abs, every, path, cron=cron,
                   authorized_by=authorized_by, out_dir=out_dir,
                   kind="retest", report=report_abs,
                   retest_target=target)


def cancel_job(job_id: str, path: Path | None = None) -> dict | None:
    jobs = load_jobs(path)
    for i, j in enumerate(jobs):
        if str(j.get("id", "")).startswith(job_id) or j.get("target") == job_id:
            removed = jobs.pop(i)
            save_jobs(jobs, path)
            return removed
    return None


def due_jobs(jobs: list[dict], now: float | None = None) -> list[dict]:
    now = time.time() if now is None else now
    due = []
    for j in jobs:
        if not j.get("enabled", True):
            continue
        if j.get("cron"):
            if now >= float(j.get("next_run") or 0):
                due.append(j)
        else:
            interval_due = (now - float(j.get("last_run", 0))
                            >= float(j.get("every_seconds") or 0)
                            or not j.get("last_run"))
            if j.get("fail_count"):
                # In backoff: the backoff clock alone decides the retry.
                if now >= float(j.get("next_run") or 0):
                    due.append(j)
                continue
            if interval_due:
                due.append(j)
    return due


def _schedule_next(job: dict, now: float, ok: bool) -> None:
    if ok:
        job["fail_count"] = 0
        if job.get("cron"):
            job["next_run"] = next_cron_run(job["cron"], after=now) or now + 3600
        else:
            job["next_run"] = now + float(job.get("every_seconds") or 3600)
    else:
        job["fail_count"] = int(job.get("fail_count", 0)) + 1
        backoff = min(_BACKOFF_BASE * (2 ** (job["fail_count"] - 1)),
                      _BACKOFF_CAP)
        job["next_run"] = now + backoff


def run_job(job: dict, out_dir: str | None = None) -> str:
    out = out_dir or job.get("out_dir") or "./reports/scheduled"
    Path(out).mkdir(parents=True, exist_ok=True)
    if job.get("kind") == "retest":
        # Regression watch: replay the report's confirmed findings.
        # --yes carries the operator authorization recorded at schedule
        # time; scope stays the report target / recorded rebase origin.
        cmd = [sys.executable, "-m", "zeroday.cli", "retest",
               str(job.get("report") or ""), "--out", out, "--yes"]
        if job.get("retest_target"):
            cmd += ["--target", str(job["retest_target"])]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=3600)
            m = re.search(r"still-vulnerable=(\d+) fixed=(\d+) "
                          r"changed=(\d+) error=(\d+) regressed=(\d+)",
                          p.stdout or "")
            detail = (f"still-vulnerable={m.group(1)} fixed={m.group(2)} "
                      f"changed={m.group(3)} error={m.group(4)} "
                      f"regressed={m.group(5)}") if m else "no summary"
            # Exit 1 = still-vulnerable/regressed: a completed retest
            # with bad news, not a failed job (no backoff for findings).
            ok = p.returncode in (0, 1)
            return (f"{'done' if ok else 'failed'} · retest {detail} · "
                    f"reports in {out}")
        except subprocess.TimeoutExpired:
            return "timed out"
        except Exception as e:
            return f"error: {type(e).__name__}"
    try:
        p = subprocess.run(
            [sys.executable, "-m", "zeroday.cli", job["target"], "--out", out],
            capture_output=True, text=True, timeout=3600)
        ok = p.returncode == 0
        m = re.search(r"findings\s+(\d+)", p.stdout or "")
        n = m.group(1) if m else "?"
        return f"{'done' if ok else 'failed'} · {n} findings · reports in {out}"
    except subprocess.TimeoutExpired:
        return "timed out"
    except Exception as e:
        return f"error: {type(e).__name__}"


class Scheduler:
    """Ticker: check due jobs, run serially, persist state each tick."""

    def __init__(self, path: Path | None = None, tick_seconds: float = 30.0,
                 on_event=None, runner=None):
        self.path = path
        self.tick = tick_seconds
        self.on_event = on_event
        self.runner = runner or run_job
        self._stop = threading.Event()

    def tick_once(self, now: float | None = None) -> list[str]:
        events = []
        jobs = load_jobs(self.path)
        due = due_jobs(jobs, now=now)
        if due:
            # Idle/24-7 autonomy: decide the order by expected value
            # (overdue + coverage gaps), never invent a target.
            try:
                from .decider import decide_idle_next
                gaps = {}
                try:
                    from .graph import DualGraph
                    graph = DualGraph()
                    try:
                        for job in due:
                            cov = graph.coverage(job.get("target") or "")
                            gaps[job.get("target") or ""] = int(
                                cov.get("untested_cells")
                                or cov.get("untested") or 0)
                    finally:
                        graph.close()
                except Exception:
                    gaps = {}
                decision = decide_idle_next(due, gaps, now=now)
                events.append(decision.narration())
                # Run the decided job first, then the rest due.
                due.sort(key=lambda j: 0 if str(j.get("target"))
                         in decision.label else 1)
                for job in due:
                    job["last_decision"] = decision.as_dict()
            except Exception:
                pass
        for job in due:
            kind = job.get("kind") or "hunt"
            label = job.get("report") if kind == "retest" else job["target"]
            events.append(f"{kind} fired: {label}")
            outcome = self.runner(job)
            finished = time.time() if now is None else now
            job["last_run"] = finished
            job["last_status"] = outcome
            _schedule_next(job, finished, ok=outcome.startswith("done"))
            hist = job.setdefault("history", [])
            hist.append({"at": finished, "status": outcome,
                         "out_dir": job.get("out_dir")})
            del hist[:-_HISTORY_CAP]
            events.append(f"{kind} {outcome} ({label})")
        save_jobs(jobs, self.path)
        return events

    def serve_forever(self) -> None:  # pragma: no cover - loop
        while not self._stop.is_set():
            for ev in self.tick_once():
                if self.on_event:
                    self.on_event(ev)
            self._stop.wait(self.tick)

    def stop(self) -> None:
        self._stop.set()


def _pid_file() -> Path:
    return state_dir() / "daemon.pid"


def _log_file() -> Path:
    d = state_dir() / "logs"
    d.mkdir(parents=True, exist_ok=True)
    return d / "daemon.log"


def daemon_status() -> dict:
    pid = None
    try:
        pid = int(_pid_file().read_text().strip())
    except Exception:
        pass
    running = False
    if pid:
        try:
            os.kill(pid, 0)
            running = True
        except OSError:
            running = False
    return {"running": running, "pid": pid if running else None,
            "log": str(_log_file()), "jobs": len(load_jobs())}


def daemon_start() -> dict:
    st = daemon_status()
    if st["running"]:
        return {**st, "note": "already running"}
    log = open(_log_file(), "ab")
    kwargs: dict = {"stdout": log, "stderr": log, "stdin": subprocess.DEVNULL}
    if os.name == "nt":
        kwargs["creationflags"] = (subprocess.CREATE_NEW_PROCESS_GROUP
                                   | getattr(subprocess, "DETACHED_PROCESS", 0))
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(
        [sys.executable, "-m", "zeroday.cli", "--daemon"], **kwargs)
    _pid_file().write_text(str(proc.pid), encoding="utf-8")
    return {"running": True, "pid": proc.pid, "log": str(_log_file()),
            "jobs": len(load_jobs()), "note": "started"}


def daemon_stop() -> dict:
    st = daemon_status()
    if not st["running"]:
        _pid_file().unlink(missing_ok=True)
        return {**st, "note": "not running"}
    import signal
    try:
        os.kill(st["pid"], signal.SIGTERM)
    except OSError:
        pass
    _pid_file().unlink(missing_ok=True)
    return {"running": False, "pid": None, "log": str(_log_file()),
            "jobs": len(load_jobs()), "note": f"stopped pid {st['pid']}"}
