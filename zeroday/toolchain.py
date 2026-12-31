"""Optional external toolchain integration (nmap / nuclei / ffuf / whatweb).

Each tool is auto-detected via ``shutil.which``; missing tools are skipped so the
agent's native scanners still run everywhere. Output is captured to the
engagement directory and summarized into the recon ``info`` block. Nothing here
is required for the agent to function.

Time discipline (Ahmi's photo, 2026-12-31: Working line stuck 484s on
"Running the external recon tools alongside my own probes"): the old
sequential caps summed to 870s (nmap 180 + whatweb 90 + nuclei 300 +
ffuf 300) with NO narration between start and finish, so one slow tool
froze the hunt silently for minutes. Now:

* hard per-tool caps (nmap 60s, whatweb 45s, nuclei 120s, ffuf 90s;
  ``ZERODAY_TOOL_TIMEOUT`` overrides all),
* an overall toolchain budget (default 180s,
  ``ZERODAY_TOOLCHAIN_BUDGET``) — tools that would start after the
  budget is spent are skipped, never queued silently,
* heartbeat events every ~10s naming the tool and its elapsed time,
  so the Working line always shows which tool is running and for
  how long (never silent),
* on timeout the whole process group is killed and the abandonment is
  reported as a decision ("Deciding: abandoning nuclei after 120s
  because ...; moving on") — the tool's surface stays UNKNOWN,
  never "clean".
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import time
from .sandbox import scrub_env

# Per-tool hard caps (seconds). Sum of caps may exceed the overall
# budget on purpose: the budget is the real ceiling, caps stop any
# single tool from eating all of it.
TOOL_TIMEOUTS = {"nmap": 60, "whatweb": 45, "nuclei": 120, "ffuf": 90}
TIMEOUT = 180                      # legacy default for direct _run calls
DEFAULT_BUDGET_S = 180.0
HEARTBEAT_S = 10.0


def _env_float(name: str, default: float) -> float:
    try:
        v = float(os.environ.get(name) or "")
        return v if v > 0 else default
    except (TypeError, ValueError):
        return default


def tool_timeout(tool: str) -> float:
    if os.environ.get("ZERODAY_TOOL_TIMEOUT"):
        return _env_float("ZERODAY_TOOL_TIMEOUT",
                          TOOL_TIMEOUTS.get(tool, TIMEOUT))
    return float(TOOL_TIMEOUTS.get(tool, TIMEOUT))


def toolchain_budget() -> float:
    return _env_float("ZERODAY_TOOLCHAIN_BUDGET", DEFAULT_BUDGET_S)


def _emit(on_event, event: dict) -> None:
    if on_event is None:
        return
    try:
        on_event(event)
    except Exception:
        pass


def _run(argv: list[str], timeout: float = TIMEOUT, *,
         tool: str = "", on_event=None,
         heartbeat_s: float = HEARTBEAT_S) -> tuple[int, str, dict]:
    """Run one external tool with a hard cap + heartbeat narration.

    Returns ``(exit_code, output, meta)`` where meta carries
    ``elapsed_s`` / ``timed_out`` / ``timeout_s``. On timeout the
    process GROUP is killed (nuclei/ffuf spawn children; killing only
    the parent leaves orphans holding the target)."""
    tool = tool or (argv[0] if argv else "tool")
    started = time.monotonic()
    _emit(on_event, {
        "type": "toolchain", "tool": tool, "status": "started",
        "elapsed_s": 0.0, "timeout_s": timeout,
        "text": f"External recon: {tool} started "
                f"(hard cap {timeout:.0f}s)…"})
    try:
        proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, env=scrub_env(), start_new_session=True)
    except Exception as e:  # FileNotFoundError, OSError
        meta = {"elapsed_s": round(time.monotonic() - started, 2),
                "timed_out": False, "timeout_s": timeout}
        _emit(on_event, {
            "type": "toolchain", "tool": tool, "status": "error",
            **meta,
            "text": f"External recon: {tool} could not start "
                    f"({type(e).__name__}) — moving on, surface UNKNOWN"})
        return -1, f"error: {e}", meta
    timed_out = False
    last_beat = started
    out = ""
    while True:
        try:
            out, _ = proc.communicate(timeout=0.25)
            break
        except subprocess.TimeoutExpired:
            now = time.monotonic()
            elapsed = now - started
            if elapsed >= timeout:
                timed_out = True
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                try:
                    out, _ = proc.communicate(timeout=5)
                except Exception:
                    out = ""
                break
            if heartbeat_s and now - last_beat >= heartbeat_s:
                last_beat = now
                _emit(on_event, {
                    "type": "toolchain", "tool": tool,
                    "status": "heartbeat",
                    "elapsed_s": round(elapsed, 1),
                    "timeout_s": timeout,
                    "text": f"External recon: {tool} still running "
                            f"({elapsed:.0f}s of {timeout:.0f}s cap)…"})
    elapsed = round(time.monotonic() - started, 2)
    meta = {"elapsed_s": elapsed, "timed_out": timed_out,
            "timeout_s": timeout}
    if timed_out:
        _emit(on_event, {
            "type": "toolchain", "tool": tool, "status": "timeout",
            **meta,
            "text": f"Deciding: abandoning {tool} after {elapsed:.0f}s "
                    f"because it hit its hard cap and the rest of the "
                    f"hunt is worth more than waiting; skipping its "
                    f"remaining output (surface UNKNOWN, not clean) "
                    f"and moving on"})
    else:
        _emit(on_event, {
            "type": "toolchain", "tool": tool, "status": "done",
            **meta,
            "text": f"External recon: {tool} done in {elapsed:.0f}s"})
    return (proc.returncode if proc.returncode is not None else -1), \
        out or "", meta


def _which(tool: str) -> bool:
    return shutil.which(tool) is not None


def _status(meta: dict) -> str:
    return "timeout" if meta.get("timed_out") else "done"


def run_nmap(host: str, port: int | None = None, *,
             timeout: float | None = None, on_event=None) -> dict | None:
    if not _which("nmap"):
        return None
    cap = timeout or tool_timeout("nmap")
    argv = ["nmap", "-sT", "-T3", "-Pn", "--host-timeout", f"{int(cap)}s"]
    if port:
        argv += ["-p", str(port)]
    else:
        argv += ["--top-ports", "100"]
    argv += [host]
    code, out, meta = _run(argv, cap, tool="nmap", on_event=on_event)
    ports: list[str] = []
    for line in out.splitlines():
        if "/tcp" in line and " open " in line:
            parts = line.split()
            if parts:
                ports.append(parts[0])
    return {"tool": "nmap", "host": host, "ports": ports, "exit": code,
            "raw": out[:2000], "status": _status(meta), **meta}


def run_whatweb(url: str, *, timeout: float | None = None,
                on_event=None) -> dict | None:
    if not _which("whatweb"):
        return None
    code, out, meta = _run(["whatweb", "-a", "1", "--no-errors", url],
                           timeout or tool_timeout("whatweb"),
                           tool="whatweb", on_event=on_event)
    return {"tool": "whatweb", "url": url, "exit": code,
            "raw": out[:2000], "status": _status(meta), **meta}


def run_nuclei(url: str, *, timeout: float | None = None,
               on_event=None) -> dict | None:
    if not _which("nuclei"):
        return None
    code, out, meta = _run(["nuclei", "-u", url, "-silent", "-jsonl"],
                           timeout or tool_timeout("nuclei"),
                           tool="nuclei", on_event=on_event)
    findings = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            findings.append(json.loads(line))
        except Exception:
            continue
    return {"tool": "nuclei", "url": url, "exit": code,
            "findings": findings, "raw": out[:4000],
            "status": _status(meta), **meta}


def run_ffuf(url: str, wordlist: str, *, timeout: float | None = None,
             on_event=None) -> dict | None:
    if not _which("ffuf") or not os.path.exists(wordlist):
        return None
    cap = timeout or tool_timeout("ffuf")
    code, out, meta = _run([
        "ffuf", "-u", f"{url.rstrip('/')}/FUZZ", "-w", wordlist,
        "-mc", "200,204,301,302,307,401,403",
        "-t", "20", "-s", "-maxtime", str(int(cap)),
    ], cap, tool="ffuf", on_event=on_event)
    return {"tool": "ffuf", "url": url, "exit": code,
            "raw": out[:4000], "status": _status(meta), **meta}


def collect(base_url: str, host: str, port: int | None = None,
            wordlist: str | None = None, *, on_event=None,
            budget_s: float | None = None) -> dict:
    """Run whichever external tools are installed, inside one overall
    budget, narrating start/heartbeat/done/abandon per tool.

    A tool only starts if budget remains; its cap is
    ``min(per-tool cap, remaining budget)``. Tools skipped for budget
    are recorded ``status: skipped_budget`` (UNKNOWN, never clean)
    and the skip is narrated as a decision. Returns an info dict
    (possibly empty) plus a ``_meta`` block with elapsed/budget."""
    budget = float(budget_s) if budget_s else toolchain_budget()
    started = time.monotonic()
    plan = [
        ("nmap", lambda t: run_nmap(host, port=port, timeout=t,
                                    on_event=on_event)),
        ("whatweb", lambda t: run_whatweb(base_url, timeout=t,
                                          on_event=on_event)),
        ("nuclei", lambda t: run_nuclei(base_url, timeout=t,
                                        on_event=on_event)),
    ]
    if wordlist:
        plan.append(("ffuf", lambda t: run_ffuf(
            base_url, wordlist, timeout=t, on_event=on_event)))
    result: dict = {}
    for name, runner in plan:
        if not _which(name):
            continue
        remaining = budget - (time.monotonic() - started)
        if remaining <= 1.0:
            result[name] = {"tool": name, "status": "skipped_budget",
                            "elapsed_s": 0.0, "timed_out": False,
                            "timeout_s": 0.0, "exit": None, "raw": ""}
            _emit(on_event, {
                "type": "toolchain", "tool": name,
                "status": "skipped_budget",
                "elapsed_s": round(time.monotonic() - started, 1),
                "timeout_s": 0.0,
                "text": f"Deciding: skipping {name} because the "
                        f"external-recon budget ({budget:.0f}s) is "
                        f"spent; its surface stays UNKNOWN and the "
                        f"hunt moves on"})
            continue
        cap = max(1.0, min(tool_timeout(name), remaining))
        r = runner(cap)
        if r:
            result[name] = r
    result["_meta"] = {
        "elapsed_s": round(time.monotonic() - started, 2),
        "budget_s": budget,
        "tools": {k: {"status": v.get("status"),
                      "elapsed_s": v.get("elapsed_s")}
                  for k, v in result.items() if isinstance(v, dict)},
    }
    return result
