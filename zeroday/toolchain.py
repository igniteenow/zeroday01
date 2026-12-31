"""Optional external toolchain integration (nmap / nuclei / ffuf / whatweb).

Each tool is auto-detected via ``shutil.which``; missing tools are skipped so the
agent's native scanners still run everywhere. Output is captured to the
engagement directory and summarized into the recon ``info`` block. Nothing here
is required for the agent to function.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from .sandbox import scrub_env

TIMEOUT = 180


def _run(argv: list[str], timeout: int = TIMEOUT) -> tuple[int, str]:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                       env=scrub_env())
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:  # FileNotFoundError, TimeoutExpired, OSError
        return -1, f"error: {e}"


def _which(tool: str) -> bool:
    return shutil.which(tool) is not None


def run_nmap(host: str, port: int | None = None) -> dict | None:
    if not _which("nmap"):
        return None
    argv = ["nmap", "-sT", "-T3", "-Pn"]
    if port:
        argv += ["-p", str(port)]
    else:
        argv += ["--top-ports", "100"]
    argv += [host]
    code, out = _run(argv)
    ports: list[str] = []
    for line in out.splitlines():
        if "/tcp" in line and " open " in line:
            parts = line.split()
            if parts:
                ports.append(parts[0])
    return {"tool": "nmap", "host": host, "ports": ports, "exit": code, "raw": out[:2000]}


def run_whatweb(url: str) -> dict | None:
    if not _which("whatweb"):
        return None
    code, out = _run(["whatweb", "-a", "1", "--no-errors", url], timeout=90)
    return {"tool": "whatweb", "url": url, "exit": code, "raw": out[:2000]}


def run_nuclei(url: str) -> dict | None:
    if not _which("nuclei"):
        return None
    code, out = _run(["nuclei", "-u", url, "-silent", "-jsonl"], timeout=300)
    findings = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            findings.append(json.loads(line))
        except Exception:
            continue
    return {"tool": "nuclei", "url": url, "exit": code, "findings": findings, "raw": out[:4000]}


def run_ffuf(url: str, wordlist: str) -> dict | None:
    if not _which("ffuf") or not os.path.exists(wordlist):
        return None
    code, out = _run([
        "ffuf", "-u", f"{url.rstrip('/')}/FUZZ", "-w", wordlist,
        "-mc", "200,204,301,302,307,401,403",
        "-t", "20", "-s",
    ], timeout=300)
    return {"tool": "ffuf", "url": url, "exit": code, "raw": out[:4000]}


def collect(base_url: str, host: str, port: int | None = None, wordlist: str | None = None) -> dict:
    """Run whichever external tools are installed; return an info dict (possibly empty)."""
    result: dict = {}
    r = run_nmap(host, port=port)
    if r:
        result["nmap"] = r
    r = run_whatweb(base_url)
    if r:
        result["whatweb"] = r
    r = run_nuclei(base_url)
    if r:
        result["nuclei"] = r
    if wordlist:
        r = run_ffuf(base_url, wordlist)
        if r:
            result["ffuf"] = r
    return result
