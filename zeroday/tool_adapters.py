"""External-tool adapters: run installed pentest tools and normalize output.

Each adapter wraps one binary (dalfox, sqlmap, katana, nuclei, ffuf, nmap).
Binaries are auto-detected via ``shutil.which``; missing tools are skipped so
the agent's native scanners still run everywhere. ``run_adapter`` never raises
— missing binaries, timeouts, and failures all yield ``[]``.

Normalized record shapes:
  * findings    — vulnerabilities: {title, severity, evidence, tool, attack?, cve?, endpoint?}
  * observations — recon facts:     {type: 'url'|'endpoint'|'service', tool, ...}
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from .sandbox import scrub_env
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Callable

TIMEOUT = 180

DEFAULT_WORDLIST = "/usr/share/wordlists/dirb/common.txt"


@dataclass
class ToolAdapter:
    """Wraps one external binary: detect, build argv, normalize output."""

    name: str
    binary: str
    cmd_builder: Callable[..., list[str]] = field(repr=False)
    parser: Callable[[str, str, str], list[dict]] = field(repr=False)

    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def build_cmd(self, target: str, workdir: str, **opts) -> list[str]:
        return self.cmd_builder(target, workdir, **opts)

    def parse(self, stdout: str, stderr: str, workdir: str) -> list[dict]:
        try:
            return self.parser(stdout or "", stderr or "", workdir)
        except Exception:
            return []


def run_adapter(
    adapter: ToolAdapter,
    target: str,
    workdir: str,
    timeout: int = TIMEOUT,
    **opts,
) -> list[dict]:
    """Run an adapter and return normalized records. Never raises."""
    if not adapter.available():
        return []
    try:
        argv = adapter.build_cmd(target, workdir, **opts)
    except Exception:
        return []
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                       env=scrub_env())
    except Exception:  # FileNotFoundError, TimeoutExpired, OSError
        return []
    stdout = p.stdout or ""
    stderr = p.stderr or ""
    if p.returncode != 0 and not (stdout.strip() or stderr.strip()):
        return []
    records = adapter.parse(stdout, stderr, workdir)
    if not records and p.returncode != 0:
        return []
    return records


# ---------------------------------------------------------------------------
# dalfox — XSS scanner (JSON-lines)
# ---------------------------------------------------------------------------

def _dalfox_cmd(target: str, workdir: str, **opts) -> list[str]:
    return ["dalfox", "url", target, "--format", "json", "--silence", "--no-color"]


def _dalfox_parse(stdout: str, stderr: str, workdir: str) -> list[dict]:
    findings: list[dict] = []
    for line in _json_lines(stdout):
        if line.get("type") and line["type"] not in ("V", "R"):
            continue
        poc = line.get("poc") or line.get("data") or ""
        param = line.get("param") or ""
        title = line.get("cwe") or "Cross-Site Scripting (XSS)"
        if param:
            title = f"XSS via parameter '{param}'"
        findings.append({
            "title": title,
            "severity": "high",
            "evidence": poc,
            "endpoint": line.get("poc", "").split("?")[0] or None,
            "tool": "dalfox",
            "attack": "xss",
        })
    return findings


# ---------------------------------------------------------------------------
# sqlmap — SQL injection (plain-text stdout)
# ---------------------------------------------------------------------------

def _sqlmap_cmd(target: str, workdir: str, **opts) -> list[str]:
    return [
        "sqlmap", "-u", target, "--batch", "--forms",
        "--level=2", "--risk=1",
        "--output-dir", os.path.join(workdir, "sqlmap"),
        "--flush-session",
    ]


def _sqlmap_parse(stdout: str, stderr: str, workdir: str) -> list[dict]:
    findings: list[dict] = []
    current: dict | None = None
    evidence: list[str] = []
    in_block = False

    def flush() -> None:
        nonlocal current, evidence
        if current is not None:
            current["evidence"] = "\n".join(evidence).strip() or current.get("evidence", "")
            findings.append(current)
        current = None
        evidence = []

    for raw in (stdout + "\n" + stderr).splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if stripped.startswith("Parameter:"):
            flush()
            param = stripped.split(":", 1)[1].strip()
            current = {
                "title": f"SQL injection in parameter {param}",
                "severity": "high",
                "evidence": "",
                "tool": "sqlmap",
                "attack": "sqli",
                "parameter": param,
            }
            evidence = [stripped]
            in_block = True
        elif in_block and current is not None and stripped.startswith(("Type:", "Title:", "Payload:")):
            evidence.append(stripped)
            if stripped.startswith("Type:"):
                current["injection_type"] = stripped.split(":", 1)[1].strip()
            if stripped.startswith("Payload:"):
                current["payload"] = stripped.split(":", 1)[1].strip()
        elif in_block and current is not None and not stripped:
            # blank line ends the injection block but keep block open for more types
            continue
    flush()
    return findings


# ---------------------------------------------------------------------------
# katana — crawler (JSON-lines → url observations)
# ---------------------------------------------------------------------------

def _katana_cmd(target: str, workdir: str, **opts) -> list[str]:
    return ["katana", "-u", target, "-json", "-silent", "-depth", "2"]


def _katana_parse(stdout: str, stderr: str, workdir: str) -> list[dict]:
    obs: list[dict] = []
    for line in _json_lines(stdout):
        url = None
        req = line.get("request") or {}
        if isinstance(req, dict):
            url = req.get("endpoint") or req.get("url")
        url = url or line.get("url") or line.get("endpoint")
        if url:
            obs.append({"type": "url", "url": url, "tool": "katana"})
    # plain-text fallback: one URL per line
    if not obs:
        for raw in stdout.splitlines():
            u = raw.strip()
            if u.startswith(("http://", "https://")):
                obs.append({"type": "url", "url": u, "tool": "katana"})
    return obs


# ---------------------------------------------------------------------------
# nuclei — template scanner (JSON-lines)
# ---------------------------------------------------------------------------

def _nuclei_cmd(target: str, workdir: str, **opts) -> list[str]:
    return ["nuclei", "-u", target, "-jsonl", "-silent",
            "-severity", "medium,high,critical"]


def _nuclei_parse(stdout: str, stderr: str, workdir: str) -> list[dict]:
    findings: list[dict] = []
    for line in _json_lines(stdout):
        info = line.get("info") or {}
        name = info.get("name") or line.get("templateID") or "nuclei finding"
        severity = (info.get("severity") or "medium").lower()
        finding = {
            "title": name,
            "severity": severity,
            "evidence": line.get("matched-at") or line.get("matched") or "",
            "tool": "nuclei",
            "template": line.get("templateID"),
        }
        cve = _extract_cve(line)
        if cve:
            finding["cve"] = cve
        findings.append(finding)
    return findings


def _extract_cve(rec: dict) -> str | None:
    info = rec.get("info") or {}
    classification = info.get("classification") or {}
    for key in ("cve-id", "cve_id", "cve"):
        val = classification.get(key)
        if isinstance(val, list) and val:
            return str(val[0]).upper()
        if isinstance(val, str) and val:
            return val.upper()
    tid = rec.get("templateID") or ""
    if tid.upper().startswith("CVE-"):
        return tid.upper()
    return None


# ---------------------------------------------------------------------------
# ffuf — content discovery (JSON output file / stdout)
# ---------------------------------------------------------------------------

def _ffuf_cmd(target: str, workdir: str, **opts) -> list[str]:
    wordlist = opts.get("wordlist") or DEFAULT_WORDLIST
    return [
        "ffuf", "-u", f"{target.rstrip('/')}/FUZZ", "-w", wordlist,
        "-of", "json", "-o", os.path.join(workdir, "ffuf.json"),
        "-mc", "200,301,302,401,403",
    ]


def _ffuf_parse(stdout: str, stderr: str, workdir: str) -> list[dict]:
    data = None
    path = os.path.join(workdir, "ffuf.json")
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
        except Exception:
            data = None
    if data is None:
        try:
            data = json.loads(stdout)
        except Exception:
            return []
    obs: list[dict] = []
    for r in data.get("results", []):
        url = r.get("url")
        if not url:
            continue
        obs.append({
            "type": "endpoint",
            "url": url,
            "status": r.get("status"),
            "tool": "ffuf",
        })
    return obs


# ---------------------------------------------------------------------------
# nmap — port/service scan (XML on stdout)
# ---------------------------------------------------------------------------

def _nmap_cmd(target: str, workdir: str, **opts) -> list[str]:
    host = _host_of(target)
    return ["nmap", "-sV", "--top-ports", "100", "-oX", "-", host]


def _nmap_parse(stdout: str, stderr: str, workdir: str) -> list[dict]:
    xml_text = stdout.strip()
    if not xml_text.startswith("<"):
        # nmap may log noise before the XML; find the first '<'
        idx = xml_text.find("<")
        if idx < 0:
            return []
        xml_text = xml_text[idx:]
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    obs: list[dict] = []
    for port_el in root.iter("port"):
        state_el = port_el.find("state")
        if state_el is not None and state_el.get("state") != "open":
            continue
        svc_el = port_el.find("service")
        service = svc_el.get("name", "") if svc_el is not None else ""
        product = svc_el.get("product", "") if svc_el is not None else ""
        version = svc_el.get("version", "") if svc_el is not None else ""
        full_version = " ".join(p for p in (product, version) if p)
        obs.append({
            "type": "service",
            "port": int(port_el.get("portid", "0")),
            "protocol": port_el.get("protocol", "tcp"),
            "service": service,
            "version": full_version,
            "tool": "nmap",
        })
    return obs


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _json_lines(text: str) -> list[dict]:
    out: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _host_of(target: str) -> str:
    from urllib.parse import urlparse
    parsed = urlparse(target if "://" in target else f"//{target}")
    return parsed.hostname or target


# ---------------------------------------------------------------------------
# registry
# ---------------------------------------------------------------------------

ADAPTERS: dict[str, ToolAdapter] = {
    a.name: a
    for a in [
        ToolAdapter("dalfox", "dalfox", _dalfox_cmd, _dalfox_parse),
        ToolAdapter("sqlmap", "sqlmap", _sqlmap_cmd, _sqlmap_parse),
        ToolAdapter("katana", "katana", _katana_cmd, _katana_parse),
        ToolAdapter("nuclei", "nuclei", _nuclei_cmd, _nuclei_parse),
        ToolAdapter("ffuf", "ffuf", _ffuf_cmd, _ffuf_parse),
        ToolAdapter("nmap", "nmap", _nmap_cmd, _nmap_parse),
    ]
}


def available_adapters() -> list[str]:
    """Names of adapters whose binary is installed on this host."""
    return [name for name, a in ADAPTERS.items() if a.available()]
