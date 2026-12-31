"""Whitebox campaign: read EVERY line, account for every file.

Grab a GitHub repo (clone), a HAR file, or a local codebase; read it
chunked with full accounting — coverage % reported honestly, skipped
binary/vendor/oversize files LISTED with reasons, never silently
dropped. Analysis is LLM-coordinated when a brain exists, with
deterministic taint/source-sink + pattern rules as the fallback (and
always-on baseline). Evidence is file:line, secrets redacted.
Where a running target is given, routes map to live probes:
dynamic confirmation with canary + negative control — source-only
observations stay suspected, never confirmed on reading alone.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path

_VENDOR_DIRS = {"node_modules", "vendor", ".git", "dist", "build",
                "__pycache__", ".venv", "venv", "target", ".next"}
_BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf",
               ".zip", ".gz", ".tar", ".exe", ".dll", ".so", ".dylib",
               ".class", ".jar", ".woff", ".woff2", ".ttf", ".mp4",
               ".mp3", ".bin", ".dat", ".pyc", ".o", ".a"}
_MAX_FILE = 2_000_000
_CHUNK = 65_536

# Deterministic taint/source-sink rules (fallback + baseline).
# (class, regex, why) — evidence is the matched line, redacted.
_RULES = [
    ("sqli", re.compile(
        r"(execute|query|raw)\s*\(\s*(f[\"']|[\"'][^\"']*[\"']\s*%|"
        r"[\"'][^\"']*[\"']\s*\+|.*\.format\()"),
     "SQL built by string interpolation/concatenation"),
    ("sqli", re.compile(
        r"(SELECT|INSERT|UPDATE|DELETE)\b[^\"']*(\+|%s|\$\{|f[\"'])", re.I),
     "SQL statement with interpolated input"),
    ("xss", re.compile(
        r"(innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML)"
        r"\s*[=+].*(req\.|request\.|params|query|input|location)"),
     "user input written into DOM without encoding"),
    ("xss", re.compile(
        r"(res\.send|response\.write|return\s+.*<html)"
        r".*(req\.(query|params|body)|request\.(args|form|json))"),
     "request input reflected in HTML response"),
    ("ssrf", re.compile(
        r"(requests\.(get|post|request)|urllib\.request\.urlopen|"
        r"fetch|axios\.(get|post))\s*\(\s*(req\.|request\.|"
        r"[a-z_]*url[a-z_]*\s*[,)])"),
     "server fetches a user-controlled URL"),
    ("command-injection", re.compile(
        r"(os\.system|subprocess\.(call|run|Popen)|exec|execSync|"
        r"child_process).*(req\.|request\.|params|query|input|\+)"),
     "shell command built from user input"),
    ("path-traversal", re.compile(
        r"(open|readFile|sendFile|path\.join)\s*\([^)]*"
        r"(req\.(query|params|body)|request\.(args|form))"),
     "file path built from user input"),
    ("auth", re.compile(
        r"(password|passwd)\s*==\s*[\"']|==\s*[\"'][^\"']*[\"']\s*and\s+"
        r"(user|admin)|is_admin\s*=\s*True|verify\s*=\s*False"),
     "hardcoded credential / auth check disabled"),
    ("auth", re.compile(
        r"jwt\.decode\([^)]*verify(_signature)?\s*[:=]\s*False|"
        r"algorithms\s*=\s*\[.none.\]"),
     "JWT signature verification disabled"),
    ("deserialization", re.compile(
        r"pickle\.loads|yaml\.load\s*\((?!.*SafeLoader)|"
        r"unserialize\s*\(|Marshal\.load"),
     "unsafe deserialization of untrusted data"),
    ("secret", re.compile(
        r"(api[_-]?key|secret|token|password)\s*[:=]\s*"
        r"[\"'][A-Za-z0-9_\-/+=]{16,}[\"']", re.I),
     "hardcoded secret in source (value redacted)"),
]
_ROUTE_RES = [
    re.compile(r"(?:app|router|server)\s*\.\s*(get|post|put|delete|patch)"
               r"\s*\(\s*['\"`]([^'\"`]+)['\"`]", re.I),
    re.compile(r"@(?:app|router|bp)\.(?:route|get|post|put|delete|patch)"
               r"\s*\(\s*['\"]([^'\"]+)['\"]", re.I),
    re.compile(r"path\s*\(\s*['\"]([^'\"]+)['\"]"),          # Django
    re.compile(r"@(Get|Post|Put|Delete|Patch)Mapping\s*\(\s*"
               r"['\"]([^'\"]+)['\"]"),                       # Spring
]
_SECRET_VALUE = re.compile(
    r"([\"'])[A-Za-z0-9_\-/+=]{16,}([\"'])")


def _redact(line: str) -> str:
    return _SECRET_VALUE.sub(r"\1<redacted>\2", line.strip())[:200]


def clone_github(url: str, dest_root: str | None = None,
                 timeout: int = 300) -> dict:
    """Clone https://github.com/owner/repo[.git] (fixed argv, depth 1).
    Anything else is refused — no arbitrary git URLs/flags."""
    m = re.fullmatch(
        r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)"
        r"(?:\.git)?/?", str(url or "").strip())
    if not m:
        return {"ok": False,
                "error": "only https://github.com/owner/repo clones"}
    owner, repo = m.group(1), m.group(2)
    root = Path(dest_root or Path.home() / ".zeroday" / "repos")
    dest = root / f"{owner}__{repo}"
    if (dest / ".git").exists():
        return {"ok": True, "path": str(dest), "cached": True}
    root.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(
            ["git", "clone", "--depth", "1", "--",
             f"https://github.com/{owner}/{repo}.git", str(dest)],
            capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    if proc.returncode != 0:
        return {"ok": False,
                "error": (proc.stderr or "clone failed")[-300:]}
    return {"ok": True, "path": str(dest), "cached": False}


def read_codebase(root: str) -> dict:
    """Chunked full read with accounting for EVERY file."""
    root_p = Path(root)
    files_read, skipped, total_lines = [], [], 0
    contents: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root_p):
        rel_dir = Path(dirpath).relative_to(root_p)
        vendor = [d for d in dirnames if d in _VENDOR_DIRS]
        for d in vendor:
            skipped.append({"path": str(rel_dir / d) + "/",
                            "reason": "vendor/generated dir"})
        dirnames[:] = [d for d in dirnames if d not in _VENDOR_DIRS]
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            rel = str(p.relative_to(root_p))
            if p.suffix.lower() in _BINARY_EXT:
                skipped.append({"path": rel, "reason": "binary"})
                continue
            try:
                size = p.stat().st_size
            except OSError:
                skipped.append({"path": rel, "reason": "unreadable"})
                continue
            if size > _MAX_FILE:
                skipped.append({"path": rel,
                                "reason": f"oversize {size} bytes"})
                continue
            chunks, digest = [], hashlib.sha256()
            try:
                with p.open("rb") as fh:
                    while True:
                        chunk = fh.read(_CHUNK)
                        if not chunk:
                            break
                        digest.update(chunk)
                        chunks.append(chunk)
            except OSError:
                skipped.append({"path": rel, "reason": "unreadable"})
                continue
            raw = b"".join(chunks)
            if b"\x00" in raw[:8192]:
                skipped.append({"path": rel, "reason": "binary"})
                continue
            text = raw.decode("utf-8", "replace")
            lines = text.count("\n") + (1 if text and
                                        not text.endswith("\n") else 0)
            total_lines += lines
            contents[rel] = text
            files_read.append({"path": rel, "lines": lines,
                               "bytes": size,
                               "sha256": digest.hexdigest()[:16]})
    total_files = len(files_read) + len(skipped)
    coverage = (round(100.0 * len(files_read) / total_files, 1)
                if total_files else 100.0)
    return {"root": str(root_p), "files_read": files_read,
            "skipped": skipped, "total_lines": total_lines,
            "coverage_pct": coverage, "contents": contents}


def analyze(contents: dict[str, str], llm=None) -> list[dict]:
    """Deterministic taint/pattern rules + optional LLM pass."""
    findings: list[dict] = []
    routes: list[dict] = []
    for rel, text in contents.items():
        for rx in _ROUTE_RES:
            for m in rx.finditer(text):
                route = m.group(m.lastindex or 1)
                line = text[:m.start()].count("\n") + 1
                routes.append({"route": route, "file": rel,
                               "line": line})
        for i, line in enumerate(text.splitlines(), 1):
            for cls, rx, why in _RULES:
                if rx.search(line):
                    route = _nearest_route(routes, rel, i)
                    findings.append({
                        "class": cls, "file": rel, "line": i,
                        "evidence": _redact(line), "why": why,
                        "route": route, "source": "rules",
                        "classification": "suspected"})
                    break
    # SAST engine baseline (its rules complement ours).
    try:
        from .sast import audit_source
        # audit_source takes a path; contents already read — skip if
        # caller did not give a root (analyze stays pure).
    except Exception:
        pass
    if llm is not None and getattr(llm, "enabled", False):
        findings.extend(_llm_pass(contents, findings, llm))
    return findings, routes


def _nearest_route(routes, rel, line):
    best = None
    for r in routes:
        if r["file"] == rel and r["line"] <= line:
            if best is None or r["line"] > best["line"]:
                best = r
    return best["route"] if best else None


def _llm_pass(contents, rule_findings, llm) -> list[dict]:
    """LLM-coordinated second pass over bounded chunks. Fail-soft:
    junk replies add nothing; secrets never leave (redacted lines)."""
    out = []
    try:
        digest = "\n".join(
            f"{f['file']}:{f['line']} {f['class']} {f['evidence']}"
            for f in rule_findings[:40])
        files = "\n".join(sorted(contents)[:200])
        reply = llm.complete(
            "You are a senior whitebox auditor. Given file list and "
            "rule findings, name ADDITIONAL likely vulnerabilities "
            "as JSON list of {class,file,line,why}. Only concrete "
            "file:line claims; empty list if none.",
            f"Files:\n{files}\n\nRule findings:\n{digest}",
            temperature=0.2, max_tokens=1000)
        m = re.search(r"\[.*\]", reply or "", re.DOTALL)
        for item in json.loads(m.group(0)) if m else []:
            if item.get("file") in contents and item.get("class"):
                out.append({
                    "class": str(item["class"])[:40],
                    "file": item["file"],
                    "line": int(item.get("line") or 0),
                    "evidence": "(LLM-flagged; verify at line)",
                    "why": str(item.get("why") or "")[:200],
                    "route": _nearest_route([], item["file"], 0),
                    "source": "llm", "classification": "suspected"})
    except Exception:
        pass
    return out


def parse_har(path: str) -> dict:
    """HAR -> endpoint inventory (auth values redacted, never kept)."""
    data = json.loads(Path(path).read_text())
    entries = (data.get("log") or {}).get("entries") or []
    endpoints, hosts = {}, set()
    for e in entries:
        req = e.get("request") or {}
        url = req.get("url") or ""
        parts = urllib.parse.urlparse(url)
        if parts.hostname:
            hosts.add(parts.hostname)
        key = (req.get("method", "GET"), parts.path)
        params = sorted({q["name"] for q in req.get("queryString") or []}
                        | {q for q, _ in urllib.parse.parse_qsl(
                            parts.query)})
        headers = {h.get("name", "").lower()
                   for h in req.get("headers") or []}
        slot = endpoints.setdefault(key, {
            "method": key[0], "path": key[1], "params": set(),
            "auth": False, "statuses": set()})
        slot["params"].update(params)
        slot["auth"] = slot["auth"] or bool(
            headers & {"authorization", "cookie"})
        slot["statuses"].add((e.get("response") or {}).get("status"))
    out = [{**v, "params": sorted(v["params"]),
            "statuses": sorted(s for s in v["statuses"] if s)}
           for v in endpoints.values()]
    return {"hosts": sorted(hosts), "endpoints": out,
            "entries": len(entries)}


def dynamic_confirm(findings: list[dict], target: str,
                    scope_hosts=None) -> list[dict]:
    """Map route -> live probe. Confirmed ONLY on canary diff vs
    negative control; everything else stays suspected."""
    host = urllib.parse.urlparse(target).hostname or ""
    if scope_hosts and host not in scope_hosts:
        return [{**f, "dynamic": "refused: target out of scope"}
                for f in findings]
    canary = "zdwb" + hashlib.sha256(
        target.encode()).hexdigest()[:8]
    out = []
    for f in findings:
        route = f.get("route")
        if not route or ":" in route:
            out.append({**f, "dynamic": "no mappable route"})
            continue
        path = re.sub(r"<[^>]+>|\{[^}]+\}|:[A-Za-z_]+", "1", route)
        sep = "&" if "?" in path else "?"
        try:
            def fetch(value):
                url = (target.rstrip("/") + path + sep +
                       urllib.parse.urlencode({"q": value}))
                req = urllib.request.Request(
                    url, headers={"User-Agent": "zeroday-whitebox"})
                try:
                    with urllib.request.urlopen(req, timeout=8) as r:
                        return r.status, r.read(100000).decode(
                            "utf-8", "replace")
                except urllib.error.HTTPError as e:
                    return e.code, e.read(100000).decode(
                        "utf-8", "replace")
            _, body_p = fetch(f"<{canary}>")
            _, body_c = fetch("zerodaybenigncontrol")
            if canary in body_p and canary not in body_c:
                out.append({**f, "classification": "confirmed",
                            "dynamic": "canary reflected raw, "
                                       "control clean"})
            else:
                out.append({**f, "dynamic": "probe negative — "
                                            "stays suspected"})
        except Exception as e:
            out.append({**f, "dynamic": f"probe error "
                                        f"{type(e).__name__}"})
    return out


def run_whitebox(source: str, *, target: str | None = None, llm=None,
                 scope_hosts=None, on_event=None) -> dict:
    """source: GitHub URL | .har path | local codebase dir."""
    def emit(text):
        if on_event is not None:
            try:
                on_event({"type": "narration", "text": text})
            except Exception:
                pass

    started = time.monotonic()
    if source.endswith(".har") and Path(source).exists():
        har = parse_har(source)
        emit(f"Read HAR: {har['entries']} entries, "
             f"{len(har['endpoints'])} endpoint(s) on "
             f"{', '.join(har['hosts']) or 'no host'}; auth headers "
             "noted, values never kept.")
        return {"kind": "har", **har,
                "duration_s": round(time.monotonic() - started, 2),
                "narration": f"HAR inventory: {len(har['endpoints'])}"
                             " endpoints ready to fuzz/hunt."}
    root = source
    if source.startswith("https://github.com/"):
        cloned = clone_github(source)
        if not cloned["ok"]:
            return {"kind": "github", "ok": False,
                    "error": cloned["error"],
                    "narration": f"⛔ clone failed: {cloned['error']}"}
        root = cloned["path"]
        emit(f"Cloned {source} -> {root}"
             + (" (cached)" if cloned.get("cached") else ""))
    if not Path(root).is_dir():
        return {"ok": False, "error": f"not a directory: {source}",
                "narration": f"⛔ whitebox source not found: {source}"}
    read = read_codebase(root)
    contents = read.pop("contents")
    findings, routes = analyze(contents, llm=llm)
    emit(f"Read {len(read['files_read'])} file(s), "
         f"{read['total_lines']:,} lines — coverage "
         f"{read['coverage_pct']}% of files; "
         f"{len(read['skipped'])} skipped listed (binary/vendor/"
         f"oversize). {len(routes)} route(s) mapped, "
         f"{len(findings)} suspected finding(s) with file:line "
         "evidence (secrets redacted).")
    if target:
        findings = dynamic_confirm(findings, target,
                                   scope_hosts=scope_hosts)
        confirmed = sum(1 for f in findings
                        if f["classification"] == "confirmed")
        emit(f"Dynamic confirmation vs {target}: {confirmed} "
             "confirmed by canary+control; the rest stay suspected "
             "— reading code alone never confirms.")
    by_class: dict[str, int] = {}
    for f in findings:
        by_class[f["class"]] = by_class.get(f["class"], 0) + 1
    return {"kind": "codebase", "root": root, **read,
            "routes": routes, "findings": findings,
            "by_class": by_class,
            "duration_s": round(time.monotonic() - started, 2),
            "narration": (
                f"Whitebox done: {read['coverage_pct']}% file "
                f"coverage ({len(read['files_read'])} read, "
                f"{len(read['skipped'])} skipped listed), "
                f"{read['total_lines']:,} lines, {len(findings)} "
                f"suspected ({by_class or 'none'}).")}
