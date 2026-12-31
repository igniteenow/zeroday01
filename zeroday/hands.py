"""Hands: the agent's general-purpose tools (download / visit / write /
run / install / fuzz), scope-aware and approval-friendly.

A human pentester does more than fire attack modules: they download the
HAR, read the JS bundle, visit a page, write a quick script, run it,
install ffuf when it is missing and fuzz directories. These are those
hands, as plain functions the chat layer (and the LLM tool loop) can
drive. Safety posture matches the rest of zeroday:

* Network hands take an optional ``scope`` (a :class:`zeroday.scope.Scope`
  or a session scope dict). When a scope is set, the host — and every
  redirect hop — must be in scope, unless the operator explicitly
  approved that one fetch (``approved=True``). Redirects out of scope
  are never followed silently; the blocked hop is reported.
* Downloaded content is data, never code: it is size-capped, hashed,
  saved under a downloads directory and *summarized* (HAR/JS/HTML/JSON),
  never executed. Header/cookie values are redacted from summaries —
  only names and shapes survive.
* File writes are confined to caller-supplied roots (workspace / session
  / source root) with the secret-file denylist; escaping a root needs
  explicit approval.
* Code runs through :mod:`zeroday.sandbox` (jail + egress allowlist),
  and only with approval.
* Tool installs run fixed argv plans from the table below — never a
  shell string built from operator/model text — approval-gated, with a
  dry-run mode that shows the plan and touches nothing.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import threading
import sys
import time
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, urljoin, urlsplit

__all__ = [
    "KNOWN_TOOLS", "download_url", "visit_url", "write_file", "edit_file",
    "run_code", "tool_status", "install_plan", "install_tool",
    "fuzz_dirs", "summarize_download", "scope_allows",
]

MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024
MAX_VISIT_BYTES = 2 * 1024 * 1024
MAX_WRITE_BYTES = 1024 * 1024

_SECRET_GLOBS = (".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx",
                 "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*",
                 "credentials*", "secrets*", ".netrc", ".npmrc", ".pypirc",
                 ".kubeconfig", ".pgpass", ".my.cnf", "shadow", "passwd")


# --------------------------------------------------------------------------- #
# Scope plumbing
# --------------------------------------------------------------------------- #

class _DictScope:
    """Exact session-scope check. Unlike Scope.from_target (whose
    loopback model allows every loopback name), a conversational
    "only 127.0.0.1" means that host — a redirect to localhost is a
    different host and is not followed."""

    def __init__(self, scope: dict):
        self.hosts = [str(h).lower() for h in scope.get("hosts") or []]
        self.include_subdomains = bool(scope.get("include_subdomains"))
        # Sandbox egress reads .allowed/.exact_hosts (Scope shape).
        self.allowed = frozenset(self.hosts)
        self.exact_hosts = frozenset(self.hosts) \
            if scope.get("exact") else frozenset()
        self.target_host = self.hosts[0] if self.hosts else ""
        self.excluded = [str(h).lower()
                         for h in scope.get("excluded") or []]

    def _match(self, host: str, entries, subdomains: bool) -> bool:
        for entry in entries:
            if entry.startswith("*."):
                if host == entry[2:] or host.endswith(entry[1:]):
                    return True
            elif host == entry:
                return True
            elif subdomains and host.endswith("." + entry):
                return True
        return False

    def allows(self, url: str) -> bool:
        host = _host_of(url) or str(url).lower()
        if self._match(host, self.excluded, True):
            return False
        if not self.hosts:
            return True
        return self._match(host, self.hosts, self.include_subdomains)

    def check_url(self, url: str):
        host = _host_of(url) or str(url).lower()
        if self.allows(url):
            return True, f"{host} in scope"
        return False, (f"{host} outside scope {self.hosts}"
                       + (f" excluded={self.excluded}"
                          if self.excluded else ""))


def _scope_obj(scope):
    """Normalize a Scope / session-scope dict / None to a checker."""
    if scope is None:
        return None
    if hasattr(scope, "allows"):
        return scope
    if isinstance(scope, dict) and (scope.get("hosts")
                                    or scope.get("excluded")):
        return _DictScope(scope)
    return None


def scope_allows(scope, url: str) -> bool | None:
    """True/False when a scope is set, None when no scope constrains us."""
    obj = _scope_obj(scope)
    if obj is None:
        return None
    return obj.allows(url)


def _host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _is_loopback(url: str) -> bool:
    host = _host_of(url)
    return host in ("localhost", "::1") or host.startswith("127.")


# --------------------------------------------------------------------------- #
# Fetch core (manual redirects, per-hop scope check, size cap)
# --------------------------------------------------------------------------- #

def _fetch(url: str, *, scope=None, approved: bool = False,
           max_bytes: int = MAX_DOWNLOAD_BYTES, timeout: float = 30.0,
           session=None) -> dict:
    """GET ``url`` following redirects manually.

    Every hop is scope-checked when a scope is set; an out-of-scope hop
    stops the fetch and is reported (never followed) unless
    ``approved``. Returns {ok, status, final_url, headers, body(bytes),
    redirects:[...], blocked?...} — errors as dicts, never raises for
    ordinary network failure.
    """
    if not re.match(r"https?://", url or "", re.IGNORECASE):
        return {"error": f"not an http(s) URL: {url!r}", "blocked": True}
    obj = _scope_obj(scope)
    if obj is not None and not approved and not obj.allows(url):
        ok, reason = obj.check_url(url)
        return {"error": f"scope gate: {reason} — download/visit refused "
                         "(approve explicitly or widen the scope)",
                "blocked": True, "url": url}
    if session is None:
        import requests
        session = requests.Session()
    current, redirects = url, []
    for _hop in range(6):
        try:
            resp = session.get(current, timeout=timeout, stream=True,
                               allow_redirects=False,
                               headers={"User-Agent": "zeroday-agent"})
        except Exception as e:  # requests.RequestException and friends
            return {"error": f"fetch {current} failed: "
                             f"{type(e).__name__}: {e}", "url": url,
                    "redirects": redirects}
        status = int(getattr(resp, "status_code", 0) or 0)
        headers = dict(getattr(resp, "headers", {}) or {})
        location = headers.get("Location") or headers.get("location")
        if status in (301, 302, 303, 307, 308) and location:
            nxt = urljoin(current, location)
            redirects.append({"from": current, "to": nxt, "status": status})
            try:
                resp.close()
            except Exception:
                pass
            if not re.match(r"https?://", nxt, re.IGNORECASE):
                return {"error": f"redirect to non-http(s) {nxt!r} refused",
                        "blocked": True, "url": url,
                        "redirects": redirects, "status": status}
            if obj is not None and not approved and not obj.allows(nxt):
                _ok, reason = obj.check_url(nxt)
                return {"error": f"redirect out of scope not followed: "
                                 f"{current} -> {nxt} ({reason})",
                        "blocked": True, "url": url, "status": status,
                        "redirects": redirects, "final_url": current}
            current = nxt
            continue
        body = b""
        truncated = False
        try:
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                body += chunk
                if len(body) > max_bytes:
                    body = body[:max_bytes]
                    truncated = True
                    break
        except Exception as e:
            return {"error": f"reading {current} failed: "
                             f"{type(e).__name__}: {e}", "url": url,
                    "redirects": redirects}
        finally:
            try:
                resp.close()
            except Exception:
                pass
        return {"ok": True, "status": status, "final_url": current,
                "headers": headers, "body": body, "truncated": truncated,
                "redirects": redirects, "url": url}
    return {"error": "too many redirects (>5)", "url": url,
            "redirects": redirects}


# --------------------------------------------------------------------------- #
# Content sniffing + summaries (redacted: names/shapes, never values)
# --------------------------------------------------------------------------- #

def _sniff(body: bytes, url: str, content_type: str) -> str:
    head = body[:512].lstrip().lower()
    path = urlsplit(url).path.lower()
    if body[:4] == b"\x7fELF" or body[:2] == b"MZ" or \
            body[:4] in (b"PK\x03\x04", b"\x1f\x8b", b"%PDF"):
        return "binary"
    if head.startswith((b"<!doctype html", b"<html")) or \
            "text/html" in content_type:
        return "html"
    if head.startswith((b"{", b"[")):
        try:
            data = json.loads(body.decode("utf-8", "replace"))
        except ValueError:
            data = None
        if isinstance(data, dict) and isinstance(
                (data.get("log") or {}).get("entries"), list):
            return "har"
        if data is not None:
            return "json"
    if path.endswith(".har"):
        return "har"
    if path.endswith((".js", ".mjs")) or "javascript" in content_type:
        return "javascript"
    if "json" in content_type:
        return "json"
    try:
        body[:4096].decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


_AUTH_PATH_RE = re.compile(
    r"(login|logout|signin|sign-in|auth|oauth|token|session|password|"
    r"register|signup|mfa|otp|saml|sso)", re.IGNORECASE)
_JS_ENDPOINT_RE = re.compile(
    r"""["'`](/(?:api|v\d|rest|graphql|auth|oauth|users?|admin|internal)"""
    r"""[A-Za-z0-9_\-./{}:$]*)["'`]""")
_JS_URL_RE = re.compile(r"https?://[A-Za-z0-9.\-]+(?::\d+)?[A-Za-z0-9_\-./]*")


def _summarize_har(data: dict, scope=None) -> dict:
    entries = (data.get("log") or {}).get("entries") or []
    hosts: Counter = Counter()
    statuses: Counter = Counter()
    endpoints: Counter = Counter()
    auth_flows, param_names = [], set()
    for entry in entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url") or "")
        host = _host_of(url) or "(unknown)"
        hosts[host] += 1
        statuses[str(resp.get("status") or "?")] += 1
        path = urlsplit(url).path or "/"
        endpoints[f"{str(req.get('method') or 'GET').upper()} {host}{path}"] += 1
        for key, _val in parse_qsl(urlsplit(url).query):
            param_names.add(key)
        header_names = [str(h.get("name") or "").lower()
                        for h in req.get("headers") or []]
        cookie_names = [str(c.get("name") or "")
                        for c in req.get("cookies") or []]
        markers = []
        if "authorization" in header_names:
            markers.append("Authorization header")
        if "cookie" in header_names or cookie_names:
            markers.append("cookies: " + ", ".join(cookie_names[:6])
                           if cookie_names else "Cookie header")
        if _AUTH_PATH_RE.search(path):
            markers.append("auth-looking path")
        if markers and len(auth_flows) < 25:
            auth_flows.append({
                "request": f"{str(req.get('method') or 'GET').upper()} "
                           f"{host}{path}",
                "status": resp.get("status"), "markers": markers})
    out = {"kind": "har", "entries": len(entries),
           "hosts": dict(hosts.most_common(20)),
           "statuses": dict(statuses.most_common()),
           "endpoints": [e for e, _ in endpoints.most_common(40)],
           "endpoint_count": len(endpoints),
           "query_param_names": sorted(param_names)[:40],
           "auth_flows": auth_flows}
    obj = _scope_obj(scope)
    if obj is not None:
        out["in_scope_hosts"] = sorted(h for h in hosts if obj.allows(h))
        out["out_of_scope_hosts"] = sorted(
            h for h in hosts if not obj.allows(h))
    lines = [f"HAR: **{len(entries)} entries**, {len(hosts)} host(s), "
             f"{len(endpoints)} distinct endpoint(s); statuses "
             + ", ".join(f"{k}×{v}" for k, v in statuses.most_common(6))]
    lines.append("hosts: " + ", ".join(
        f"{h}×{n}" for h, n in hosts.most_common(10)))
    if "out_of_scope_hosts" in out and out["out_of_scope_hosts"]:
        lines.append("⚠ out-of-scope hosts in HAR (observe only, do not "
                     "attack): " + ", ".join(out["out_of_scope_hosts"][:10]))
    if auth_flows:
        lines.append(f"auth flows ({len(auth_flows)} shown, values "
                     "redacted):")
        lines += [f"- {a['request']} -> {a['status']} "
                  f"[{'; '.join(a['markers'])}]" for a in auth_flows[:10]]
    lines.append("top endpoints:")
    lines += [f"- `{e}`" for e in out["endpoints"][:15]]
    out["text"] = "\n".join(lines)
    return out


def summarize_download(body: bytes, url: str, content_type: str = "",
                       scope=None) -> dict:
    """Sniff + summarize downloaded bytes. Never executes anything."""
    kind = _sniff(body, url, (content_type or "").lower())
    text = body.decode("utf-8", "replace")
    if kind == "har":
        try:
            return _summarize_har(json.loads(text), scope=scope)
        except ValueError:
            return {"kind": "har", "error": "HAR is not valid JSON",
                    "text": "HAR file is not valid JSON — kept on disk "
                            "for manual inspection."}
    if kind == "json":
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict):
            keys = sorted(str(k) for k in data)[:30]
            return {"kind": "json", "keys": keys,
                    "text": f"JSON object, keys: {', '.join(keys) or '(none)'}"}
        if isinstance(data, list):
            return {"kind": "json", "items": len(data),
                    "text": f"JSON array, {len(data)} item(s)"}
        return {"kind": "json", "text": "JSON scalar document"}
    if kind == "javascript":
        endpoints = sorted(set(_JS_ENDPOINT_RE.findall(text)))
        urls = sorted(set(_JS_URL_RE.findall(text)))
        hosts = sorted({_host_of(u) for u in urls if _host_of(u)})
        lines = [f"JavaScript bundle ({len(body)} B): "
                 f"**{len(endpoints)} endpoint path(s)**, "
                 f"{len(hosts)} host(s) referenced"]
        lines += [f"- `{e}`" for e in endpoints[:25]]
        if hosts:
            lines.append("hosts: " + ", ".join(hosts[:10]))
        return {"kind": kind, "endpoints": endpoints[:100],
                "hosts": hosts, "text": "\n".join(lines)}
    if kind == "html":
        return _summarize_html(text, url)
    if kind == "text":
        lines = text.splitlines()
        return {"kind": kind, "lines": len(lines),
                "text": f"text file, {len(lines)} line(s)"}
    return {"kind": "binary",
            "text": f"binary content ({len(body)} B) — saved, not executed"}


def _summarize_html(text: str, url: str) -> dict:
    title_m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:160] \
        if title_m else ""
    links = sorted({urljoin(url, m) for m in re.findall(
        r"""(?:href|src)\s*=\s*["']([^"'#]+)["']""", text, re.I)})
    forms = []
    for form_m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", text,
                              re.I | re.S):
        attrs, inner = form_m.group(1), form_m.group(2)
        action_m = re.search(r"""action\s*=\s*["']([^"']*)["']""",
                             attrs, re.I)
        method_m = re.search(r"""method\s*=\s*["']([^"']*)["']""",
                             attrs, re.I)
        inputs = re.findall(r"""<input[^>]*\bname\s*=\s*["']([^"']+)["']""",
                            inner, re.I)
        forms.append({"action": urljoin(url, action_m.group(1))
                      if action_m else url,
                      "method": (method_m.group(1) if method_m
                                 else "get").upper(),
                      "inputs": inputs[:20]})
    scripts = [l for l in links if urlsplit(l).path.endswith((".js", ".mjs"))]
    lines = [f"HTML page" + (f" — **{title}**" if title else "")
             + f": {len(links)} link(s)/asset(s), {len(forms)} form(s), "
               f"{len(scripts)} script(s)"]
    for f in forms[:10]:
        lines.append(f"- form {f['method']} `{f['action']}` "
                     f"inputs: {', '.join(f['inputs']) or '(none named)'}")
    same_host = [l for l in links if _host_of(l) == _host_of(url)]
    lines += [f"- `{l}`" for l in same_host[:15]]
    return {"kind": "html", "title": title, "links": links[:100],
            "forms": forms[:25], "scripts": scripts[:25],
            "text": "\n".join(lines)}


# --------------------------------------------------------------------------- #
# download_url / visit_url
# --------------------------------------------------------------------------- #

def _safe_filename(url: str, headers: dict) -> str:
    disp = headers.get("Content-Disposition") or \
        headers.get("content-disposition") or ""
    m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', disp)
    name = m.group(1) if m else Path(urlsplit(url).path).name
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", name or "").strip(".-")
    if not name:
        name = "download-" + hashlib.sha256(url.encode()).hexdigest()[:10]
    return name[:120]


def download_url(url: str, *, dest_dir=None, scope=None,
                 approved: bool = False,
                 max_bytes: int = MAX_DOWNLOAD_BYTES,
                 timeout: float = 30.0, session=None) -> dict:
    """Download one file (scope-aware, capped, hashed, summarized).

    Saves under ``dest_dir`` (default ``~/.zeroday/downloads``), never
    overwriting an existing file and never executing the content.
    """
    fetched = _fetch(url, scope=scope, approved=approved,
                     max_bytes=max_bytes, timeout=timeout, session=session)
    if fetched.get("error"):
        return fetched
    body = fetched["body"]
    dest = Path(dest_dir).expanduser() if dest_dir else \
        Path.home() / ".zeroday" / "downloads"
    dest.mkdir(parents=True, exist_ok=True)
    name = _safe_filename(fetched["final_url"], fetched["headers"])
    path = dest / name
    stem, suffix = path.stem, path.suffix
    n = 1
    while path.exists():
        path = dest / f"{stem}-{n}{suffix}"
        n += 1
    path.write_bytes(body)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    sha = hashlib.sha256(body).hexdigest()
    summary = summarize_download(
        body, fetched["final_url"],
        fetched["headers"].get("Content-Type", ""), scope=scope)
    lines = [f"Downloaded `{fetched['final_url']}` -> `{path}` "
             f"({len(body)} B, HTTP {fetched['status']}, "
             f"sha256 `{sha[:16]}…`"
             + (", TRUNCATED at cap" if fetched["truncated"] else "")
             + "). Saved only — never executed."]
    if fetched["redirects"]:
        lines.append("redirects: " + " -> ".join(
            [url] + [r["to"] for r in fetched["redirects"]]))
    if summary.get("text"):
        lines.append(summary["text"])
    return {"ok": True, "url": url, "final_url": fetched["final_url"],
            "status": fetched["status"], "path": str(path),
            "bytes": len(body), "sha256": sha,
            "truncated": fetched["truncated"],
            "redirects": fetched["redirects"],
            "summary": {k: v for k, v in summary.items() if k != "text"},
            "text": "\n".join(lines)}


def visit_url(url: str, *, scope=None, approved: bool = False,
              timeout: float = 20.0, session=None) -> dict:
    """Fetch + summarize one page (scope-gated, redirects checked)."""
    fetched = _fetch(url, scope=scope, approved=approved,
                     max_bytes=MAX_VISIT_BYTES, timeout=timeout,
                     session=session)
    if fetched.get("error"):
        return fetched
    headers = {k.lower(): v for k, v in fetched["headers"].items()}
    summary = summarize_download(
        fetched["body"], fetched["final_url"],
        headers.get("content-type", ""), scope=scope)
    security = [h for h in ("content-security-policy",
                            "strict-transport-security",
                            "x-frame-options", "x-content-type-options")
                if h in headers]
    lines = [f"Visited `{fetched['final_url']}` — HTTP "
             f"{fetched['status']}, {len(fetched['body'])} B"
             + (f", server: {headers['server']}" if headers.get("server")
                else "")
             + f"; security headers present: "
               f"{', '.join(security) or 'none of CSP/HSTS/XFO/XCTO'}"]
    if fetched["redirects"]:
        lines.append("redirects: " + " -> ".join(
            [url] + [r["to"] for r in fetched["redirects"]]))
    if summary.get("text"):
        lines.append(summary["text"])
    return {"ok": True, "url": url, "final_url": fetched["final_url"],
            "status": fetched["status"], "bytes": len(fetched["body"]),
            "redirects": fetched["redirects"],
            "summary": {k: v for k, v in summary.items() if k != "text"},
            "text": "\n".join(lines)}


# --------------------------------------------------------------------------- #
# write_file / edit_file (confined)
# --------------------------------------------------------------------------- #

def _confined(path: str, roots) -> tuple[Path | None, str | None]:
    raw = os.path.expanduser(str(path or ""))
    if not raw:
        return None, "no path given"
    candidate = Path(raw) if os.path.isabs(raw) else None
    root_list = [Path(r).expanduser() for r in (roots or []) if r]
    if candidate is None:
        if not root_list:
            return None, "no workspace root configured for relative paths"
        candidate = root_list[0] / raw
    real = Path(os.path.realpath(candidate))
    base = real.name.lower()
    if any(fnmatch.fnmatch(base, pat) for pat in _SECRET_GLOBS):
        return None, f"{path!r} matches the secret-file denylist"
    for root in root_list:
        root_real = Path(os.path.realpath(root))
        try:
            if os.path.commonpath([str(root_real), str(real)]) == \
                    str(root_real):
                return real, None
        except ValueError:
            continue
    return None, (f"{path!r} is outside the allowed roots "
                  f"{[str(r) for r in root_list]}")


def write_file(path: str, content: str, *, roots=(),
               approved: bool = False) -> dict:
    """Write ``content`` to ``path`` confined to ``roots``.

    Outside every root needs ``approved=True`` (operator said yes);
    secret-shaped filenames are refused either way.
    """
    data = str(content or "")
    if len(data.encode()) > MAX_WRITE_BYTES:
        return {"error": f"content over {MAX_WRITE_BYTES} B cap",
                "blocked": True}
    real, refuse = _confined(path, roots)
    if real is None:
        if approved and "secret-file" not in (refuse or ""):
            real = Path(os.path.realpath(os.path.expanduser(str(path))))
            if any(fnmatch.fnmatch(real.name.lower(), pat)
                   for pat in _SECRET_GLOBS):
                return {"error": refuse, "blocked": True}
        else:
            return {"error": refuse, "blocked": True}
    real.parent.mkdir(parents=True, exist_ok=True)
    existed = real.exists()
    tmp = real.with_suffix(real.suffix + ".tmp")
    tmp.write_text(data, encoding="utf-8")
    tmp.replace(real)
    return {"ok": True, "path": str(real), "bytes": len(data.encode()),
            "created": not existed,
            "text": f"{'Wrote' if existed else 'Created'} `{real}` "
                    f"({len(data.encode())} B, "
                    f"{data.count(chr(10)) + 1} line(s))."}


def edit_file(path: str, old: str, new: str, *, roots=(),
              approved: bool = False) -> dict:
    """Replace the first exact occurrence of ``old`` with ``new``."""
    real, refuse = _confined(path, roots)
    if real is None:
        if approved and "secret-file" not in (refuse or ""):
            real = Path(os.path.realpath(os.path.expanduser(str(path))))
        else:
            return {"error": refuse, "blocked": True}
    if not real.is_file():
        return {"error": f"no such file: {real}"}
    text = real.read_text(encoding="utf-8", errors="replace")
    if not old or old not in text:
        return {"error": f"exact text not found in {real} — nothing "
                         "changed"}
    updated = text.replace(old, str(new), 1)
    if len(updated.encode()) > MAX_WRITE_BYTES:
        return {"error": f"result over {MAX_WRITE_BYTES} B cap",
                "blocked": True}
    tmp = real.with_suffix(real.suffix + ".tmp")
    tmp.write_text(updated, encoding="utf-8")
    tmp.replace(real)
    return {"ok": True, "path": str(real),
            "text": f"Edited `{real}` (1 replacement, "
                    f"{len(updated.encode())} B). "}


# --------------------------------------------------------------------------- #
# run_code (sandboxed, approval required by caller contract)
# --------------------------------------------------------------------------- #

def run_code(language: str, code: str, *, jail_root: str, scope=None,
             approved: bool = False, timeout: int = 60) -> dict:
    """Run python/bash through the sandbox jail + egress allowlist."""
    if not approved:
        return {"error": "run_code needs operator approval — nothing run",
                "blocked": True}
    lang = str(language or "python").lower()
    if lang in ("python", "python3", "py"):
        command = [sys.executable, "-c", str(code or "")]
    elif lang in ("bash", "sh", "shell"):
        shell = shutil.which("bash") or shutil.which("sh")
        if not shell:
            return {"error": "no bash/sh on this system"}
        command = [shell, "-c", str(code or "")]
    else:
        return {"error": f"unsupported language {language!r} "
                         "(python|bash)"}
    from .sandbox import run_sandboxed
    # Sandbox egress needs a real Scope (egress_resolved_allowed);
    # a session-scope dict converts via scope_from_session.
    if isinstance(scope, dict):
        from .scope import scope_from_session
        sandbox_scope = scope_from_session(scope)
    else:
        sandbox_scope = scope
    result = run_sandboxed(command, jail_root=jail_root, timeout=timeout,
                           description=f"run_code {lang}",
                           scope=sandbox_scope)
    out = (result.get("stdout") or "").strip()
    err = (result.get("stderr") or "").strip()
    result["language"] = lang
    result["text"] = (f"`run_code {lang}` exit {result.get('exit', '?')}"
                      + (f" — {result['error']}" if result.get("error")
                         else "")
                      + f":\n\n```\n{(out or err or '(no output)')[:3000]}\n```")
    return result


# --------------------------------------------------------------------------- #
# External tools: status + install plans
# --------------------------------------------------------------------------- #

# Fixed install argv per tool/manager — never built from user text.
KNOWN_TOOLS: dict[str, dict] = {
    "nmap": {"version_args": ["--version"], "purpose": "port/service scan",
             "apt": ["nmap"], "brew": ["nmap"], "winget": ["Insecure.Nmap"]},
    "ffuf": {"version_args": ["-V"], "purpose": "directory/content fuzzing",
             "apt": ["ffuf"], "brew": ["ffuf"],
             "go": "github.com/ffuf/ffuf/v2@latest"},
    "katana": {"version_args": ["-version"], "purpose": "crawling",
               "go": "github.com/projectdiscovery/katana/cmd/katana@latest"},
    "nuclei": {"version_args": ["-version"], "purpose": "template scanning",
               "brew": ["nuclei"],
               "go": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"},
    "subfinder": {"version_args": ["-version"],
                  "purpose": "subdomain enumeration",
                  "go": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"},
    "httpx": {"version_args": ["-version"], "purpose": "HTTP probing",
              "go": "github.com/projectdiscovery/httpx/cmd/httpx@latest"},
    "dalfox": {"version_args": ["version"], "purpose": "XSS scanning",
               "go": "github.com/hahwul/dalfox/v2@latest"},
    "sqlmap": {"version_args": ["--version"], "purpose": "SQL injection",
               "apt": ["sqlmap"], "brew": ["sqlmap"],
               "pipx": ["sqlmap"], "pip": ["sqlmap"]},
}


def _tool_version(tool: str, path: str | None = None) -> str | None:
    exe = path or shutil.which(tool)
    if not exe:
        return None
    try:
        proc = subprocess.run(
            [exe, *KNOWN_TOOLS[tool]["version_args"]],
            capture_output=True, text=True, timeout=8)
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = (proc.stdout or proc.stderr or "").strip().splitlines()
    return out[0].strip()[:120] if out else "(present, version unknown)"


def tool_status(tools=None) -> dict:
    """Presence + version for the known external tools."""
    names = [str(t).lower() for t in tools] if tools else list(KNOWN_TOOLS)
    rows = []
    for name in names:
        if name not in KNOWN_TOOLS:
            rows.append({"tool": name, "known": False, "present": False})
            continue
        path = shutil.which(name)
        rows.append({"tool": name, "known": True,
                     "purpose": KNOWN_TOOLS[name]["purpose"],
                     "present": bool(path), "path": path,
                     "version": _tool_version(name, path) if path else None})
    lines = ["External tools:"]
    for r in rows:
        if not r["known"]:
            lines.append(f"- `{r['tool']}` — unknown tool")
        elif r["present"]:
            lines.append(f"- `{r['tool']}` ✓ {r['version']} ({r['path']})"
                         f" — {r['purpose']}")
        else:
            lines.append(f"- `{r['tool']}` ✗ missing — {r['purpose']} "
                         f"(say **install {r['tool']}**)")
    return {"tools": rows, "text": "\n".join(lines)}


def install_plan(tool: str, *, system: str | None = None,
                 which=shutil.which) -> dict:
    """The exact argv plan to install ``tool`` on this OS (no execution).

    Preference order is user-level first where it exists (pipx/pip/go/
    brew/winget), then the system package manager (apt, via sudo).
    """
    name = str(tool or "").lower().strip()
    if name not in KNOWN_TOOLS:
        return {"error": f"unknown tool {tool!r} — known: "
                         + ", ".join(sorted(KNOWN_TOOLS))}
    spec = KNOWN_TOOLS[name]
    system = (system or platform.system()).lower()
    commands: list[list[str]] = []
    manager = None
    if system == "windows":
        if spec.get("winget") and which("winget"):
            manager = "winget"
            commands = [["winget", "install", "--id", spec["winget"][0],
                         "-e", "--accept-source-agreements",
                         "--accept-package-agreements"]]
        elif spec.get("pipx") and which("pipx"):
            manager, commands = "pipx", [["pipx", "install", *spec["pipx"]]]
        elif spec.get("pip"):
            manager = "pip"
            commands = [[sys.executable, "-m", "pip", "install", "--user",
                         *spec["pip"]]]
        elif spec.get("go") and which("go"):
            manager, commands = "go", [["go", "install", "-v", spec["go"]]]
    elif system == "darwin":
        if spec.get("brew") and which("brew"):
            manager, commands = "brew", [["brew", "install", *spec["brew"]]]
        elif spec.get("pipx") and which("pipx"):
            manager, commands = "pipx", [["pipx", "install", *spec["pipx"]]]
        elif spec.get("go") and which("go"):
            manager, commands = "go", [["go", "install", "-v", spec["go"]]]
        elif spec.get("pip"):
            manager = "pip"
            commands = [[sys.executable, "-m", "pip", "install", "--user",
                         *spec["pip"]]]
    else:  # linux and friends
        if spec.get("pipx") and which("pipx"):
            manager, commands = "pipx", [["pipx", "install", *spec["pipx"]]]
        elif spec.get("apt") and which("apt-get"):
            manager = "apt"
            commands = [["sudo", "apt-get", "update"],
                        ["sudo", "apt-get", "install", "-y", *spec["apt"]]]
        elif spec.get("go") and which("go"):
            manager, commands = "go", [["go", "install", "-v", spec["go"]]]
        elif spec.get("pip"):
            manager = "pip"
            commands = [[sys.executable, "-m", "pip", "install", "--user",
                         *spec["pip"]]]
        elif spec.get("brew") and which("brew"):
            manager, commands = "brew", [["brew", "install", *spec["brew"]]]
    if not commands:
        needs = ("Go (https://go.dev/dl)" if spec.get("go") else
                 "a supported package manager")
        return {"tool": name, "present": bool(which(name)),
                "error": f"no install route for {name} on {system} — "
                         f"install {needs} first, then retry",
                "commands": []}
    return {"tool": name, "present": bool(which(name)),
            "version": _tool_version(name) if which(name) else None,
            "manager": manager, "system": system, "commands": commands,
            "command_text": " && ".join(" ".join(c) for c in commands)}


def install_tool(tool: str, *, dry_run: bool = False,
                 approved: bool = False, runner=None,
                 system: str | None = None) -> dict:
    """Install one known tool. Dry-run shows the plan; real installs
    need ``approved=True`` and verify the version afterwards."""
    name = str(tool or "").lower().strip()
    plan = install_plan(name, system=system)
    if plan.get("error") and not plan.get("commands"):
        # Already-present check still wins over a missing route.
        if shutil.which(name):
            version = _tool_version(name)
            return {"ok": True, "tool": name, "present": True,
                    "version": version,
                    "text": f"`{name}` is already installed: {version}"}
        return plan
    if plan["present"]:
        return {"ok": True, "tool": name, "present": True,
                "version": plan.get("version"),
                "text": f"`{name}` is already installed: "
                        f"{plan.get('version')}"}
    if dry_run:
        return {"ok": True, "tool": name, "dry_run": True, "plan": plan,
                "text": f"Install plan for `{name}` via {plan['manager']} "
                        f"on {plan['system']} (dry-run, nothing run):\n"
                        f"`{plan['command_text']}`"}
    if not approved:
        return {"error": f"installing {name} needs operator approval — "
                         f"plan: {plan['command_text']}",
                "blocked": True, "plan": plan}
    run = runner or (lambda argv: subprocess.run(
        argv, capture_output=True, text=True, timeout=900))
    outputs = []
    for argv in plan["commands"]:
        try:
            proc = run(argv)
        except Exception as e:
            return {"error": f"install {name}: {' '.join(argv)} raised "
                             f"{type(e).__name__}: {e}", "plan": plan}
        outputs.append({"argv": argv, "exit": proc.returncode,
                        "tail": ((proc.stdout or "") +
                                 (proc.stderr or ""))[-800:]})
        if proc.returncode != 0:
            return {"error": f"install {name} failed at "
                             f"`{' '.join(argv)}` (exit "
                             f"{proc.returncode}) — see output",
                    "plan": plan, "outputs": outputs}
    version = _tool_version(name)
    if not shutil.which(name):
        return {"error": f"install {name} ran but the binary is still "
                         "not on PATH (Go installs land in ~/go/bin — "
                         "add it to PATH)", "plan": plan,
                "outputs": outputs}
    return {"ok": True, "tool": name, "present": True, "version": version,
            "plan": plan, "outputs": outputs,
            "text": f"Installed `{name}` via {plan['manager']}: {version}"}


# --------------------------------------------------------------------------- #
# fuzz_dirs (builtin prober; ffuf when present + wordlist given)
# --------------------------------------------------------------------------- #

def fuzz_dirs(base_url: str, *, scope=None, approved: bool = False,
              wordlist: str | None = None, paths=None,
              timeout: float = 8.0, session=None,
              on_event=None) -> dict:
    """Directory/content discovery against an in-scope base URL.

    Uses ffuf when it is installed *and* a wordlist is supplied;
    otherwise a builtin prober over the enumeration COMMON_PATHS (plus
    caller paths), with a soft-404 baseline so SPA catch-alls do not
    flood the results. Out-of-scope bases are refused outright —
    approval does not widen scope for active probing.
    """
    if not re.match(r"https?://", base_url or "", re.IGNORECASE):
        return {"error": f"not an http(s) URL: {base_url!r}",
                "blocked": True}
    obj = _scope_obj(scope)
    if obj is not None and not obj.allows(base_url):
        _ok, reason = obj.check_url(base_url)
        return {"error": f"scope gate: {reason} — fuzzing refused "
                         "(update the scope first)", "blocked": True}
    if wordlist and shutil.which("ffuf") and os.path.exists(wordlist):
        from .toolchain import run_ffuf
        result = run_ffuf(base_url, wordlist)
        if result is not None:
            return {"ok": True, "tool": "ffuf", "base_url": base_url,
                    "raw": result.get("raw", ""),
                    "text": f"ffuf against `{base_url}` with "
                            f"`{wordlist}`:\n```\n"
                            f"{(result.get('raw') or '')[:3000]}\n```"}
    from .enumeration import COMMON_PATHS
    candidates = list(dict.fromkeys(
        [str(p).lstrip("/") for p in (paths or [])] + COMMON_PATHS))[:160]
    injected_session = session is not None
    if session is None:
        import requests
        session = requests.Session()
    _tls = threading.local()

    def _session():
        # requests.Session is not thread-safe; one per worker thread
        # (an injected test session is used as-is, serialized by pool
        # size 1 below only when it lacks a real adapter — fakes are
        # typically stateless, so parallel is fine).
        if injected_session:
            return session
        sess = getattr(_tls, "session", None)
        if sess is None:
            import requests
            sess = _tls.session = requests.Session()
        return sess

    def probe(path: str):
        url = base_url.rstrip("/") + "/" + path
        try:
            resp = _session().get(url, timeout=timeout,
                                  allow_redirects=False,
                                  headers={"User-Agent": "zeroday-agent"})
            return int(resp.status_code), len(resp.content or b""), \
                resp.headers.get("Location", "")
        except Exception:
            return None, 0, ""

    baseline_status, baseline_size, _ = probe(
        "zeroday-nonexistent-" + hashlib.sha256(
            str(time.time()).encode()).hexdigest()[:10])
    found = []
    # Parallel prober (phase 2): bounded workers, results in candidate
    # order, live step per completion.
    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        results = list(ex.map(probe, candidates))
    for path, (status, size, location) in zip(candidates, results):
        if on_event is not None:
            try:
                on_event({"type": "step", "name": f"fuzz /{path}",
                          "state": "completed",
                          "result": str(status or "error")})
            except Exception:
                pass
        if status is None or status in (404, 400):
            continue
        if status == baseline_status and size == baseline_size \
                and status == 200:
            continue  # soft-404 / SPA catch-all
        found.append({"path": "/" + path, "status": status,
                      "bytes": size,
                      "location": location or None})
    lines = [f"Directory fuzz on `{base_url}`: probed "
             f"{len(candidates)} path(s) (builtin prober"
             + ("" if shutil.which("ffuf") else
                "; ffuf not installed — say **install ffuf** for "
                "wordlist fuzzing")
             + f"), **{len(found)} interesting** "
               f"(soft-404 baseline: {baseline_status}/{baseline_size} B):"]
    lines += [f"- `{f['path']}` -> {f['status']} ({f['bytes']} B)"
              + (f" Location: {f['location']}" if f["location"] else "")
              for f in found[:40]]
    if not found:
        lines.append("- nothing beyond the baseline — that is a result, "
                     "not proof the surface is empty")
    return {"ok": True, "tool": "builtin", "base_url": base_url,
            "probed": len(candidates), "found": found,
            "baseline": {"status": baseline_status,
                         "bytes": baseline_size},
            "text": "\n".join(lines)}
