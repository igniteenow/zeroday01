"""Cross-session target snapshots + diffing (Hermes-video parity).

A snapshot stores what a target looked like last time — config files
(``appsettings.json`` and friends), GraphQL schema/introspection,
endpoint inventory, JS bundle hashes — with timestamp, sha256 and
size. On revisit the agent diffs fresh artifacts against the stored
snapshot and narrates what's new and why it matters (config grew
6.6KB -> 8.8KB, new ``frontend.ASTRO_EnvApiRoot``, new endpoints,
schema type/field changes), then hunts the fresh surface first
instead of re-treading the old one.

Store: JSON at ``~/.zeroday/snapshots.json``
(``ZERODAY_SNAPSHOT_STORE`` overrides), keyed by host. Secrets are
never stored: config *keys* and sizes/hashes only, values redacted
to their shape (API-root URLs are kept — they are surface, not
credentials; token-shaped values are dropped).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

__all__ = [
    "snapshot_store_path", "make_artifact", "record_snapshot",
    "load_snapshot", "diff_snapshot", "render_diff_narration",
    "extract_api_roots", "extract_config_keys", "extract_endpoints",
    "schema_types",
]

_SECRET_VALUE = re.compile(
    r"(?i)(key|secret|token|password|passwd|credential|auth)")


def snapshot_store_path() -> Path:
    env = os.environ.get("ZERODAY_SNAPSHOT_STORE")
    return Path(env).expanduser() if env else \
        Path.home() / ".zeroday" / "snapshots.json"


def _host(target: str) -> str:
    t = str(target or "")
    if "://" not in t:
        t = "https://" + t
    return (urlsplit(t).hostname or t).lower()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_config_keys(content) -> list[str]:
    """Flattened dotted keys of a JSON config (keys only, no values)."""
    try:
        obj = json.loads(content) if isinstance(
            content, (str, bytes)) else content
    except Exception:
        return []
    keys: list[str] = []

    def walk(node, prefix=""):
        if isinstance(node, dict):
            for k, v in node.items():
                path = f"{prefix}.{k}" if prefix else str(k)
                keys.append(path)
                walk(v, path)
        elif isinstance(node, list):
            for v in node[:5]:
                walk(v, prefix)
    walk(obj)
    return sorted(set(keys))


def extract_api_roots(content) -> dict[str, str]:
    """``*ApiRoot*``/``*BaseUrl*``-style config values + absolute API
    URLs found in config/JS text. Token-shaped values are dropped."""
    roots: dict[str, str] = {}
    text = content.decode("utf-8", "replace") if isinstance(
        content, bytes) else str(content or "")
    try:
        obj = json.loads(text)
    except Exception:
        obj = None
    if isinstance(obj, dict):
        def walk(node, prefix=""):
            if isinstance(node, dict):
                for k, v in node.items():
                    path = f"{prefix}.{k}" if prefix else str(k)
                    if isinstance(v, str) and re.search(
                            r"(?i)(apiroot|api_root|baseurl|base_url|"
                            r"apiurl|api_url|endpoint)$", str(k)) \
                            and not _SECRET_VALUE.search(str(k)):
                        roots[path] = v
                    walk(v, path)
            elif isinstance(node, list):
                for v in node[:10]:
                    walk(v, prefix)
        walk(obj)
    for url in re.findall(r"https?://[^\s'\"<>]+", text):
        clean = url.rstrip(".,;)")
        if re.search(r"(?i)/api\b|api\.", url) and \
                not _SECRET_VALUE.search(url) and \
                clean not in roots.values():
            roots.setdefault(urlsplit(url).netloc, clean)
    return roots


def extract_endpoints(content) -> list[str]:
    text = content.decode("utf-8", "replace") if isinstance(
        content, bytes) else str(content or "")
    # Quoted paths only: URL paths in config roots are API roots,
    # not endpoints (a root change must not fake endpoint churn).
    found = set(re.findall(
        r"['\"`](/[A-Za-z0-9_\-./{}:]{2,120})['\"`]", text))
    return sorted(p for p in found
                  if not p.endswith((".png", ".jpg", ".css", ".ico",
                                     ".svg", ".woff", ".woff2")))


def schema_types(introspection) -> dict[str, list[str]]:
    """GraphQL introspection -> {type: [field, ...]} (user types)."""
    try:
        obj = json.loads(introspection) if isinstance(
            introspection, (str, bytes)) else introspection
    except Exception:
        return {}
    data = (obj or {}).get("data") or obj or {}
    schema = data.get("__schema") or {}
    out: dict[str, list[str]] = {}
    for t in schema.get("types") or []:
        name = t.get("name") or ""
        if not name or name.startswith("__"):
            continue
        fields = [f.get("name") for f in t.get("fields") or []
                  if f.get("name")]
        out[name] = sorted(fields)
    return out


def make_artifact(kind: str, name: str, content=None, *,
                  endpoints=None, schema=None, finding_ids=None) -> dict:
    """One snapshot artifact: hash/size/keys/roots/endpoints/schema."""
    raw = b""
    if content is not None:
        raw = content if isinstance(content, bytes) else \
            str(content).encode("utf-8", "replace")
    art = {
        "kind": kind, "name": name,
        "sha256": _sha(raw) if raw else "",
        "size": len(raw),
        "ts": time.time(),
    }
    if kind == "config" and raw:
        art["keys"] = extract_config_keys(raw)
        art["api_roots"] = extract_api_roots(raw)
    if finding_ids is not None:
        # Finding stable IDs, so the next session diffs findings too
        # (new/gone), not just surface. IDs only — no evidence bodies.
        art["finding_ids"] = sorted(set(str(x) for x in finding_ids if x))
    if endpoints is not None:
        art["endpoints"] = sorted(set(endpoints))
    elif raw and kind in ("js", "config", "html"):
        eps = extract_endpoints(raw)
        if eps:
            art["endpoints"] = eps
    if schema is not None:
        art["schema"] = schema_types(schema) if (
            not isinstance(schema, dict)
            or "data" in schema or "__schema" in schema) else schema
    elif kind == "graphql" and raw:
        art["schema"] = schema_types(raw)
    return art


def _load_store(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def load_snapshot(target: str, store_path=None) -> dict | None:
    path = Path(store_path) if store_path else snapshot_store_path()
    snap = _load_store(path).get(_host(target))
    return snap if isinstance(snap, dict) else None


def record_snapshot(target: str, artifacts: list[dict],
                    store_path=None) -> dict:
    """Merge artifacts into the stored snapshot for this host
    (same kind+name replaces; the rest is kept)."""
    path = Path(store_path) if store_path else snapshot_store_path()
    store = _load_store(path)
    host = _host(target)
    snap = store.get(host) or {"target": target, "host": host,
                               "artifacts": []}
    by_key = {(a.get("kind"), a.get("name")): a
              for a in snap.get("artifacts") or []}
    for art in artifacts or []:
        by_key[(art.get("kind"), art.get("name"))] = art
    snap["artifacts"] = sorted(by_key.values(),
                               key=lambda a: (a.get("kind") or "",
                                              a.get("name") or ""))
    snap["target"] = target
    snap["updated_at"] = time.time()
    store[host] = snap
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(store, indent=2), encoding="utf-8")
    tmp.replace(path)
    return snap


def _all_endpoints(artifacts) -> set[str]:
    out: set[str] = set()
    for a in artifacts or []:
        out |= set(a.get("endpoints") or [])
    return out


def _all_roots(artifacts) -> dict[str, str]:
    out: dict[str, str] = {}
    for a in artifacts or []:
        out.update(a.get("api_roots") or {})
    return out


def _all_finding_ids(artifacts) -> set[str]:
    out: set[str] = set()
    for a in artifacts or []:
        out |= set(a.get("finding_ids") or [])
    return out


def _all_schema(artifacts) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for a in artifacts or []:
        for t, fields in (a.get("schema") or {}).items():
            out[t] = sorted(set(out.get(t) or []) | set(fields or []))
    return out


def diff_snapshot(target: str, fresh_artifacts: list[dict],
                  store_path=None) -> dict:
    """Diff fresh artifacts vs the stored snapshot. Pure data out —
    narration renders it. ``has_prior`` False = first visit."""
    prior = load_snapshot(target, store_path)
    fresh = list(fresh_artifacts or [])
    if not prior or not prior.get("artifacts"):
        return {"has_prior": False, "target": target,
                "new_endpoints": sorted(_all_endpoints(fresh)),
                "removed_endpoints": [], "config_changes": [],
                "new_api_roots": _all_roots(fresh),
                "schema_changes": {}, "changed_artifacts": [],
                "new_findings": sorted(_all_finding_ids(fresh)),
                "removed_findings": [], "findings_compared": False,
                "prior_ts": None}
    old = prior["artifacts"]
    old_eps, new_eps = _all_endpoints(old), _all_endpoints(fresh)
    # "Removed" is only claimed when fresh surface was actually
    # captured; a run that captured no endpoints did not prove the
    # old ones vanished.
    fresh_has_eps = any(a.get("endpoints") is not None for a in fresh)
    fresh_has_findings = any(a.get("finding_ids") is not None
                             for a in fresh)
    old_fids, new_fids = _all_finding_ids(old), _all_finding_ids(fresh)
    old_roots, new_roots = _all_roots(old), _all_roots(fresh)
    old_schema, new_schema = _all_schema(old), _all_schema(fresh)
    schema_changes = {}
    for t in sorted(set(old_schema) | set(new_schema)):
        added = sorted(set(new_schema.get(t) or [])
                       - set(old_schema.get(t) or []))
        removed = sorted(set(old_schema.get(t) or [])
                         - set(new_schema.get(t) or []))
        if added or removed or t not in old_schema or t not in new_schema:
            schema_changes[t] = {"added_fields": added,
                                 "removed_fields": removed,
                                 "new_type": t not in old_schema,
                                 "removed_type": t not in new_schema}
    old_by = {(a.get("kind"), a.get("name")): a for a in old}
    config_changes, changed = [], []
    for art in fresh:
        prev = old_by.get((art.get("kind"), art.get("name")))
        if prev is None:
            changed.append({"kind": art.get("kind"),
                            "name": art.get("name"), "change": "new"})
            continue
        if art.get("sha256") and prev.get("sha256") and \
                art["sha256"] != prev["sha256"]:
            changed.append({"kind": art.get("kind"),
                            "name": art.get("name"), "change": "changed",
                            "old_size": prev.get("size"),
                            "new_size": art.get("size")})
        if art.get("kind") == "config":
            old_keys = set(prev.get("keys") or [])
            new_keys = set(art.get("keys") or [])
            if old_keys != new_keys or \
                    prev.get("size") != art.get("size"):
                config_changes.append({
                    "name": art.get("name"),
                    "old_size": prev.get("size"),
                    "new_size": art.get("size"),
                    "added_keys": sorted(new_keys - old_keys),
                    "removed_keys": sorted(old_keys - new_keys)})
    return {
        "has_prior": True, "target": target,
        "prior_ts": prior.get("updated_at"),
        "new_endpoints": sorted(new_eps - old_eps),
        "removed_endpoints": (sorted(old_eps - new_eps)
                              if fresh_has_eps else []),
        "new_findings": (sorted(new_fids - old_fids)
                         if fresh_has_findings else []),
        "removed_findings": (sorted(old_fids - new_fids)
                             if fresh_has_findings else []),
        "findings_compared": fresh_has_findings,
        "config_changes": config_changes,
        "new_api_roots": {k: v for k, v in new_roots.items()
                          if old_roots.get(k) != v},
        "schema_changes": schema_changes,
        "changed_artifacts": changed,
    }


def _kb(n) -> str:
    try:
        return f"{int(n) / 1024:.1f}KB"
    except Exception:
        return "?"


def render_diff_narration(diff: dict) -> str:
    """Colleague-voice 'what's new and why it matters' paragraph."""
    if not diff.get("has_prior"):
        return ("Fresh start on this target — no prior snapshot, so "
                "everything I find is new surface.")
    bits: list[str] = []
    age = ""
    if diff.get("prior_ts"):
        days = max(0, int((time.time() - diff["prior_ts"]) / 86400))
        age = (f" from {days} day(s) ago" if days else " from earlier")
    bits.append(f"Diffing against the last snapshot{age}:")
    for c in diff.get("config_changes") or []:
        seg = (f"{c['name']} changed ({_kb(c.get('old_size'))} -> "
               f"{_kb(c.get('new_size'))})")
        if c.get("added_keys"):
            seg += f", new keys {', '.join(c['added_keys'][:6])}"
        if c.get("removed_keys"):
            seg += f", dropped {', '.join(c['removed_keys'][:4])}"
        bits.append(seg + ".")
    for k, v in (diff.get("new_api_roots") or {}).items():
        bits.append(f"New API root {k} = {v} — fresh surface, "
                    "probing that first.")
    new_eps = diff.get("new_endpoints") or []
    if new_eps:
        bits.append(f"{len(new_eps)} new endpoint(s) "
                    f"({', '.join(new_eps[:6])}) — hunting those "
                    "before re-treading the old inventory.")
    new_findings = diff.get("new_findings") or []
    if new_findings and diff.get("findings_compared"):
        bits.append(f"{len(new_findings)} new finding(s) since last "
                    f"session ({', '.join(new_findings[:6])}).")
    removed = diff.get("removed_endpoints") or []
    if removed:
        bits.append(f"{len(removed)} endpoint(s) gone "
                    f"({', '.join(removed[:4])}).")
    for t, ch in (diff.get("schema_changes") or {}).items():
        if ch.get("new_type"):
            bits.append(f"GraphQL: new type {t}"
                        + (f" ({', '.join(ch['added_fields'][:6])})"
                           if ch.get("added_fields") else "") + ".")
        elif ch.get("added_fields"):
            bits.append(f"GraphQL {t} gained field(s) "
                        f"{', '.join(ch['added_fields'][:6])}.")
    if len(bits) == 1:
        bits.append("nothing material changed — same config, same "
                    "endpoints, same schema. I'll revalidate prior "
                    "findings and look for what recon missed last time.")
    return " ".join(bits)
