"""Traffic store + HAR import/export + repeater (Beat-ARTEX phase 7).

The Burp-shaped half of zeroday: everything the recording proxy sees, every
HAR the operator imports, and every repeater resend lands in one local
SQLite store (``~/.zeroday/traffic/traffic.db``, env ``ZERODAY_TRAFFIC_DB``)
as a numbered *exchange* (``1``, ``2``, … plus a stable ``TX-<hex>`` id).

Honesty / safety rules, same as every other phase:

* **Secrets never persist.** Authorization / Cookie / Set-Cookie / API-key
  headers, secret-shaped query params and body fields are redacted *before*
  the row is written (``zeroday.findings`` redactors). A repeater resend
  therefore cannot replay a stored credential — redacted headers are
  dropped, loudly noted, and the operator supplies a fresh one with
  ``--header`` if they want an authenticated resend. That fresh value is
  used on the wire once and stored redacted again.
* **Scope never widens.** Every exchange is scope-tagged
  (``in-scope`` / ``out-of-scope`` / ``unknown``) against the scope it was
  captured under. The repeater only sends to a URL inside the original
  exchange's scope (or an explicitly declared ``--target`` scope); editing
  the host somewhere else is refused, nothing is sent. Non-loopback resends
  additionally require approval.
* **TLS verification is never weakened.** The repeater (and the proxy's
  upstream leg) verify certificates with the system trust store, or an
  operator-supplied CA bundle (``--upstream-ca``) for a lab PKI. There is
  deliberately no ``--insecure`` switch: a self-signed target fails honestly
  instead of silently training the operator to ignore TLS.
* **Evidence is hash-addressed.** Every exchange's redacted canonical
  form is stored once as an immutable ``sha256`` blob beside the DB
  (deduplicated; identical exchanges share one blob), the row carries the
  hash + an optimistic-lock ``version``, and
  :func:`verify_evidence_offline` re-checks DB rows against blobs
  read-only — a tampered blob or edited row fails verification instead
  of being silently healed. :meth:`TrafficStore.retention_sweep` prunes
  old exchanges and then unreferenced blobs.
* Importing a HAR sends nothing. Imported endpoints/params feed the dual
  graph (and, via :func:`traffic_surface`, hunt enumeration) — observation,
  not traffic.
"""

from __future__ import annotations

import base64
import difflib
import hashlib
import http.client
import json
import os
import re
import secrets as _secrets
import tempfile
import sqlite3
import threading
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .findings import REDACTED, redact_body, redact_headers, redact_text, redact_url
from .scope import Scope

BODY_CAP = 65536          # stored body cap (bytes of text); full length kept
FORWARD_CAP = 10 * 1024 * 1024   # repeater/proxy in-memory forward cap

_SCHEMA = """
CREATE TABLE IF NOT EXISTS exchanges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    exchange_id TEXT UNIQUE NOT NULL,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    scope_tag TEXT NOT NULL DEFAULT 'unknown',
    scope_host TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT 'GET',
    url TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '/',
    request_headers TEXT NOT NULL DEFAULT '{}',
    request_body TEXT NOT NULL DEFAULT '',
    status INTEGER,
    response_headers TEXT NOT NULL DEFAULT '{}',
    response_body TEXT NOT NULL DEFAULT '',
    duration_ms REAL,
    request_bytes INTEGER NOT NULL DEFAULT 0,
    response_bytes INTEGER NOT NULL DEFAULT 0,
    tls INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',
    evidence_sha256 TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS websocket_frames (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    exchange_id INTEGER NOT NULL,
    ts REAL NOT NULL,
    direction TEXT NOT NULL,
    opcode INTEGER NOT NULL,
    opcode_name TEXT NOT NULL DEFAULT '',
    fin INTEGER NOT NULL DEFAULT 1,
    masked INTEGER NOT NULL DEFAULT 0,
    payload_len INTEGER NOT NULL DEFAULT 0,
    payload_sha256 TEXT NOT NULL DEFAULT '',
    payload_preview TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ws_frames_exchange
    ON websocket_frames(exchange_id);
CREATE INDEX IF NOT EXISTS idx_exchanges_host ON exchanges(host);
CREATE INDEX IF NOT EXISTS idx_exchanges_source ON exchanges(source);
"""

_EXTRA_SECRET_RE = re.compile(
    r"(?i)\b(session|sessionid|session_id|token|access_token|refresh_token|"
    r"auth_token|cookie|authorization|api[_-]?key|password|passwd|secret|"
    r"client_secret)(\s*[:=]\s*)[^\s\"',;}&]+")
_COOKIE_PAIR_RE = re.compile(
    r"(?i)\b(session|sessionid|auth|token|jwt)=[^\s;,&]+")


def _scrub(text) -> str:
    """findings redaction + token=/session= shapes it does not cover."""
    out = redact_text(text)
    out = _EXTRA_SECRET_RE.sub(r"\1\2" + REDACTED, out)
    return _COOKIE_PAIR_RE.sub(lambda m: m.group(0).split("=")[0] + "=" + REDACTED, out)


def _scrub_body(body) -> str:
    return _scrub(redact_body(body) or "")


_HOP_HEADERS = {
    "connection", "keep-alive", "proxy-connection", "te", "trailer",
    "trailers", "transfer-encoding", "upgrade", "proxy-authorization",
    "proxy-authenticate",
}


def default_traffic_path() -> Path:
    env = os.environ.get("ZERODAY_TRAFFIC_DB")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".zeroday" / "traffic" / "traffic.db"


def _now_iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(
        time.time() if ts is None else ts, tz=timezone.utc).isoformat()


def _cap_body(body) -> tuple[str, int]:
    """(stored_text, full_length). Redaction happens in the caller."""
    if body is None:
        return "", 0
    if isinstance(body, bytes):
        full = len(body)
        return body[:BODY_CAP].decode("utf-8", "replace"), full
    text = str(body)
    return text[:BODY_CAP], len(text.encode("utf-8", "replace"))


def scope_tag_for(url: str, scope: Scope | None) -> str:
    if scope is None:
        return "unknown"
    return "in-scope" if scope.allows(url) else "out-of-scope"


def is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in ("localhost", "::1") or host.startswith("127.")


@dataclass
class Exchange:
    id: int = 0
    exchange_id: str = ""
    ts: float = 0.0
    source: str = "proxy"
    scope_tag: str = "unknown"
    scope_host: str = ""
    method: str = "GET"
    url: str = ""
    host: str = ""
    path: str = "/"
    request_headers: dict = field(default_factory=dict)
    request_body: str = ""
    status: int | None = None
    response_headers: dict = field(default_factory=dict)
    response_body: str = ""
    duration_ms: float | None = None
    request_bytes: int = 0
    response_bytes: int = 0
    tls: bool = False
    note: str = ""
    evidence_sha256: str = ""
    version: int = 1

    def as_dict(self) -> dict:
        return {
            "id": self.id, "exchange_id": self.exchange_id,
            "ts": self.ts, "time": _now_iso(self.ts) if self.ts else "",
            "source": self.source, "scope_tag": self.scope_tag,
            "scope_host": self.scope_host, "method": self.method,
            "url": self.url, "host": self.host, "path": self.path,
            "request_headers": dict(self.request_headers),
            "request_body": self.request_body,
            "status": self.status,
            "response_headers": dict(self.response_headers),
            "response_body": self.response_body,
            "duration_ms": self.duration_ms,
            "request_bytes": self.request_bytes,
            "response_bytes": self.response_bytes,
            "tls": self.tls, "note": self.note,
            "evidence_sha256": self.evidence_sha256,
            "version": self.version,
        }

    def summary(self) -> str:
        status = self.status if self.status is not None else "—"
        dur = f" {self.duration_ms:.0f}ms" if self.duration_ms else ""
        return (f"#{self.id} [{self.exchange_id}] {self.method} "
                f"{self.url} -> {status} ({self.source}, "
                f"{self.scope_tag}){dur}")


# --------------------------------------------------------------------------- #
# Hash-addressed immutable evidence blobs + offline verification
# --------------------------------------------------------------------------- #

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

WS_OPCODES = {0: "continuation", 1: "text", 2: "binary", 8: "close",
              9: "ping", 10: "pong"}


class EvidenceTamperError(RuntimeError):
    """A blob's bytes no longer hash to its address (or a row's canonical
    form no longer hashes to the recorded evidence hash)."""


class OptimisticLockError(RuntimeError):
    """An exchange update carried a stale ``expected_version``."""


def canonical_evidence(ex: Exchange) -> bytes:
    """Canonical redacted bytes an evidence blob holds for ``ex``.

    Identity fields (row id, exchange id, timestamp, duration, version)
    are excluded so identical exchanges deduplicate to one blob; every
    content field is included so editing any of them in the DB breaks
    verification against the recorded hash."""
    payload = {
        "v": 1, "source": ex.source, "scope_tag": ex.scope_tag,
        "scope_host": ex.scope_host, "method": ex.method, "url": ex.url,
        "host": ex.host, "path": ex.path,
        "request_headers": ex.request_headers,
        "request_body": ex.request_body, "status": ex.status,
        "response_headers": ex.response_headers,
        "response_body": ex.response_body, "note": ex.note,
        "request_bytes": ex.request_bytes,
        "response_bytes": ex.response_bytes, "tls": ex.tls,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def evidence_sha256(ex: Exchange) -> str:
    return hashlib.sha256(canonical_evidence(ex)).hexdigest()


def verify_blob_bytes(data: bytes, sha256: str) -> bool:
    return bool(_SHA256_RE.match(sha256 or "")) and \
        hashlib.sha256(data).hexdigest() == sha256


def verify_blob_file(path: str | Path,
                     expected_sha256: str | None = None) -> dict:
    """Offline check of one blob file (expected hash defaults to the
    filename, which is its address)."""
    p = Path(path)
    expected = (expected_sha256 or p.name).lower()
    if not p.exists():
        return {"path": str(p), "sha256": expected, "ok": False,
                "error": "missing"}
    data = p.read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    return {"path": str(p), "sha256": expected, "actual_sha256": actual,
            "size": len(data), "ok": actual == expected,
            "error": "" if actual == expected else "hash mismatch (tampered)"}


class EvidenceBlobStore:
    """``<root>/sha256/<ab>/<full-hash>`` immutable blob files.

    Writes are atomic (temp file + hard link, so an existing blob is
    never overwritten), files are ``0444``, and reads re-hash the bytes:
    a tampered blob raises instead of being served or healed."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).expanduser()
        self._lock = threading.RLock()

    def path_for(self, sha256: str) -> Path:
        sha = (sha256 or "").lower()
        if not _SHA256_RE.match(sha):
            raise ValueError(f"not a sha256 address: {sha256!r}")
        return self.root / "sha256" / sha[:2] / sha

    def exists(self, sha256: str) -> bool:
        try:
            return self.path_for(sha256).exists()
        except ValueError:
            return False

    def put(self, data: bytes) -> str:
        """Store ``data`` once; returns its sha256. Dedupe: an existing
        blob is verified, never rewritten."""
        sha = hashlib.sha256(data).hexdigest()
        dest = self.path_for(sha)
        with self._lock:
            if dest.exists():
                if not verify_blob_file(dest, sha)["ok"]:
                    raise EvidenceTamperError(
                        f"evidence blob {sha} exists but fails its hash "
                        "check — refusing to overwrite immutable evidence")
                return sha
            dest.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(dest.parent),
                                       prefix=".tmp-")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.chmod(tmp, 0o444)
                try:
                    os.link(tmp, dest)   # fails if a racer landed first
                except FileExistsError:
                    if not verify_blob_file(dest, sha)["ok"]:
                        raise EvidenceTamperError(
                            f"evidence blob {sha} fails its hash check")
            finally:
                # NOTE: tmp is hard-linked to dest — never chmod it
                # here or the immutable blob becomes writable.
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            return sha

    def get(self, sha256: str) -> bytes:
        """Verified read: raises on missing or tampered blobs."""
        dest = self.path_for(sha256)
        if not dest.exists():
            raise FileNotFoundError(f"evidence blob missing: {sha256}")
        data = dest.read_bytes()
        if not verify_blob_bytes(data, sha256.lower()):
            raise EvidenceTamperError(
                f"evidence blob {sha256} fails its hash check (tampered)")
        return data

    def verify(self, sha256: str) -> dict:
        try:
            return verify_blob_file(self.path_for(sha256), sha256.lower())
        except ValueError as e:
            return {"path": "", "sha256": sha256, "ok": False,
                    "error": str(e)}

    def delete(self, sha256: str) -> bool:
        """Retention-only removal (blobs are otherwise immutable)."""
        dest = self.path_for(sha256)
        with self._lock:
            if not dest.exists():
                return False
            try:
                os.chmod(dest, 0o600)
            except OSError:
                pass
            dest.unlink()
            return True

    def list_shas(self) -> list[str]:
        base = self.root / "sha256"
        if not base.exists():
            return []
        return sorted(p.name for p in base.glob("*/*")
                      if _SHA256_RE.match(p.name) and p.is_file())

    def stats(self) -> dict:
        shas = self.list_shas()
        total = 0
        for sha in shas:
            try:
                total += self.path_for(sha).stat().st_size
            except OSError:
                pass
        return {"root": str(self.root), "blobs": len(shas),
                "bytes": total}


def _exchange_from_row(row) -> Exchange:
    keys = set(row.keys())
    return Exchange(
        id=int(row["id"]), exchange_id=row["exchange_id"],
        ts=float(row["ts"]), source=row["source"],
        scope_tag=row["scope_tag"], scope_host=row["scope_host"],
        method=row["method"], url=row["url"], host=row["host"],
        path=row["path"],
        request_headers=json.loads(row["request_headers"] or "{}"),
        request_body=row["request_body"], status=row["status"],
        response_headers=json.loads(row["response_headers"] or "{}"),
        response_body=row["response_body"],
        duration_ms=row["duration_ms"],
        request_bytes=int(row["request_bytes"]),
        response_bytes=int(row["response_bytes"]),
        tls=bool(row["tls"]), note=row["note"],
        evidence_sha256=row["evidence_sha256"]
        if "evidence_sha256" in keys else "",
        version=int(row["version"]) if "version" in keys else 1)


def export_evidence_manifest(store: "TrafficStore") -> dict:
    """Portable manifest (ids + hashes + versions) to verify a copied
    DB/blob tree against later, offline."""
    rows = store.list(limit=1000000)
    return {
        "format": "zeroday-evidence-manifest/1",
        "generated": _now_iso(),
        "exchanges": [{"id": ex.id, "exchange_id": ex.exchange_id,
                       "evidence_sha256": ex.evidence_sha256,
                       "version": ex.version}
                      for ex in reversed(rows)],
        "blobs": store.blobs.list_shas(),
    }


def verify_evidence_offline(db_path: str | Path,
                            blob_dir: str | Path | None = None,
                            manifest: dict | str | Path | None = None
                            ) -> dict:
    """Read-only verification of a traffic DB + blob tree.

    Opens SQLite ``mode=ro`` and never writes: missing evidence is
    reported, not backfilled/healed. Checks, per exchange: a hash is
    recorded, the blob exists, the blob bytes hash to their address,
    and the row's canonical form hashes to the recorded hash (so DB
    edits are caught too). With ``manifest`` (dict or JSON path) the
    recorded hashes/versions must also match the manifest."""
    db = Path(db_path).expanduser()
    blobs = EvidenceBlobStore(
        Path(blob_dir).expanduser() if blob_dir
        else Path(os.environ.get("ZERODAY_TRAFFIC_BLOB_DIR",
                                 db.parent / "blobs")))
    report = {"ok": False, "db": str(db), "blob_dir": str(blobs.root),
              "checked": 0, "verified": 0, "missing": [], "tampered": [],
              "mismatched": [], "orphan_blobs": [], "errors": []}
    if not db.exists():
        report["errors"].append(f"traffic DB not found: {db}")
        return report
    manifest_rows: dict[str, dict] = {}
    if manifest is not None:
        try:
            data = manifest if isinstance(manifest, dict) else \
                json.loads(Path(manifest).read_text(encoding="utf-8"))
            manifest_rows = {r["exchange_id"]: r
                             for r in data.get("exchanges", [])}
        except Exception as e:
            report["errors"].append(f"bad manifest: {e}")
            return report
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(exchanges)")}
        if "evidence_sha256" not in cols:
            report["errors"].append(
                "exchanges table has no evidence_sha256 column "
                "(pre-evidence DB; open it once with TrafficStore to "
                "migrate + backfill, then verify)")
            return report
        rows = conn.execute("SELECT * FROM exchanges ORDER BY id").fetchall()
    finally:
        conn.close()
    referenced: set[str] = set()
    for row in rows:
        ex = _exchange_from_row(row)
        report["checked"] += 1
        sha = (ex.evidence_sha256 or "").lower()
        if not _SHA256_RE.match(sha):
            report["missing"].append(ex.exchange_id)
            continue
        referenced.add(sha)
        blob = blobs.verify(sha)
        if blob["error"] == "missing":
            report["missing"].append(ex.exchange_id)
            continue
        if not blob["ok"]:
            report["tampered"].append(ex.exchange_id)
            continue
        if evidence_sha256(ex) != sha:
            report["mismatched"].append(ex.exchange_id)
            continue
        want = manifest_rows.get(ex.exchange_id)
        if manifest_rows and (want is None
                              or want.get("evidence_sha256") != sha
                              or int(want.get("version", ex.version))
                              != ex.version):
            report["mismatched"].append(ex.exchange_id)
            continue
        report["verified"] += 1
    report["orphan_blobs"] = [s for s in blobs.list_shas()
                              if s not in referenced]
    report["deduped_blobs"] = len(referenced)
    report["ok"] = (not report["missing"] and not report["tampered"]
                    and not report["mismatched"]
                    and not report["errors"])
    return report


class TrafficStore:
    """SQLite exchange store. Writes are redacted at this boundary — there
    is no code path that persists a raw credential."""

    def __init__(self, db_path: str | Path | None = None, *,
                 blob_dir: str | Path | None = None,
                 evidence: bool = True) -> None:
        self.path = Path(db_path).expanduser() if db_path \
            else default_traffic_path()
        self.evidence_enabled = bool(evidence)
        env_blob = os.environ.get("ZERODAY_TRAFFIC_BLOB_DIR")
        self.blobs = EvidenceBlobStore(
            Path(blob_dir).expanduser() if blob_dir
            else Path(env_blob).expanduser() if env_blob
            else self.path.parent / "blobs")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), timeout=10.0,
                                     check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout = 10000")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(_SCHEMA)
        cols = {r[1] for r in
                self._conn.execute("PRAGMA table_info(exchanges)")}
        if "evidence_sha256" not in cols:
            self._conn.execute(
                "ALTER TABLE exchanges ADD COLUMN evidence_sha256 "
                "TEXT NOT NULL DEFAULT ''")
        if "version" not in cols:
            self._conn.execute(
                "ALTER TABLE exchanges ADD COLUMN version "
                "INTEGER NOT NULL DEFAULT 1")
        self._conn.commit()
        if self.evidence_enabled:
            self._backfill_evidence()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.commit()
                self._conn.close()
            except Exception:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    # ------------------------------------------------------------- write
    def _backfill_evidence(self) -> int:
        """Mint blobs for pre-evidence rows (migration path). Best
        effort per row; verification stays read-only and honest."""
        done = 0
        try:
            rows = self._conn.execute(
                "SELECT * FROM exchanges WHERE evidence_sha256=''").fetchall()
        except sqlite3.Error:
            return 0
        for row in rows:
            try:
                ex = _exchange_from_row(row)
                sha = self.blobs.put(canonical_evidence(ex))
                self._conn.execute(
                    "UPDATE exchanges SET evidence_sha256=? WHERE id=?",
                    (sha, ex.id))
                done += 1
            except Exception:
                continue
        if done:
            self._conn.commit()
        return done

    def record(self, *, method: str = "GET", url: str = "",
               request_headers: dict | None = None, request_body=None,
               status: int | None = None,
               response_headers: dict | None = None, response_body=None,
               source: str = "proxy", scope: Scope | None = None,
               scope_tag: str | None = None, duration_ms=None,
               note: str = "", ts: float | None = None) -> Exchange:
        parts = urlsplit(url or "")
        req_text, req_len = _cap_body(request_body)
        resp_text, resp_len = _cap_body(response_body)
        ex = Exchange(
            exchange_id="TX-" + _secrets.token_hex(6),
            ts=time.time() if ts is None else ts,
            source=source,
            scope_tag=scope_tag or scope_tag_for(url, scope),
            scope_host=scope.target_host if scope else "",
            method=(method or "GET").upper(),
            url=redact_url(url),
            host=(parts.hostname or "").lower(),
            path=parts.path or "/",
            request_headers={k: _scrub(v) for k, v in
                             redact_headers(request_headers).items()},
            request_body=_scrub_body(req_text),
            status=status,
            response_headers={k: _scrub(v) for k, v in
                              redact_headers(response_headers).items()},
            response_body=_scrub_body(resp_text),
            duration_ms=duration_ms,
            request_bytes=req_len, response_bytes=resp_len,
            tls=(parts.scheme == "https"),
            note=_scrub(note)[:500],
        )
        if self.evidence_enabled:
            ex.evidence_sha256 = self.blobs.put(canonical_evidence(ex))
        with self._lock:
            return self._insert(ex)

    def _insert(self, ex: Exchange) -> Exchange:
        cur = self._conn.execute(
            "INSERT INTO exchanges (exchange_id, ts, source, scope_tag,"
            " scope_host, method, url, host, path, request_headers,"
            " request_body, status, response_headers, response_body,"
            " duration_ms, request_bytes, response_bytes, tls, note,"
            " evidence_sha256, version)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ex.exchange_id, ex.ts, ex.source, ex.scope_tag, ex.scope_host,
             ex.method, ex.url, ex.host, ex.path,
             json.dumps(ex.request_headers), ex.request_body, ex.status,
             json.dumps(ex.response_headers), ex.response_body,
             ex.duration_ms, ex.request_bytes, ex.response_bytes,
             1 if ex.tls else 0, ex.note, ex.evidence_sha256,
             ex.version))
        self._conn.commit()
        ex.id = int(cur.lastrowid or 0)
        return ex

    # -------------------------------------------------------------- read
    def _row(self, row) -> Exchange:
        return _exchange_from_row(row)

    def get(self, selector) -> Exchange | None:
        with self._lock:
            return self._get(selector)

    def _get(self, selector) -> Exchange | None:
        """By number (``3`` / ``#3``), stable id (``TX-…``), or None."""
        sel = str(selector or "").strip().lstrip("#")
        row = None
        if sel.isdigit():
            row = self._conn.execute(
                "SELECT * FROM exchanges WHERE id=?", (int(sel),)).fetchone()
        elif sel:
            row = self._conn.execute(
                "SELECT * FROM exchanges WHERE exchange_id=?",
                (sel if sel.upper().startswith("TX-") else "TX-" + sel,)
                ).fetchone()
        return self._row(row) if row else None

    def list(self, limit: int = 50, host: str | None = None,
             source: str | None = None) -> list[Exchange]:
        with self._lock:
            return self._list(limit, host, source)

    def _list(self, limit, host, source) -> list[Exchange]:
        sql = "SELECT * FROM exchanges WHERE 1=1"
        args: list = []
        if host:
            sql += " AND host=?"
            args.append(host.lower())
        if source:
            sql += " AND source=?"
            args.append(source)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, int(limit)))
        return [self._row(r) for r in self._conn.execute(sql, args)]

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) c FROM exchanges").fetchone()
            return int(row["c"]) if row else 0

    def stats(self) -> dict:
        with self._lock:
            return self._stats()

    def _stats(self) -> dict:
        by_source = {r["source"]: int(r["c"]) for r in self._conn.execute(
            "SELECT source, COUNT(*) c FROM exchanges GROUP BY source")}
        by_tag = {r["scope_tag"]: int(r["c"]) for r in self._conn.execute(
            "SELECT scope_tag, COUNT(*) c FROM exchanges GROUP BY scope_tag")}
        try:
            ws = int(self._conn.execute(
                "SELECT COUNT(*) c FROM websocket_frames").fetchone()["c"])
        except sqlite3.Error:
            ws = 0
        return {"path": str(self.path), "exchanges": self.count(),
                "by_source": by_source, "by_scope_tag": by_tag,
                "evidence": self.blobs.stats(),
                "websocket_frames": ws}

    # ------------------------------------------- evidence / versioning
    def update_exchange(self, selector, *, expected_version: int,
                        note: str) -> Exchange:
        """Annotate an exchange under optimistic locking.

        Content fields are immutable evidence; only ``note`` may change,
        and only if ``expected_version`` still matches — a stale writer
        gets :class:`OptimisticLockError` and nothing changes. A
        successful update mints a new evidence blob and bumps
        ``version`` (the old blob becomes retention-eligible)."""
        with self._lock:
            ex = self._get(selector)
            if ex is None:
                raise KeyError(f"no exchange {selector!r}")
            if int(expected_version) != ex.version:
                raise OptimisticLockError(
                    f"exchange {ex.exchange_id} is at version "
                    f"{ex.version}, not {expected_version} — re-read "
                    "before annotating")
            ex.note = _scrub(note)[:500]
            new_sha = self.blobs.put(canonical_evidence(ex)) \
                if self.evidence_enabled else ex.evidence_sha256
            cur = self._conn.execute(
                "UPDATE exchanges SET note=?, evidence_sha256=?, "
                "version=version+1 WHERE id=? AND version=?",
                (ex.note, new_sha, ex.id, ex.version))
            if cur.rowcount != 1:
                self._conn.rollback()
                raise OptimisticLockError(
                    f"exchange {ex.exchange_id} changed concurrently")
            self._conn.commit()
            ex.evidence_sha256 = new_sha
            ex.version += 1
            return ex

    # Back-compat-friendly alias: annotating is the only update.
    annotate_exchange = update_exchange

    def verify_evidence(self, selector=None) -> dict:
        """Verify one exchange (or the whole store) against its blob."""
        if selector is None:
            return verify_evidence_offline(self.path, self.blobs.root)
        ex = self.get(selector)
        if ex is None:
            return {"ok": False, "errors": [f"no exchange {selector!r}"]}
        blob = self.blobs.verify(ex.evidence_sha256) \
            if ex.evidence_sha256 else {"ok": False, "error": "missing"}
        canonical_ok = bool(ex.evidence_sha256) and \
            evidence_sha256(ex) == ex.evidence_sha256
        return {"ok": bool(blob["ok"] and canonical_ok),
                "exchange_id": ex.exchange_id, "id": ex.id,
                "evidence_sha256": ex.evidence_sha256,
                "version": ex.version, "blob": blob,
                "canonical_ok": canonical_ok}

    def retention_sweep(self, *, max_age_days: float | None = None,
                        max_age_seconds: float | None = None,
                        max_exchanges: int | None = None,
                        dry_run: bool = False,
                        now: float | None = None) -> dict:
        """Prune exchanges past the age/count limits, then delete blobs
        no surviving exchange references. ``dry_run`` reports only."""
        now = time.time() if now is None else now
        cutoff = None
        if max_age_seconds is not None:
            cutoff = now - float(max_age_seconds)
        elif max_age_days is not None:
            cutoff = now - float(max_age_days) * 86400
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, ts, evidence_sha256 FROM exchanges "
                "ORDER BY id DESC").fetchall()
            doomed: set[int] = set()
            if cutoff is not None:
                doomed |= {int(r["id"]) for r in rows
                           if float(r["ts"]) < cutoff}
            if max_exchanges is not None:
                keep = {int(r["id"]) for r in rows[:max(0, int(max_exchanges))]}
                doomed |= {int(r["id"]) for r in rows} - keep
            surviving_shas = {r["evidence_sha256"] for r in rows
                              if int(r["id"]) not in doomed
                              and r["evidence_sha256"]}
            orphan_blobs = [s for s in self.blobs.list_shas()
                            if s not in surviving_shas]
            result = {"dry_run": bool(dry_run),
                      "deleted_exchanges": len(doomed),
                      "deleted_ids": sorted(doomed),
                      "deleted_blobs": len(orphan_blobs),
                      "orphan_blobs": orphan_blobs,
                      "kept_exchanges": len(rows) - len(doomed)}
            if dry_run:
                return result
            if doomed:
                marks = ",".join("?" * len(doomed))
                self._conn.execute(
                    f"DELETE FROM websocket_frames WHERE exchange_id "
                    f"IN ({marks})", sorted(doomed))
                self._conn.execute(
                    f"DELETE FROM exchanges WHERE id IN ({marks})",
                    sorted(doomed))
                self._conn.commit()
            removed = 0
            for sha in orphan_blobs:
                if self.blobs.delete(sha):
                    removed += 1
            result["deleted_blobs"] = removed
            return result

    # ------------------------------------------------- websocket frames
    def record_websocket_frame(self, exchange_selector, *,
                               direction: str, opcode: int,
                               fin: bool = True, masked: bool = False,
                               payload_len: int = 0,
                               payload_sha256: str = "",
                               payload_preview: str = "",
                               ts: float | None = None) -> dict:
        """Capture one relayed frame's metadata (+ redacted text
        preview). Payload bytes themselves are hashed, not stored."""
        with self._lock:
            ex = self._get(exchange_selector) \
                if not isinstance(exchange_selector, int) else None
            exchange_pk = int(exchange_selector) if ex is None else ex.id
            cur = self._conn.execute(
                "INSERT INTO websocket_frames (exchange_id, ts, "
                "direction, opcode, opcode_name, fin, masked, "
                "payload_len, payload_sha256, payload_preview) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (exchange_pk, time.time() if ts is None else ts,
                 direction, int(opcode),
                 WS_OPCODES.get(int(opcode), f"opcode-{opcode}"),
                 1 if fin else 0, 1 if masked else 0,
                 int(payload_len), payload_sha256 or "",
                 _scrub(payload_preview)[:2048]))
            self._conn.commit()
            return {"id": int(cur.lastrowid or 0),
                    "exchange_id": exchange_pk, "direction": direction,
                    "opcode": int(opcode),
                    "opcode_name": WS_OPCODES.get(int(opcode), ""),
                    "fin": bool(fin), "masked": bool(masked),
                    "payload_len": int(payload_len),
                    "payload_sha256": payload_sha256 or ""}

    def websocket_frames(self, selector, limit: int = 1000) -> list[dict]:
        with self._lock:
            ex = self._get(selector)
            if ex is None:
                return []
            rows = self._conn.execute(
                "SELECT * FROM websocket_frames WHERE exchange_id=? "
                "ORDER BY id LIMIT ?", (ex.id, max(1, int(limit))))
            return [{"id": int(r["id"]), "exchange_id": int(r["exchange_id"]),
                     "ts": float(r["ts"]), "direction": r["direction"],
                     "opcode": int(r["opcode"]),
                     "opcode_name": r["opcode_name"],
                     "fin": bool(r["fin"]), "masked": bool(r["masked"]),
                     "payload_len": int(r["payload_len"]),
                     "payload_sha256": r["payload_sha256"],
                     "payload_preview": r["payload_preview"]}
                    for r in rows]



def render_traffic(exchanges: list[Exchange]) -> str:
    if not exchanges:
        return ("No recorded traffic yet. Start the proxy "
                "(`zeroday proxy --target <url>`), import a HAR "
                "(`zeroday har import file.har`), or browse a target "
                "(`zeroday browser <url>`).")
    lines = [f"Recorded traffic ({len(exchanges)} shown, newest first):"]
    lines += ["  " + ex.summary() for ex in exchanges]
    lines.append("Resend one with `zeroday repeater <number>` or say "
                 "**replay exchange N** in chat.")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Surface extraction — imported/recorded traffic feeds enumeration + graph
# --------------------------------------------------------------------------- #

def _params_of(ex: Exchange) -> list[str]:
    names = [k for k, _v in parse_qsl(urlsplit(ex.url).query)]
    body = ex.request_body or ""
    ctype = ""
    for k, v in ex.request_headers.items():
        if k.lower() == "content-type":
            ctype = v.lower()
    if body:
        if "json" in ctype or body.lstrip().startswith(("{", "[")):
            try:
                data = json.loads(body)
                def _keys(obj, depth=0):
                    if depth > 3:
                        return
                    if isinstance(obj, dict):
                        for k, v in obj.items():
                            names.append(str(k))
                            _keys(v, depth + 1)
                    elif isinstance(obj, list):
                        for v in obj[:3]:
                            _keys(v, depth + 1)
                _keys(data)
            except ValueError:
                pass
        elif "=" in body:
            names += [k for k, _v in parse_qsl(body)]
    return list(dict.fromkeys(names))


def exchanges_surface(exchanges: list[Exchange],
                      target: str | None = None, scope=None) -> list[dict]:
    """Deduped enumeration surface ``[{method, path, params, url}]``.

    With ``target`` only in-scope exchanges contribute (scope never widens
    by import); without one, every observed host contributes — recording
    observed surface sends nothing.
    """
    scope = scope or (Scope.from_target(target) if target else None)
    merged: dict[tuple, dict] = {}
    for ex in exchanges:
        if ex.method == "CONNECT" or not ex.host:
            continue
        if scope is not None and not scope.allows(ex.url):
            continue
        key = (ex.method, ex.host, ex.path)
        row = merged.setdefault(key, {"method": ex.method, "path": ex.path,
                                      "params": [], "url": ex.url,
                                      "host": ex.host})
        for p in _params_of(ex):
            if p not in row["params"]:
                row["params"].append(p)
    return sorted(merged.values(),
                  key=lambda r: (r["host"], r["path"], r["method"]))


def traffic_surface(target: str, store: TrafficStore | None = None,
                    limit: int = 2000, scope=None) -> list[dict]:
    """Surface for ``target`` from recorded traffic (hunt enumeration feed)."""
    own = store is None
    store = store or TrafficStore()
    try:
        return exchanges_surface(store.list(limit=limit), target=target,
                                 scope=scope)
    finally:
        if own:
            store.close()


def feed_graph(exchanges: list[Exchange], target: str | None = None,
               graph_db=None, scope=None) -> int:
    """Record observed endpoints/params into the dual graph. Returns the
    number of endpoint rows fed. Best-effort: graph failures never break
    capture/import."""
    surface = exchanges_surface(exchanges, target=target, scope=scope)
    if not surface:
        return 0
    try:
        from .graph import DualGraph, graph_enabled
        if not graph_enabled():
            return 0
        by_origin: dict[str, list[dict]] = {}
        for row in surface:
            parts = urlsplit(row["url"])
            origin = f"{parts.scheme or 'http'}://{parts.netloc}"
            by_origin.setdefault(origin, []).append(row)
        graph = DualGraph(graph_db)
        try:
            for origin, rows in by_origin.items():
                graph.record_surface(origin, surface=rows)
        finally:
            graph.close()
    except Exception:
        return 0
    return len(surface)


# --------------------------------------------------------------------------- #
# HAR import / export
# --------------------------------------------------------------------------- #

def _har_headers(headers: dict) -> list[dict]:
    return [{"name": k, "value": v} for k, v in sorted(headers.items())]


def _har_cookies(headers: dict) -> list[dict]:
    """Cookie names only — values are already redacted in the store and
    stay that way in the export."""
    out = []
    for k, v in headers.items():
        if k.lower() in ("cookie", "set-cookie"):
            out.append({"name": k.lower(), "value": REDACTED})
    return out


def export_har(exchanges: list[Exchange]) -> dict:
    entries = []
    for ex in exchanges:
        req = {
            "method": ex.method, "url": ex.url, "httpVersion": "HTTP/1.1",
            "headers": _har_headers(ex.request_headers),
            "queryString": [{"name": k, "value": v} for k, v in
                            parse_qsl(urlsplit(ex.url).query)],
            "cookies": _har_cookies(ex.request_headers),
            "headersSize": -1, "bodySize": ex.request_bytes,
        }
        if ex.request_body:
            ctype = next((v for k, v in ex.request_headers.items()
                          if k.lower() == "content-type"),
                         "application/octet-stream")
            req["postData"] = {"mimeType": ctype, "text": ex.request_body}
        entries.append({
            "startedDateTime": _now_iso(ex.ts),
            "time": ex.duration_ms or 0,
            "request": req,
            "response": {
                "status": ex.status or 0, "statusText": "",
                "httpVersion": "HTTP/1.1",
                "headers": _har_headers(ex.response_headers),
                "cookies": _har_cookies(ex.response_headers),
                "content": {"size": ex.response_bytes,
                            "mimeType": next(
                                (v for k, v in ex.response_headers.items()
                                 if k.lower() == "content-type"), ""),
                            "text": ex.response_body},
                "redirectURL": "", "headersSize": -1,
                "bodySize": ex.response_bytes,
            },
            "cache": {}, "timings": {"send": 0, "wait": ex.duration_ms or 0,
                                     "receive": 0},
            "_zeroday": {"exchange_id": ex.exchange_id, "source": ex.source,
                         "scope_tag": ex.scope_tag, "note": ex.note,
                         "evidence_sha256": ex.evidence_sha256,
                         "version": ex.version},
        })
    return {"log": {"version": "1.2",
                    "creator": {"name": "zeroday", "version": "1.0.0"},
                    "entries": entries}}


def _headers_from_har(items) -> dict:
    out: dict[str, str] = {}
    for item in items or []:
        if isinstance(item, dict) and item.get("name"):
            name = str(item["name"])
            value = str(item.get("value") or "")
            # Repeated headers (Set-Cookie) join; redaction follows anyway.
            out[name] = f"{out[name]}; {value}" if name in out else value
    return out


def import_har(data: dict, store: TrafficStore, *,
               target: str | None = None, graph_db=None,
               feed: bool = True, scope=None) -> dict:
    """Import a parsed HAR document. Secrets are redacted on the way in
    (the store boundary does it), endpoints feed the graph. Sends nothing."""
    log = data.get("log") if isinstance(data, dict) else None
    entries = (log or {}).get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise ValueError("not a HAR file: missing log.entries")
    scope = scope or (Scope.from_target(target) if target else None)
    imported: list[Exchange] = []
    skipped = 0
    for entry in entries:
        if not isinstance(entry, dict):
            skipped += 1
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url") or "")
        if not urlsplit(url).hostname:
            skipped += 1
            continue
        post = req.get("postData") or {}
        req_body = post.get("text") or ""
        if not req_body and post.get("params"):
            req_body = "&".join(
                f"{p.get('name', '')}={p.get('value', '')}"
                for p in post["params"] if isinstance(p, dict))
        content = resp.get("content") or {}
        resp_body = content.get("text") or ""
        if content.get("encoding") == "base64" and resp_body:
            try:
                resp_body = base64.b64decode(resp_body).decode(
                    "utf-8", "replace")
            except Exception:
                resp_body = ""
        ts = None
        started = entry.get("startedDateTime")
        if started:
            try:
                ts = datetime.fromisoformat(
                    str(started).replace("Z", "+00:00")).timestamp()
            except ValueError:
                ts = None
        imported.append(store.record(
            method=str(req.get("method") or "GET"), url=url,
            request_headers=_headers_from_har(req.get("headers")),
            request_body=req_body,
            status=resp.get("status") if isinstance(
                resp.get("status"), int) else None,
            response_headers=_headers_from_har(resp.get("headers")),
            response_body=resp_body, source="har", scope=scope,
            duration_ms=entry.get("time")
            if isinstance(entry.get("time"), (int, float)) else None,
            note="har import", ts=ts))
    surface = exchanges_surface(imported, target=target, scope=scope)
    fed = feed_graph(imported, target=target, graph_db=graph_db,
                     scope=scope) if feed else 0
    return {"imported": len(imported), "skipped": skipped,
            "endpoints": len(surface), "graph_fed": fed,
            "surface": surface,
            "exchanges": [ex.as_dict() for ex in imported]}


# --------------------------------------------------------------------------- #
# Repeater
# --------------------------------------------------------------------------- #

def parse_request_text(text: str) -> dict:
    """Parse an edited raw request (``--edit`` editor buffer):

    ``METHOD /path HTTP/1.1`` + ``Host: …`` + headers + blank + body, or a
    full URL on the request line. Returns {method, url, headers, body}."""
    lines = (text or "").replace("\r\n", "\n").split("\n")
    # Drop comment lines the editor template adds.
    lines = [ln for ln in lines if not ln.startswith("#")]
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines:
        raise ValueError("empty request")
    parts = lines[0].split()
    if len(parts) < 2:
        raise ValueError(f"bad request line: {lines[0]!r}")
    method, target = parts[0].upper(), parts[1]
    headers: dict[str, str] = {}
    i = 1
    while i < len(lines) and lines[i].strip():
        if ":" in lines[i]:
            k, v = lines[i].split(":", 1)
            headers[k.strip()] = v.strip()
        i += 1
    body = "\n".join(lines[i + 1:]) if i < len(lines) else ""
    if target.startswith(("http://", "https://")):
        url = target
    else:
        host = headers.get("Host") or headers.get("host") or ""
        if not host:
            raise ValueError("edited request needs a Host header or full URL")
        scheme = "https" if host.endswith(":443") else "http"
        url = f"{scheme}://{host}{target if target.startswith('/') else '/' + target}"
    return {"method": method, "url": url, "headers": headers, "body": body}


def request_text(ex: Exchange) -> str:
    parts = urlsplit(ex.url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    lines = [f"{ex.method} {path} HTTP/1.1",
             f"Host: {parts.netloc}"]
    for k, v in ex.request_headers.items():
        if k.lower() not in ("host", "content-length"):
            lines.append(f"{k}: {v}")
    lines += ["", ex.request_body]
    return "\n".join(lines)


def send_request(method: str, url: str, headers: dict, body: str | bytes,
                 *, timeout: float = 15.0,
                 upstream_ca: str | None = None) -> dict:
    """One verified-TLS HTTP request. Returns status/headers/body/duration.
    Raises on transport/TLS failure — never falls back to unverified."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if not host:
        raise ValueError(f"unparseable URL: {url!r}")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    payload = body.encode() if isinstance(body, str) else (body or b"")
    send_headers = {k: v for k, v in (headers or {}).items()
                    if k.lower() not in _HOP_HEADERS
                    and k.lower() not in ("host", "content-length")}
    t0 = time.monotonic()
    if parts.scheme == "https":
        ctx = ssl.create_default_context(cafile=upstream_ca)
        ctx.set_alpn_protocols(["http/1.1"])
        conn = http.client.HTTPSConnection(
            host, parts.port or 443, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(
            host, parts.port or 80, timeout=timeout)
    try:
        conn.request(method.upper(), path, body=payload or None,
                     headers=send_headers)
        resp = conn.getresponse()
        data = resp.read(FORWARD_CAP + 1)
        truncated = len(data) > FORWARD_CAP
        return {"status": resp.status, "reason": resp.reason,
                "headers": {k: v for k, v in resp.getheaders()},
                "body": data[:FORWARD_CAP], "truncated": truncated,
                "duration_ms": (time.monotonic() - t0) * 1000}
    finally:
        conn.close()


def diff_responses(original: Exchange | None, new_status, new_headers: dict,
                   new_body: str) -> list[str]:
    lines: list[str] = []
    if original is None:
        lines.append(f"status: (no original) -> {new_status}")
        lines.append(f"body: {len(new_body)} chars")
        return lines
    if original.status != new_status:
        lines.append(f"status: {original.status} -> {new_status}")
    else:
        lines.append(f"status: {new_status} (unchanged)")
    old_h = {k.lower(): v for k, v in original.response_headers.items()}
    new_h = {k.lower(): v for k, v in redact_headers(new_headers).items()}
    for k in sorted(set(old_h) | set(new_h)):
        if k in ("date", "content-length"):
            continue
        if k not in old_h:
            lines.append(f"header + {k}: {new_h[k][:80]}")
        elif k not in new_h:
            lines.append(f"header - {k}: {old_h[k][:80]}")
        elif old_h[k] != new_h[k]:
            lines.append(f"header ~ {k}: {old_h[k][:60]} -> {new_h[k][:60]}")
    old_body, nb = original.response_body or "", new_body or ""
    if old_body == nb:
        lines.append(f"body: identical ({len(nb)} chars)")
    else:
        ratio = difflib.SequenceMatcher(None, old_body, nb).ratio()
        lines.append(f"body: {len(old_body)} -> {len(nb)} chars "
                     f"(similarity {ratio:.2f})")
        diff = list(difflib.unified_diff(
            old_body.splitlines()[:200], nb.splitlines()[:200],
            lineterm="", n=1))
        lines += ["  " + redact_text(ln)[:160] for ln in diff[:24]]
    return lines


@dataclass
class RepeaterResult:
    ok: bool
    blocked: bool = False
    error: str = ""
    original: dict | None = None
    exchange: dict | None = None      # the newly stored exchange
    request: dict = field(default_factory=dict)
    status: int | None = None
    diff: list = field(default_factory=list)
    warnings: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"ok": self.ok, "blocked": self.blocked, "error": self.error,
                "original": self.original, "exchange": self.exchange,
                "request": self.request, "status": self.status,
                "diff": self.diff, "warnings": self.warnings}

    def render(self) -> str:
        if self.blocked or self.error:
            return f"⛔ repeater: {self.error}"
        req = self.request
        lines = [f"Repeater {req.get('method')} {req.get('url')} "
                 f"-> {self.status}"]
        lines += [f"⚠ {w}" for w in self.warnings]
        lines += ["diff vs original:"] + [f"  {d}" for d in self.diff]
        if self.exchange:
            lines.append(f"stored as exchange #{self.exchange['id']} "
                         f"[{self.exchange['exchange_id']}]")
        return "\n".join(lines)


def repeater(store: TrafficStore, selector: str, *,
             method: str | None = None, url: str | None = None,
             headers: dict | None = None, body: str | None = None,
             target: str | None = None, approved: bool = False,
             timeout: float = 15.0, upstream_ca: str | None = None,
             sender=None, graph_db=None, scope=None) -> RepeaterResult:
    """Edit + resend one exchange (or a bare URL), scope-gated, diffed.

    Scope: ``target`` if declared, else the original exchange's origin.
    An edited URL outside that scope is refused before anything is sent.
    """
    original: Exchange | None = None
    sel = str(selector or "").strip()
    if sel.startswith(("http://", "https://")):
        base_method, base_url = "GET", sel
        base_headers, base_body = {}, ""
    else:
        original = store.get(sel)
        if original is None:
            return RepeaterResult(
                ok=False, error=f"no exchange {sel!r} in the traffic store "
                                f"({store.count()} recorded) — say "
                                "**traffic** to list them")
        if original.method == "CONNECT":
            return RepeaterResult(
                ok=False, blocked=True,
                error="CONNECT exchanges are tunnel metadata (no decrypted "
                      "request to resend) — use --mitm capture or repeater "
                      "a full URL instead")
        base_method, base_url = original.method, original.url
        base_headers, base_body = dict(original.request_headers), \
            original.request_body

    send_method = (method or base_method).upper()
    send_url = url or base_url
    send_headers = dict(base_headers)
    warnings: list[str] = []
    # Stored credentials are redacted; never put "[redacted]" on the wire.
    for k in list(send_headers):
        if send_headers[k] == REDACTED:
            del send_headers[k]
            warnings.append(
                f"stored {k} was redacted at capture and was NOT resent "
                f"— pass --header '{k}: …' for an authenticated resend")
    for k, v in (headers or {}).items():
        if v == "":
            send_headers.pop(k, None)
            # case-insensitive removal
            for existing in list(send_headers):
                if existing.lower() == k.lower():
                    del send_headers[existing]
        else:
            send_headers[k] = v
    send_body = base_body if body is None else body

    scope = scope or Scope.from_target(target or base_url)
    ok, reason = scope.check_url(send_url)
    if not ok or not scope.egress_allowed(send_url):
        return RepeaterResult(
            ok=False, blocked=True,
            error=f"scope gate refused {send_url}: {reason} "
                  f"(scope never widens; declare --target to rescope)",
            original=original.as_dict() if original else None)
    if not is_loopback_url(send_url) and not approved:
        return RepeaterResult(
            ok=False, blocked=True,
            error=f"approval required before resending to non-loopback "
                  f"{send_url} (CLI: --yes; chat: reply yes)",
            original=original.as_dict() if original else None)

    send = sender or (lambda m, u, h, b: send_request(
        m, u, h, b, timeout=timeout, upstream_ca=upstream_ca))
    try:
        resp = send(send_method, send_url, send_headers, send_body)
    except Exception as e:
        return RepeaterResult(
            ok=False, error=f"{type(e).__name__}: {redact_text(e)[:200]}",
            original=original.as_dict() if original else None,
            warnings=warnings)
    resp_body = resp["body"]
    if isinstance(resp_body, bytes):
        resp_body_text = resp_body.decode("utf-8", "replace")
    else:
        resp_body_text = str(resp_body or "")
    if resp.get("truncated"):
        warnings.append(f"response truncated at {FORWARD_CAP} bytes")
    stored = store.record(
        method=send_method, url=send_url, request_headers=send_headers,
        request_body=send_body, status=resp.get("status"),
        response_headers=resp.get("headers") or {},
        response_body=resp_body_text, source="repeater", scope=scope,
        duration_ms=resp.get("duration_ms"),
        note=(f"replay of {original.exchange_id}" if original
              else "repeater url"))
    feed_graph([stored], target=target or base_url, graph_db=graph_db)
    return RepeaterResult(
        ok=True, original=original.as_dict() if original else None,
        exchange=stored.as_dict(),
        request={"method": send_method, "url": redact_url(send_url),
                 "headers": redact_headers(send_headers),
                 "body": redact_body(send_body) or ""},
        status=resp.get("status"),
        diff=diff_responses(original, resp.get("status"),
                            resp.get("headers") or {}, resp_body_text),
        warnings=warnings)


def exchange_fingerprint(ex: Exchange) -> str:
    """Stable content hash (ids/timestamps excluded) — HAR round-trip proof."""
    payload = json.dumps({
        "method": ex.method, "url": ex.url, "status": ex.status,
        "request_headers": ex.request_headers,
        "request_body": ex.request_body,
        "response_headers": ex.response_headers,
        "response_body": ex.response_body,
    }, sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()[:16]
