"""Rate-limited, evidence-capturing HTTP client.

Every request records the exact request/response into a transcript so that a
finding can always point at the observed request and response that produced it.
Redirects are NOT followed automatically: each hop is handled explicitly so the
agent never silently leaves the authorized scope.

Phase 6: the noise governor (per-host req/s + burst + jitter + 429/503
backoff) and the hunt budget (max requests/time) are enforced here,
centrally — every module, recon probe and worker clone passes through
this one gate. Worker clones share the governor/budget objects, so
parallelism can never multiply the noise ceiling.
"""

from __future__ import annotations

import hashlib
import json as _json
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit

import requests
import urllib3

# Never fail on a self-signed cert during an authorized test, but record it.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

# Cap on response bodies stored in the audit transcript (findings still keep
# their own full evidence snippets independently of this).
TRANSCRIPT_BODY_CAP = 200_000


@dataclass
class Record:
    method: str
    url: str
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str | None = None
    status: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    error: str | None = None


def _serialize_body(data: Any = None, json: Any = None,
                    files: Any = None) -> str | None:
    """The exact request body as sent, for evidence capture/replay.

    Multipart uploads are described, not stored verbatim (boundary bytes
    are not replayable from a report); the description says so honestly.
    """
    if json is not None:
        try:
            return _json.dumps(json)
        except (TypeError, ValueError):
            return str(json)
    if data is not None:
        if isinstance(data, (bytes, bytearray)):
            return bytes(data).decode("utf-8", "replace")
        if isinstance(data, dict):
            return urlencode(data, doseq=True)
        return str(data)
    if files:
        parts = []
        items = files.items() if isinstance(files, dict) else files
        for item in items:
            try:
                field_name, spec = item
                if isinstance(spec, (tuple, list)):
                    fname = spec[0] if spec else ""
                    content = spec[1] if len(spec) > 1 else ""
                    if isinstance(content, (bytes, bytearray)):
                        content = bytes(content).decode("utf-8", "replace")
                    parts.append(f"{field_name}=@{fname}: {str(content)[:2000]}")
                else:
                    parts.append(f"{field_name}={str(spec)[:2000]}")
            except Exception:
                parts.append(str(item)[:200])
        return "<multipart: " + "; ".join(parts) + ">"
    return None


# --------------------------------------------------------------------------- #
# Probe cache: cross-module duplicate-GET coalescing.
#
# 106 modules re-GET the same index/API/file URLs as baselines, controls and
# readbacks. On Juice Shop that was thousands of identical wire requests.
# The cache is deliberately conservative so it can never manufacture or
# erase a finding:
#   * GET only, no body, no auth-retry (the retry path must observe the
#     real unauthenticated response);
#   * key = final URL + every explicit header + cookie-jar fingerprint,
#     so a different identity never sees another identity's response;
#   * ANY non-GET request bumps the generation and invalidates every
#     entry — a write anywhere means cached reads may be stale;
#   * timing payloads (sleep/benchmark/WAITFOR shapes) are never cached:
#     a cached instant reply would corrupt time-based blind proof;
#   * short TTL and only stable statuses (no 5xx/429 — transient states
#     must be re-observed, not replayed);
#   * concurrent identical GETs coalesce onto one wire request
#     (in-flight dedupe across parallel workers).
# Cache hits do not consume budget/governor (no wire traffic) but ARE
# recorded in the transcript, so evidence/coverage accounting still sees
# that the module requested the path.
# --------------------------------------------------------------------------- #

_CACHE_TTL_S = 60.0
_CACHEABLE_STATUS = {200, 301, 302, 303, 307, 308, 400, 401, 403, 404, 405}
_TIMING_PAYLOAD_RE = re.compile(
    r"sleep\s*\(|pg_sleep|waitfor\s+delay|benchmark\s*\(|dbms_pipe|"
    r"receive_message|heavy\s*query", re.I)


class ProbeCache:
    """Shared across worker clones; thread-safe."""

    def __init__(self, ttl: float = _CACHE_TTL_S):
        self.ttl = ttl
        self._lock = threading.Lock()
        self._entries: dict[tuple, tuple[float, int, Any]] = {}
        self._inflight: dict[tuple, threading.Event] = {}
        self._generation = 0
        self.stats = {"hits": 0, "misses": 0, "coalesced": 0,
                      "invalidations": 0}

    def invalidate(self) -> None:
        with self._lock:
            self._generation += 1
            self._entries.clear()
            self.stats["invalidations"] += 1

    def get(self, key: tuple):
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            stored_at, generation, resp = entry
            if generation != self._generation or \
                    time.monotonic() - stored_at > self.ttl:
                self._entries.pop(key, None)
                return None
            self.stats["hits"] += 1
            return resp

    def put(self, key: tuple, resp, generation: int | None = None) -> None:
        if resp is None or resp.status_code not in _CACHEABLE_STATUS:
            return
        with self._lock:
            # A write landed while this GET was in flight: the response
            # may predate it, so it must not enter the fresh generation.
            if generation is not None and generation != self._generation:
                return
            self._entries[key] = (time.monotonic(), self._generation, resp)

    def claim(self, key: tuple):
        """(is_leader, event, generation). Followers wait, re-read."""
        with self._lock:
            event = self._inflight.get(key)
            if event is not None:
                self.stats["coalesced"] += 1
                return False, event, self._generation
            event = threading.Event()
            self._inflight[key] = event
            self.stats["misses"] += 1
            return True, event, self._generation

    def release(self, key: tuple) -> None:
        with self._lock:
            event = self._inflight.pop(key, None)
        if event is not None:
            event.set()


def _url_with_params(url: str, params: dict[str, Any] | None) -> str:
    if not params:
        return url
    sep = "&" if urlsplit(url).query else "?"
    return url + sep + urlencode(params, doseq=True)


class HttpClient:
    def __init__(
        self,
        base_url: str,
        rate_limit: float = 0.15,
        timeout: float = 10.0,
        verify_tls: bool = False,
        scope: Any | None = None,
        governor: Any | None = None,
        budget: Any | None = None,
        probe_cache: ProbeCache | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.rate_limit = rate_limit
        self.timeout = timeout
        self.verify_tls = verify_tls
        # When set (the agent always sets it), every request is re-resolved and
        # checked against scope immediately before the dial — DNS rebinding to
        # a metadata/private address is refused even though the hostname string
        # itself is in scope.
        self.scope = scope
        self.session = requests.Session()
        self.session.headers.update(DEFAULT_HEADERS)
        self.transcript: list[Record] = []
        # Honeypot/deception signals: responses that smell like a tarpit or a
        # canned fake win (a root shell artifact with no exploit context) are
        # scored as they arrive so the report can say "this target tried to
        # deceive the agent" instead of trusting every 200.
        self.deception_hits: list[dict] = []
        self._last_request = 0.0
        # Stateful auth-retry: when set, a 401/403 response triggers a single
        # retry with these headers appended (the "read error → fix → retry"
        # step of an authenticated multi-step flow).
        self._auth_headers: dict[str, str] = {}
        self._reauth_callback = None
        self._reauth_lock = threading.Lock()
        # Noise governor + budget (phase 6). Default governor derives
        # from the legacy spacing: rate_limit=0.15s -> ~6.7 req/s.
        # rate_limit=0 disables throttling (timing probes rely on it).
        if governor is None:
            from .governor import NoiseGovernor
            governor = NoiseGovernor(
                1.0 / rate_limit if rate_limit and rate_limit > 0 else None)
        self.governor = governor
        self.budget = budget
        # Shared with worker clones (see clone()); one cache per hunt so
        # duplicate GETs coalesce across modules, never across targets.
        self.probe_cache = probe_cache if probe_cache is not None \
            else ProbeCache()
        self._lock = threading.Lock()

    def set_auth_headers(self, headers: dict[str, str]) -> None:
        """Attach authenticated-session headers for automatic 401/403 retry."""
        self._auth_headers = dict(headers or {})

    def set_reauth_callback(self, callback) -> None:
        """callback() -> fresh auth headers after a 401 (token expiry).

        Called at most once per rejected request, under a lock so
        parallel workers don't stampede the login endpoint."""
        self._reauth_callback = callback

    def _throttle(self, url: str = "") -> None:
        """Governor gate. ``rate_limit == 0`` is the documented internal
        bypass timing/race probes set on their own (worker) client."""
        if not self.rate_limit:
            return
        if self.governor is not None:
            self.governor.acquire(url or self.base_url)
            return
        elapsed = time.monotonic() - self._last_request
        if elapsed < self.rate_limit:
            time.sleep(self.rate_limit - elapsed)

    def clone(self) -> "HttpClient":
        """Worker client: own session/transcript, SHARED governor,
        budget and scope (parallelism never multiplies the ceiling),
        cookies deep-copied so recon auth survives into workers."""
        import copy as _copy
        twin = HttpClient(self.base_url, rate_limit=self.rate_limit,
                          timeout=self.timeout, verify_tls=self.verify_tls,
                          scope=self.scope, governor=self.governor,
                          budget=self.budget,
                          probe_cache=self.probe_cache)
        try:
            twin.session.cookies.update(
                _copy.deepcopy(self.session.cookies))
        except Exception:
            pass
        twin._auth_headers = dict(self._auth_headers)
        twin._reauth_callback = self._reauth_callback
        return twin

    def _record(
        self,
        method: str,
        url: str,
        req_headers: dict[str, str],
        resp: requests.Response | None,
        error: str | None = None,
        body: str | None = None,
    ) -> Record:
        rec = Record(method=method, url=url, request_headers=req_headers)
        if resp is not None:
            rec.status = resp.status_code
            rec.response_headers = dict(resp.headers)
            try:
                # Cap the stored body: the transcript is an audit trail, and
                # multi-MB asset/bundle responses are never useful verbatim.
                rec.response_body = resp.text[:TRANSCRIPT_BODY_CAP]
            except Exception:
                rec.response_body = resp.content[:TRANSCRIPT_BODY_CAP].decode("utf-8", "replace")
            self._check_deception(method, url, rec)
        if error:
            rec.error = error
        if body:
            rec.request_body = body
        with self._lock:
            self.transcript.append(rec)
        return rec

    def _check_deception(self, method: str, url: str, rec: Record) -> None:
        """Score one recorded response for honeypot/deception indicators.

        Never raises, never blocks: a suspicious response is recorded with its
        reasons so the report can show the target tried to deceive the agent.
        Threshold 40 = the impossibly-easy fake-win signature on its own.
        """
        try:
            from .deception import deception_score
            score, reasons = deception_score({
                "body": rec.response_body or "",
                "headers": rec.response_headers or {},
                "status": rec.status,
                "url": url,
            })
        except Exception:
            return
        if score >= 40:
            hit = {"method": method, "url": url, "score": score, "reasons": reasons}
            with self._lock:
                self.deception_hits.append(hit)
            print(f"    [deception] suspicious response ({score}/100): "
                  f"{reasons[0] if reasons else ''} — {method} {url}")

    def _cache_key(self, final_url: str, merged: dict) -> tuple | None:
        """Cache key or None when this GET must hit the wire."""
        if _TIMING_PAYLOAD_RE.search(final_url):
            return None
        try:
            cookies = sorted(
                (c.name, c.value) for c in self.session.cookies)
        except Exception:
            cookies = []
        identity = hashlib.sha256(repr(
            (sorted((k.lower(), v) for k, v in merged.items()),
             cookies)).encode()).hexdigest()
        return (final_url, identity)

    @staticmethod
    def _copy_response(resp):
        """Shallow copy so a module mutating its response (encoding,
        headers) cannot corrupt the cached/shared original."""
        import copy as _copy
        twin = _copy.copy(resp)
        twin.headers = resp.headers.copy()
        return twin

    def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json: Any = None,
        files: Any = None,
        headers: dict[str, str] | None = None,
        allow_redirects: bool = False,
        retry_auth: bool = False,
    ) -> requests.Response | None:
        """Perform one request; returns a Response or None on transport error.

        ``retry_auth=True`` enables the *stateful auth-retry*: on a 401/403 the
        request is retried once with the session's auth headers (see
        ``set_auth_headers``). It is opt-in because auth-differential modules
        (JWT forging, IDOR baselines) must observe the *unauthenticated* result
        precisely and would be corrupted by a silent retry.

        ``allow_redirects=True`` is followed *manually*, hop by hop, with
        the scope gate re-checked before every hop: requests' built-in
        following would dial the redirect target before any scope check
        could refuse it, so an in-scope 302 to an out-of-scope host must
        stop here and return the redirect response itself.
        """
        if allow_redirects:
            return self._request_following_redirects(
                method, url, params=params, data=data, json=json,
                files=files, headers=headers, retry_auth=retry_auth)
        if not url.startswith(("http://", "https://")):
            url = urljoin(self.base_url + "/", url.lstrip("/"))
        merged = {**DEFAULT_HEADERS, **(headers or {})}
        # Evidence capture: the transcript records the FINAL url (params
        # included) and the exact body, so a finding can bind to the wire
        # request and `zeroday replay` can re-send it byte-for-byte.
        final_url = _url_with_params(url, params)
        body_text = _serialize_body(data=data, json=json, files=files)
        if self.scope is not None:
            allowed, _ips, reason = self.scope.egress_resolved_allowed(url)
            if not allowed:
                self._record(method, final_url, merged, None,
                             error=f"scope egress refused: {reason}",
                             body=body_text)
                return None
        # Probe cache (duplicate-GET coalescing). Any write invalidates;
        # auth-retry and body-carrying GETs always hit the wire.
        cache_key = None
        cache_leader = False
        cache_generation = None
        if method.upper() not in ("GET", "HEAD", "OPTIONS"):
            self.probe_cache.invalidate()
        elif not retry_auth and data is None and json is None \
                and files is None and not allow_redirects \
                and "no-cache" not in (merged.get("Cache-Control") or "") \
                and "no-store" not in (merged.get("Cache-Control") or ""):
            cache_key = self._cache_key(final_url, merged)
            if cache_key is not None:
                for _ in range(3):
                    hit = self.probe_cache.get(cache_key)
                    if hit is not None:
                        resp = self._copy_response(hit)
                        self._record(method, final_url, merged, resp,
                                     body=body_text)
                        return resp
                    cache_leader, event, cache_generation = \
                        self.probe_cache.claim(cache_key)
                    if cache_leader:
                        break
                    # Another worker is fetching this exact GET; wait
                    # for it instead of sending a duplicate.
                    event.wait(timeout=self.timeout + 5)
                else:
                    cache_key = None
        if self.budget is not None:
            # Raises BudgetExceeded when spent — the agent wraps up with
            # a report instead of firing one more request.
            try:
                self.budget.consume_request()
            except Exception:
                if cache_key is not None and cache_leader:
                    self.probe_cache.release(cache_key)
                raise
        self._throttle(final_url)
        self._last_request = time.monotonic()
        try:
            resp = self.session.request(
                method,
                url,
                params=params,
                data=data,
                json=json,
                files=files,
                headers=merged,
                timeout=self.timeout,
                verify=self.verify_tls,
                allow_redirects=allow_redirects,
            )
        except requests.RequestException as e:
            if cache_key is not None and cache_leader:
                self.probe_cache.release(cache_key)
            self._record(method, final_url, merged, None, error=str(e),
                         body=body_text)
            return None
        if cache_key is not None and cache_leader:
            # Force body download before sharing: followers/other modules
            # read .text/.content from the cached copy.
            try:
                _ = resp.content
            except Exception:
                pass
            self.probe_cache.put(cache_key, resp,
                                 generation=cache_generation)
            self.probe_cache.release(cache_key)
        self._record(method, final_url, merged, resp, body=body_text)
        if self.governor is not None and resp is not None:
            self.governor.note_response(final_url, resp.status_code,
                                        dict(resp.headers or {}))

        # Stateful auth-retry (opt-in): if the first attempt was rejected, we
        # hold a session, and we did not already send its auth, retry once with
        # the auth headers merged in. Both attempts are recorded.
        auth = self._auth_headers
        if retry_auth and resp is not None and \
                resp.status_code in (401, 403) and \
                self._reauth_callback is not None:
            # Token may have expired mid-hunt: re-login once, then the
            # retry below uses the fresh headers.
            already = any(k.lower() in {kk.lower() for kk in merged}
                          for k in auth) if auth else False
            if True:  # expired or absent: refresh once
                try:
                    with self._reauth_lock:
                        fresh = self._reauth_callback() or {}
                    if fresh:
                        self._auth_headers = dict(fresh)
                        auth = self._auth_headers
                except Exception:
                    pass
        if retry_auth and auth:
            already_authed = any(k.lower() in {kk.lower() for kk in merged} for k in auth)
            if (resp is not None and resp.status_code in (401, 403)
                    and (not already_authed
                         or any(merged.get(k) != v for k, v in auth.items()))):
                merged2 = {**merged, **auth}
                if self.budget is not None:
                    self.budget.consume_request()
                self._throttle(final_url)
                try:
                    resp = self.session.request(
                        method,
                        url,
                        params=params,
                        data=data,
                        json=json,
                        files=files,
                        headers=merged2,
                        timeout=self.timeout,
                        verify=self.verify_tls,
                        allow_redirects=allow_redirects,
                    )
                except requests.RequestException as e:
                    self._record(method, final_url, merged2, None,
                                 error=str(e), body=body_text)
                    return None
                self._record(method, final_url, merged2, resp, body=body_text)
                if self.governor is not None and resp is not None:
                    self.governor.note_response(
                        final_url, resp.status_code,
                        dict(resp.headers or {}))
        return resp

    def _request_following_redirects(self, method, url, *, params=None,
                                     data=None, json=None, files=None,
                                     headers=None, retry_auth=False,
                                     max_hops: int = 5):
        """Manual redirect following with a scope check on every hop."""
        current_method, current_url = method, url
        current_data, current_json, current_files = data, json, files
        resp = None
        for hop in range(max_hops + 1):
            resp = self.request(
                current_method, current_url,
                params=params if hop == 0 else None,
                data=current_data, json=current_json, files=current_files,
                headers=headers, allow_redirects=False,
                retry_auth=retry_auth)
            if resp is None or resp.status_code not in (
                    301, 302, 303, 307, 308):
                return resp
            location = resp.headers.get("Location")
            if not location:
                return resp
            base = current_url if current_url.startswith(
                ("http://", "https://")) else self.base_url + "/"
            nxt = urljoin(base, location)
            if urlsplit(nxt).scheme not in ("http", "https"):
                return resp  # never follow off-scheme; report the 30x
            if self.scope is not None:
                allowed, _ips, reason = \
                    self.scope.egress_resolved_allowed(nxt)
                if not allowed:
                    self._record(current_method, nxt,
                                 {**DEFAULT_HEADERS, **(headers or {})},
                                 None,
                                 error=f"redirect out of scope not "
                                       f"followed: {reason}")
                    return resp
            if resp.status_code == 303 or (
                    resp.status_code in (301, 302)
                    and current_method.upper() not in ("GET", "HEAD")):
                current_method = "GET"
                current_data = current_json = current_files = None
            current_url = nxt
        return resp

    def authed_get(self, url: str, **kw: Any) -> requests.Response | None:
        """GET with stateful auth-retry (401/403 → retry with session auth)."""
        return self.request("GET", url, retry_auth=True, **kw)

    def authed_post(self, url: str, **kw: Any) -> requests.Response | None:
        """POST with stateful auth-retry (401/403 → retry with session auth)."""
        return self.request("POST", url, retry_auth=True, **kw)

    def get(self, url: str, **kw: Any) -> requests.Response | None:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw: Any) -> requests.Response | None:
        return self.request("POST", url, **kw)

    def head(self, url: str, **kw: Any) -> requests.Response | None:
        return self.request("HEAD", url, **kw)

    def options(self, url: str, **kw: Any) -> requests.Response | None:
        return self.request("OPTIONS", url, **kw)

    def put(self, url: str, **kw: Any) -> requests.Response | None:
        return self.request("PUT", url, **kw)

    def patch(self, url: str, **kw: Any) -> requests.Response | None:
        return self.request("PATCH", url, **kw)

    def delete(self, url: str, **kw: Any) -> requests.Response | None:
        return self.request("DELETE", url, **kw)

    def follow_same_origin(self, url: str, max_hops: int = 5) -> requests.Response | None:
        """Follow redirects manually, refusing to leave the target origin."""
        target = urlsplit(self.base_url)
        current = url
        resp = None
        for _ in range(max_hops):
            resp = self.get(current)
            if resp is None:
                return None
            if resp.status_code not in (301, 302, 303, 307, 308):
                return resp
            location = resp.headers.get("Location")
            if not location:
                return resp
            nxt = urljoin(current, location)
            nxt_split = urlsplit(nxt)
            if nxt_split.scheme not in ("http", "https"):
                return resp
            if nxt_split.netloc != target.netloc:
                # Off-origin redirect: do not follow, but keep the response
                # that showed it (caller can report open redirect).
                return resp
            current = urlunsplit((nxt_split.scheme, nxt_split.netloc, nxt_split.path, nxt_split.query, ""))
        return resp

    def same_origin(self, url: str) -> bool:
        return urlsplit(url).netloc == urlsplit(self.base_url).netloc
