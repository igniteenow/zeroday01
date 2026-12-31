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

import json as _json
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
        # Noise governor + budget (phase 6). Default governor derives
        # from the legacy spacing: rate_limit=0.15s -> ~6.7 req/s.
        # rate_limit=0 disables throttling (timing probes rely on it).
        if governor is None:
            from .governor import NoiseGovernor
            governor = NoiseGovernor(
                1.0 / rate_limit if rate_limit and rate_limit > 0 else None)
        self.governor = governor
        self.budget = budget
        self._lock = threading.Lock()

    def set_auth_headers(self, headers: dict[str, str]) -> None:
        """Attach authenticated-session headers for automatic 401/403 retry."""
        self._auth_headers = dict(headers or {})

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
                          budget=self.budget)
        try:
            twin.session.cookies.update(
                _copy.deepcopy(self.session.cookies))
        except Exception:
            pass
        twin._auth_headers = dict(self._auth_headers)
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
        """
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
        if self.budget is not None:
            # Raises BudgetExceeded when spent — the agent wraps up with
            # a report instead of firing one more request.
            self.budget.consume_request()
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
            self._record(method, final_url, merged, None, error=str(e),
                         body=body_text)
            return None
        self._record(method, final_url, merged, resp, body=body_text)
        if self.governor is not None and resp is not None:
            self.governor.note_response(final_url, resp.status_code,
                                        dict(resp.headers or {}))

        # Stateful auth-retry (opt-in): if the first attempt was rejected, we
        # hold a session, and we did not already send its auth, retry once with
        # the auth headers merged in. Both attempts are recorded.
        auth = self._auth_headers
        if retry_auth and auth:
            already_authed = any(k.lower() in {kk.lower() for kk in merged} for k in auth)
            if (resp is not None and resp.status_code in (401, 403) and not already_authed):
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
