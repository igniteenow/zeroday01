"""Endpoint behavior profiling — how an endpoint answers is the map to its bugs.

A human pentester doesn't fire one request per endpoint; they interrogate it:
every verb, override headers, content-type switches — and *read* how the
answers differ. The differences are the findings:

* **Anonymous state change** — PUT/PATCH/DELETE answering 2xx without auth is
  an access-control flaw by definition (REST access-policy oracle).
* **Method-based access control bypass** — GET draws 401/403 but POST (or the
  reverse) sails through: the gate was written for one verb only.
* **Method override** — ``X-HTTP-Method-Override`` turning a blocked verb
  into an allowed one: the framework honors it, the WAF rule didn't.
* **Hidden verbs** — OPTIONS Allow advertising PUT/DELETE the UI never uses.
* **Content-type parser split** — the same body as JSON vs XML reaching
  different parsers (an XML parser error is an XXE lead).
* **Leak differential** — a variant that returns MORE (stack traces, emails,
  internal IPs) than the baseline is telling you where the data lives.

Everything is evidence-backed: a behavior is a finding only when the
response demonstrates it. The full behavior matrix is also recorded in
``info["endpoint_behavior"]`` so the reasoning layer (and the operator) can
read exactly how each endpoint behaves.
"""

from __future__ import annotations

import re

from ..attack import AttackContext, AttackModule, register
from ..findings import Evidence, Finding

_METHODS = ("POST", "PUT", "PATCH", "DELETE")
_OVERRIDE_HEADERS = ("X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override")
_MAX_ENDPOINTS = 10

_LEAK_PATTERNS = {
    "email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "internal-ip": r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b",
    "stack-trace": r"(Traceback \(most recent|at [a-z]+\.[a-zA-Z]+\.|NullReferenceException|Fatal error)",
    "jwt": r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
}

_XML_PARSER_ERRORS = ("SimpleXML", "libxml", "SAXParseException", "XMLSyntaxError",
                      "XmlException", "DOCTYPE", "xml.etree")


def _leaks(text: str) -> set[str]:
    return {kind for kind, pat in _LEAK_PATTERNS.items() if re.search(pat, text or "")}


def _vary(client, url: str, method: str, body: str = "", headers: dict | None = None):
    return client.request(method, url, data=body, headers=headers or {})


@register
class EndpointBehavior(AttackModule):
    name = "endpoint_behavior"
    description = ("Per-endpoint behavior matrix: verb fuzzing, method-override "
                   "headers, content-type parser split, response-diff leak analysis.")
    category = "broken-access-control"
    owasp = ["A01", "A05"]
    default_severity = "high"

    def run(self, ctx: AttackContext) -> list[Finding]:
        findings: list[Finding] = []
        base = ctx.client.base_url.rstrip("/")
        paths = [e for e in ctx.endpoints if e.startswith("/")][:_MAX_ENDPOINTS]
        matrix: dict[str, dict] = {}
        for path in paths:
            url = base + path
            baseline = ctx.client.get(url)
            if baseline is None:
                continue
            row: dict[str, dict] = {"GET": {"status": baseline.status_code,
                                            "length": len(baseline.text or "")}}
            findings.extend(self._method_matrix(ctx, url, baseline, row))
            findings.extend(self._override_check(ctx, url, row))
            findings.extend(self._content_type_split(ctx, url, row))
            matrix[path] = row
        if matrix:
            ctx.info.setdefault("endpoint_behavior", {}).update(matrix)
        return findings

    # --------------------------------------------------------- method matrix
    def _method_matrix(self, ctx, url, baseline, row) -> list[Finding]:
        findings: list[Finding] = []
        base_status = baseline.status_code
        base_leaks = _leaks(baseline.text or "")
        authed = bool(getattr(getattr(ctx, "session", None), "authenticated", False))
        anon: dict[bool, list] = {}
        for method in _METHODS:
            resp = _vary(ctx.client, url, method)
            if resp is None:
                continue
            row[method] = {"status": resp.status_code, "length": len(resp.text or "")}
            # Anonymous state change: a 2xx alone proves nothing (generic
            # 200 pages answer every verb). Confirmed only on state-change
            # semantics (201/202/204) or an observable effect on re-GET
            # (resource gone/changed); otherwise an unverified lead.
            if not authed and method in ("PUT", "PATCH", "DELETE") \
                    and 200 <= resp.status_code < 300 and base_status == 200:
                proven = resp.status_code in (201, 202, 204)
                if not proven:
                    after = ctx.client.get(url)
                    proven = after is not None and (
                        after.status_code != base_status
                        or (after.text or "") != (baseline.text or ""))
                anon.setdefault(proven, []).append((method, resp))
            # Method-based access control bypass.
            if base_status in (401, 403) and 200 <= resp.status_code < 300:
                findings.append(Finding(
                    title=f"Method-based access control bypass (GET {base_status} -> {method} {resp.status_code})",
                    severity="high",
                    category="broken-access-control",
                    endpoint=url,
                    description=(
                        f"GET is rejected ({base_status}) but {method} returns "
                        f"{resp.status_code}. The authorization gate only covers "
                        "one verb; switching methods walks past it."
                    ),
                    remediation="Authorize at the resource layer, not per-verb.",
                    evidence=Evidence(method=method, url=url, status=resp.status_code,
                                      response_headers=dict(resp.headers),
                                      response_body=resp.text),
                    confidence="confirmed",
                    tags=["endpoint-behavior", "access-control", "method-bypass", "a01"],
                ))
            # Leak differential: this verb's answer discloses more.
            new_leaks = _leaks(resp.text or "") - base_leaks
            if new_leaks and resp.status_code == 200:
                findings.append(Finding(
                    title=f"{method} variant discloses {', '.join(sorted(new_leaks))}",
                    severity="medium",
                    category="information-disclosure",
                    endpoint=url,
                    description=(
                        f"The {method} response leaks {', '.join(sorted(new_leaks))} "
                        "that the GET baseline does not — the variant handler has a "
                        "weaker disclosure posture."
                    ),
                    remediation="Uniform output filtering across all verbs; suppress "
                                "stack traces and internal identifiers.",
                    evidence=Evidence(method=method, url=url, status=resp.status_code,
                                      response_headers=dict(resp.headers),
                                      response_body=resp.text),
                    confidence="confirmed",
                    tags=["endpoint-behavior", "info-leak"],
                ))
        for proven, hits in anon.items():
            methods = "/".join(m for m, _ in hits)
            method, resp = hits[0]
            findings.append(Finding(
                title=f"Anonymous {methods} allowed on a live resource"
                      + ("" if proven else " (unverified)"),
                severity="high" if proven else "medium",
                category="broken-access-control",
                endpoint=url,
                description=(
                    f"{methods} {url} returned {resp.status_code} with no "
                    "authentication"
                    + (" and an observable state change." if proven else
                       " but no observable state change — verify manually "
                       "before treating as a vulnerability.")
                    + " State-changing verbs must require authz."
                ),
                remediation="Enforce authentication and per-object authorization "
                            "on every state-changing verb.",
                evidence=Evidence(method=method, url=url, status=resp.status_code,
                                  response_headers=dict(resp.headers),
                                  response_body=resp.text),
                confidence="confirmed" if proven else "suspected",
                tags=["endpoint-behavior", "access-control", "a01"],
            ))
        # Hidden verbs via OPTIONS.
        opt = _vary(ctx.client, url, "OPTIONS")
        if opt is not None:
            allow = opt.headers.get("Allow") or opt.headers.get("allow") or ""
            row["OPTIONS"] = {"status": opt.status_code, "allow": allow}
            hidden = [m for m in ("PUT", "DELETE", "PATCH")
                      if m in allow.upper() and m not in row]
            if hidden:
                findings.append(Finding(
                    title=f"Hidden verbs advertised: {', '.join(hidden)}",
                    severity="low",
                    category="security-misconfiguration",
                    endpoint=url,
                    description=(
                        f"OPTIONS Allow advertises {', '.join(hidden)} — verbs the "
                        "application surface never links to. Hidden write verbs are "
                        "prime targets for the anonymous-state-change check."
                    ),
                    remediation="Restrict Allow to the verbs the resource implements.",
                    evidence=Evidence(method="OPTIONS", url=url, status=opt.status_code,
                                      response_headers=dict(opt.headers),
                                      response_body=opt.text),
                    confidence="suspected",
                    tags=["endpoint-behavior", "verbs"],
                ))
        return findings

    # ------------------------------------------------------- method override
    def _override_check(self, ctx, url, row) -> list[Finding]:
        findings: list[Finding] = []
        blocked = row.get("DELETE", {}).get("status")
        if blocked not in (401, 403, 405):
            return findings  # nothing to bypass
        plain = _vary(ctx.client, url, "POST")
        for header in _OVERRIDE_HEADERS:
            resp = _vary(ctx.client, url, "POST", headers={header: "DELETE"})
            # Differential: plain POST must not answer identically, else
            # the override header was simply ignored.
            if resp is not None and 200 <= resp.status_code < 300 and not (
                    plain is not None and plain.status_code == resp.status_code
                    and (plain.text or "") == (resp.text or "")):
                findings.append(Finding(
                    title=f"HTTP method override honored ({header})",
                    severity="medium",
                    category="security-misconfiguration",
                    endpoint=url,
                    description=(
                        f"DELETE is blocked ({blocked}) but POST with "
                        f"`{header}: DELETE` returned {resp.status_code}. The "
                        "framework honors method override — any verb-based WAF "
                        "or gateway rule is bypassable."
                    ),
                    remediation="Disable X-HTTP-Method-Override handling or bind it "
                                "to the same authorization as the real verb.",
                    evidence=Evidence(method="POST", url=url, status=resp.status_code,
                                      response_headers=dict(resp.headers),
                                      response_body=resp.text),
                    confidence="confirmed",
                    tags=["endpoint-behavior", "method-override", "a05"],
                ))
                break
        return findings

    # ------------------------------------------------------ content-type split
    def _content_type_split(self, ctx, url, row) -> list[Finding]:
        findings: list[Finding] = []
        json_resp = _vary(ctx.client, url, "POST", body='{"probe": "zeroday"}',
                          headers={"Content-Type": "application/json"})
        xml_resp = _vary(ctx.client, url, "POST",
                         body='<?xml version="1.0"?><probe>zeroday</probe>',
                         headers={"Content-Type": "application/xml"})
        row["content_types"] = {}
        if json_resp is not None:
            row["content_types"]["json"] = json_resp.status_code
        if xml_resp is None:
            return findings
        row["content_types"]["xml"] = xml_resp.status_code
        if any(marker in (xml_resp.text or "") for marker in _XML_PARSER_ERRORS):
            findings.append(Finding(
                title="XML parser reachable via content-type switch",
                severity="medium",
                category="injection",
                endpoint=url,
                description=(
                    "Switching Content-Type to application/xml reaches an XML "
                    "parser (parser error observed). A reachable XML parser is "
                    "the precondition for XXE — follow up with entity probes."
                ),
                remediation="Disable DTD/entity expansion on XML parsers; reject "
                            "unexpected content types.",
                evidence=Evidence(method="POST", url=url, status=xml_resp.status_code,
                                  response_headers=dict(xml_resp.headers),
                                  response_body=xml_resp.text),
                confidence="suspected",
                tags=["endpoint-behavior", "xxe-lead", "content-type"],
            ))
        return findings
