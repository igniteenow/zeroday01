"""Security header checks (kept separate from active probes)."""

from __future__ import annotations

from .findings import Evidence, Finding
from .http_client import HttpClient

from .probes import SECURITY_HEADERS


def probe_security_headers(client: HttpClient) -> list[Finding]:
    findings: list[Finding] = []
    resp = client.get(client.base_url + "/")
    if resp is None:
        return findings
    headers = {k.lower(): v for k, v in resp.headers.items()}
    for canonical, (severity, title) in SECURITY_HEADERS.items():
        if canonical.lower() not in headers:
            findings.append(
                Finding(confidence="hardening", 
                    title=title,
                    severity=severity,
                    category="misconfiguration",
                    endpoint=client.base_url + "/",
                    description=f"Response is missing the `{canonical}` header. Hardening observation, not a demonstrated vulnerability.",
                    remediation="Configure the header at the app or reverse-proxy layer.",
                    evidence=Evidence(method="GET", url=client.base_url + "/",
                                      status=resp.status_code,
                                      response_headers=dict(resp.headers)),
                    tags=["security-headers"],
                )
            )
    return findings
