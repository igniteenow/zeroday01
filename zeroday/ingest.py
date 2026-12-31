"""Scanner ingest — deterministic parsers into the dual graph.

Phase 9 of the Beat-ARTEX roadmap. Other scanners already ran; zeroday
should learn from their output instead of starting blind:

* **nmap XML** (``nmap -oX``) — hosts, open services, script output,
  HTTP services become endpoints, ``VULNERABLE`` script output a lead.
* **nuclei JSONL** (``nuclei -jsonl``) — template hits become leads.
* **httpx JSONL** (``httpx -json``) — probed URLs, status, title, tech.
* **ffuf JSON** (``ffuf -of json``) — discovered paths become endpoints.

Precision rules (the whole point):

* **Scanner output is never auto-confirmed.** Every ingested finding is
  created ``suspected`` (or ``hardening`` for info-level nuclei hits)
  and run through the central validation gate, so it lands as a
  **lead** (severity capped) or hardening observation — even when the
  scanner claims proof. A lead becomes a vulnerability only when
  zeroday itself demonstrates it (hunt / replay / canary).
* Ingest **sends nothing**. It only reads a local file and writes the
  dual graph: asset nodes (host/service/endpoint/param), exploration
  facts (``status="observed"``), and lead findings anchored to their
  endpoint, so coverage-driven dispatch and ``--resume`` see the
  surface on the next hunt.
* **Scope never widens.** With ``--target`` declared, records for
  out-of-scope hosts are skipped and counted, never graphed. Without
  it, hosts are recorded as observed assets only — that declares no
  hunt scope and authorizes no traffic.
* Parsers are deterministic (sorted, deduped, no LLM), size-capped,
  and XXE-safe: XML with a DOCTYPE/ENTITY is refused outright.
  Secrets are redacted before anything is stored (URLs, descriptions,
  evidence), exactly like every other zeroday store.
"""
from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .findings import Evidence, Finding, redact_text, redact_url
from .scope import Scope

FORMATS = ("nmap", "nuclei", "httpx", "ffuf")
MAX_BYTES = 64 * 1024 * 1024
MAX_RECORDS = 100_000
_TEXT_CAP = 2000

_SEVERITIES = ("critical", "high", "medium", "low", "info")
# Proof-shaped strings a scanner might embed. Their presence is noted
# (``scanner-proof-claimed``) but NEVER promotes a lead: only zeroday's
# own demonstrated impact confirms.
_PROOF_CLAIM_MARKERS = (
    "root:x:0:0:", "root:/root:", "; for 16-bit app support", "ami-id",
    "instance-id", "security-credentials", "BEGIN RSA PRIVATE KEY",
    "BEGIN PRIVATE KEY",
)
_HTTP_SERVICES = {"http", "https", "http-proxy", "http-alt",
                  "https-alt", "http-mgmt", "ssl/http", "ssl/https"}


@dataclass
class ParsedIngest:
    """One scanner file, parsed deterministically (no graph writes yet)."""

    format: str
    hosts: list[dict] = field(default_factory=list)      # {host, ip, hostnames, status}
    services: list[dict] = field(default_factory=list)   # {host, port, protocol, state, service, ...}
    endpoints: list[dict] = field(default_factory=list)  # {url, method, status, title, source}
    facts: list[dict] = field(default_factory=list)      # {title, detail, anchor_url, anchor_node}
    findings: list[Finding] = field(default_factory=list)  # leads/hardening only
    skipped: int = 0          # malformed/failed records inside the file
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> dict:
        from .validation import counts as gate_counts
        gate = gate_counts(self.findings)
        return {
            "format": self.format,
            "hosts": len(self.hosts),
            "services": len(self.services),
            "services_open": sum(1 for s in self.services
                                 if s.get("state") == "open"),
            "endpoints": len(self.endpoints),
            "facts": len(self.facts),
            "findings": len(self.findings),
            "confirmed": gate["confirmed"],   # always 0 by construction
            "leads": gate["leads"],
            "hardening": gate["hardening"],
            "skipped_records": self.skipped,
            "warnings": list(self.warnings),
        }


# --------------------------------------------------------------------- utils

def _text(value, cap: int = _TEXT_CAP) -> str:
    return redact_text(str(value or ""))[:cap]


def _origin(url: str) -> str:
    parts = urlsplit(url or "")
    return f"{parts.scheme}://{parts.netloc}" if parts.netloc else ""


def _host_of(url_or_host: str) -> str:
    raw = str(url_or_host or "")
    if "://" in raw:
        return (urlsplit(raw).hostname or "").lower()
    return raw.strip().strip("[]").lower()


def _ensure_url(raw: str) -> str:
    raw = str(raw or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return ""
    return raw


def _dedupe(parsed: ParsedIngest) -> ParsedIngest:
    """Deterministic order + dedupe for every record kind."""
    seen: set = set()
    hosts = []
    for h in sorted(parsed.hosts, key=lambda r: r["host"]):
        if h["host"] and h["host"] not in seen:
            seen.add(h["host"])
            hosts.append(h)
    parsed.hosts = hosts

    seen = set()
    services = []
    for s in sorted(parsed.services,
                    key=lambda r: (r["host"], r["protocol"], r["port"])):
        key = (s["host"], s["protocol"], s["port"])
        if key not in seen:
            seen.add(key)
            services.append(s)
    parsed.services = services

    seen = set()
    endpoints = []
    for e in sorted(parsed.endpoints,
                    key=lambda r: (r["url"], r["method"])):
        parts = urlsplit(e["url"])
        params = tuple(sorted({k for k, _v in parse_qsl(parts.query)}))
        key = (e["method"], _origin(e["url"]), parts.path or "/", params)
        if key not in seen:
            seen.add(key)
            endpoints.append(e)
    parsed.endpoints = endpoints

    seen = set()
    facts = []
    for f in parsed.facts:  # facts keep parser order (already stable)
        key = (f["title"], f.get("anchor_node") or f.get("anchor_url") or "")
        if key not in seen:
            seen.add(key)
            facts.append(f)
    parsed.facts = facts

    seen = set()
    findings = []
    for f in parsed.findings:
        if f.stable_id not in seen:
            seen.add(f.stable_id)
            findings.append(f)
    parsed.findings = findings
    return parsed


def _lead(*, title: str, severity: str, category: str, url: str,
          description: str, source: str, method: str = "GET",
          status: int | None = None, response_body: str = "",
          tags: list[str] | None = None,
          hardening: bool = False) -> Finding:
    """A scanner claim as a Finding — suspected/hardening, gate-calibrated.

    Confidence is never ``confirmed`` here, whatever the scanner said.
    """
    from .validation import calibrate
    sev = severity.lower() if str(severity).lower() in _SEVERITIES else "info"
    all_tags = ["ingest", source, "scanner-lead"] + list(tags or [])
    body = _text(response_body, 4000)
    if any(m in body or m in description for m in _PROOF_CLAIM_MARKERS):
        all_tags.append("scanner-proof-claimed")
    finding = Finding(
        title=_text(title, 300),
        severity=sev,
        category=category,
        endpoint=redact_url(url),
        description=_text(description)
        + "\n\nScanner output ingested by zeroday: this is an unverified "
          "lead, not a confirmed vulnerability. Confirm it with a zeroday "
          "hunt/replay before reporting.",
        remediation="Verify with zeroday (hunt the target / replay) so the "
                    "finding is demonstrated with evidence, then fix the "
                    "underlying issue if it reproduces.",
        evidence=Evidence(method=(method or "GET").upper(),
                          url=redact_url(url), status=status,
                          response_body=body),
        confidence="hardening" if hardening else "suspected",
        tags=all_tags,
    )
    calibrate(finding)
    # Belt and braces: the gate already refuses, but ingest must NEVER
    # emit a confirmed finding even if gate rules change under it.
    if finding.classification == "confirmed":  # pragma: no cover
        finding.classification = "lead"
        finding.confidence = "suspected"
    return finding


# ---------------------------------------------------------------------- nmap

def parse_nmap(text: str) -> ParsedIngest:
    if re.search(r"<!DOCTYPE|<!ENTITY", text, re.I):
        raise ValueError(
            "nmap XML with DOCTYPE/ENTITY refused (XXE-safe parsing); "
            "re-export with `nmap -oX` (no DTD needed)")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ValueError(f"not valid nmap XML: {e}") from e
    if root.tag != "nmaprun":
        raise ValueError(f"XML root is <{root.tag}>, not <nmaprun> — "
                         "is this `nmap -oX` output?")
    parsed = ParsedIngest(format="nmap")
    for host_el in root.findall("host"):
        if len(parsed.hosts) + len(parsed.services) > MAX_RECORDS:
            parsed.warnings.append("record cap reached; rest skipped")
            break
        status = (host_el.find("status").get("state")
                  if host_el.find("status") is not None else "")
        ip, mac = "", ""
        for addr in host_el.findall("address"):
            kind = addr.get("addrtype", "")
            if kind in ("ipv4", "ipv6") and not ip:
                ip = addr.get("addr", "")
            elif kind == "mac":
                mac = addr.get("addr", "")
        hostnames = [h.get("name", "") for h in
                     host_el.findall("hostnames/hostname") if h.get("name")]
        host = (hostnames[0] if hostnames else ip).lower()
        if not host:
            parsed.skipped += 1
            continue
        parsed.hosts.append({"host": host, "ip": ip,
                             "hostnames": hostnames, "status": status,
                             "mac": mac})
        host_url = f"http://{host}"
        if status and status != "up":
            parsed.facts.append({
                "title": f"nmap: {host} is {status}",
                "detail": {"source": "nmap", "ip": ip, "status": status},
                "anchor_url": host_url, "anchor_node": f"host:{host}"})
            continue
        osmatch = host_el.find("os/osmatch")
        if osmatch is not None and osmatch.get("name"):
            parsed.facts.append({
                "title": f"nmap OS guess for {host}: {osmatch.get('name')} "
                         f"({osmatch.get('accuracy', '?')}%)",
                "detail": {"source": "nmap", "os": osmatch.get("name")},
                "anchor_url": host_url, "anchor_node": f"host:{host}"})
        scripts = [(s.get("id", ""), s.get("output", ""))
                   for s in host_el.findall("hostscript/script")]
        ports_el = host_el.find("ports")
        for port_el in (ports_el.findall("port") if ports_el is not None
                        else []):
            try:
                port = int(port_el.get("portid", "0"))
            except ValueError:
                parsed.skipped += 1
                continue
            protocol = (port_el.get("protocol") or "tcp").lower()
            state_el = port_el.find("state")
            state = state_el.get("state", "") if state_el is not None else ""
            svc_el = port_el.find("service")
            svc = svc_el.attrib if svc_el is not None else {}
            service = (svc.get("name") or "").lower()
            banner = " ".join(x for x in (svc.get("product"),
                                          svc.get("version"),
                                          svc.get("extrainfo")) if x)
            parsed.services.append({
                "host": host, "ip": ip, "port": port, "protocol": protocol,
                "state": state, "service": service, "banner": _text(banner),
                "tunnel": svc.get("tunnel", "")})
            if state != "open":
                continue
            svc_node = f"service:{protocol}://{host}:{port}"
            parsed.facts.append({
                "title": f"nmap: {host}:{port}/{protocol} open "
                         f"{service or 'unknown'}"
                         + (f" ({banner})" if banner else ""),
                "detail": {"source": "nmap", "port": port,
                           "protocol": protocol, "service": service,
                           "banner": _text(banner)},
                "anchor_url": host_url, "anchor_node": svc_node})
            port_scripts = [(s.get("id", ""), s.get("output", ""))
                            for s in port_el.findall("script")]
            is_http = service in _HTTP_SERVICES or svc.get("tunnel") == "ssl" \
                and "http" in service
            if is_http:
                scheme = "https" if (svc.get("tunnel") == "ssl"
                                     or "https" in service
                                     or port in (443, 8443)) else "http"
                url_host = f"[{host}]" if ":" in host else host
                url = f"{scheme}://{url_host}:{port}/"
                title = ""
                for sid, out in port_scripts:
                    if sid == "http-title" and out.strip():
                        title = _text(out.strip().splitlines()[0], 200)
                parsed.endpoints.append({
                    "url": url, "method": "GET", "status": None,
                    "title": title, "source": "nmap"})
            for sid, out in port_scripts:
                _nmap_script(parsed, host, port, protocol, sid, out,
                             svc_node, host_url)
        for sid, out in scripts:
            _nmap_script(parsed, host, None, "", sid, out,
                         f"host:{host}", host_url)
    return _dedupe(parsed)


def _nmap_script(parsed: ParsedIngest, host: str, port, protocol: str,
                 sid: str, out: str, anchor_node: str,
                 host_url: str) -> None:
    if not sid or not (out or "").strip():
        return
    where = f"{host}:{port}/{protocol}" if port else host
    parsed.facts.append({
        "title": f"nmap script {sid} on {where}",
        "detail": {"source": "nmap", "script": sid,
                   "output": _text(out.strip())},
        "anchor_url": host_url, "anchor_node": anchor_node})
    if "VULNERABLE" in out.upper():
        url = host_url + (f":{port}/" if port else "/")
        parsed.findings.append(_lead(
            title=f"[nmap] {sid} reported VULNERABLE on {where}",
            severity="medium", category="scanner-nmap", url=url,
            description=f"nmap script {sid} output:\n{_text(out.strip())}",
            source="nmap", tags=[f"script:{sid}"]))


# -------------------------------------------------------------------- nuclei

def _nuclei_record(parsed: ParsedIngest, rec: dict) -> None:
    info = rec.get("info") if isinstance(rec.get("info"), dict) else {}
    template = str(rec.get("template-id") or rec.get("template_id")
                   or rec.get("templateID") or "")
    name = str(info.get("name") or template or "nuclei hit")
    severity = str(info.get("severity") or rec.get("severity")
                   or "info").lower()
    matched = str(rec.get("matched-at") or rec.get("matched_at")
                  or rec.get("url") or rec.get("host") or "")
    url = _ensure_url(matched)
    host = _host_of(url or matched)
    if not host:
        parsed.skipped += 1
        return
    if host not in {h["host"] for h in parsed.hosts}:
        parsed.hosts.append({"host": host, "ip": str(rec.get("ip") or ""),
                             "hostnames": [], "status": "up"})
    method, status = "GET", None
    request = str(rec.get("request") or "")
    if request:
        first = request.strip().splitlines()[0].split()
        if first and first[0].isalpha() and len(first[0]) <= 10:
            method = first[0].upper()
    response = str(rec.get("response") or "")
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", response.strip())
    if m:
        status = int(m.group(1))
    if url:
        parsed.endpoints.append({"url": url, "method": method,
                                 "status": status, "title": "",
                                 "source": "nuclei"})
    extracted = rec.get("extracted-results") or rec.get("extracted_results") \
        or []
    if isinstance(extracted, str):
        extracted = [extracted]
    classification = info.get("classification") \
        if isinstance(info.get("classification"), dict) else {}
    tags = [f"template:{template}"] if template else []
    for key in ("cve-id", "cwe-id"):
        val = classification.get(key)
        if val:
            tags.append(f"{key}:{val}")
    matcher = str(rec.get("matcher-name") or rec.get("matcher_name") or "")
    if matcher:
        tags.append(f"matcher:{matcher}")
    desc_parts = [f"nuclei template {template or '?'} matched "
                  f"{redact_url(url or matched)}"]
    if info.get("description"):
        desc_parts.append(_text(info["description"]))
    if extracted:
        desc_parts.append("extracted: " + ", ".join(
            _text(x, 300) for x in extracted[:10]))
    if info.get("reference"):
        refs = info["reference"]
        if isinstance(refs, list):
            refs = ", ".join(str(r) for r in refs[:5])
        desc_parts.append("reference: " + _text(refs, 500))
    parsed.findings.append(_lead(
        title=f"[nuclei] {name}" + (f" ({template})" if template else ""),
        severity=severity, category="scanner-nuclei",
        url=url or f"http://{host}/",
        description="\n".join(desc_parts), source="nuclei",
        method=method, status=status,
        response_body=response or "\n".join(str(x) for x in extracted),
        tags=tags, hardening=(severity == "info")))


# --------------------------------------------------------------------- httpx

def _httpx_record(parsed: ParsedIngest, rec: dict) -> None:
    if rec.get("failed") or rec.get("error"):
        parsed.skipped += 1
        return
    url = _ensure_url(str(rec.get("url") or rec.get("input") or ""))
    if not url:
        parsed.skipped += 1
        return
    host = _host_of(url)
    if host not in {h["host"] for h in parsed.hosts}:
        ips = rec.get("a") or rec.get("aaaa") or []
        parsed.hosts.append({
            "host": host,
            "ip": str(ips[0]) if isinstance(ips, list) and ips else "",
            "hostnames": [], "status": "up"})
    status = rec.get("status_code", rec.get("status-code"))
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    method = str(rec.get("method") or "GET").upper()
    title = _text(rec.get("title") or "", 200)
    parsed.endpoints.append({"url": url, "method": method,
                             "status": status, "title": title,
                             "source": "httpx"})
    tech = rec.get("tech") or rec.get("technologies") or []
    if isinstance(tech, str):
        tech = [tech]
    detail = {"source": "httpx", "url": redact_url(url), "status": status,
              "title": title,
              "tech": [_text(t, 100) for t in tech[:20]],
              "webserver": _text(rec.get("webserver") or "", 100),
              "content_length": rec.get("content_length",
                                        rec.get("content-length")),
              "location": redact_url(rec.get("location") or "")}
    bits = [f"httpx: {method} {redact_url(url)} -> {status or '?'}"]
    if title:
        bits.append(f"title={title!r}")
    if tech:
        bits.append("tech=" + ",".join(str(t) for t in tech[:10]))
    if detail["webserver"]:
        bits.append(f"server={detail['webserver']}")
    parsed.facts.append({"title": " · ".join(bits)[:500],
                         "detail": detail, "anchor_url": _origin(url),
                         "anchor_node": ""})


# ---------------------------------------------------------------------- ffuf

def parse_ffuf(data) -> ParsedIngest:
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("ffuf JSON must be an object with a `results` "
                         "array (`ffuf -of json -o out.json`)")
    parsed = ParsedIngest(format="ffuf")
    config = data.get("config") if isinstance(data.get("config"), dict) else {}
    method = str(config.get("method") or "GET").upper()
    by_host: dict[str, dict[int, int]] = {}
    for rec in data["results"][:MAX_RECORDS]:
        if not isinstance(rec, dict):
            parsed.skipped += 1
            continue
        url = _ensure_url(str(rec.get("url") or ""))
        if not url:
            parsed.skipped += 1
            continue
        host = _host_of(url)
        if host not in {h["host"] for h in parsed.hosts}:
            parsed.hosts.append({"host": host, "ip": "",
                                 "hostnames": [], "status": "up"})
        try:
            status = int(rec.get("status")) if rec.get("status") else None
        except (TypeError, ValueError):
            status = None
        parsed.endpoints.append({"url": url, "method": method,
                                 "status": status, "title": "",
                                 "source": "ffuf"})
        if status:
            by_host.setdefault(host, {})[status] = \
                by_host.setdefault(host, {}).get(status, 0) + 1
    if len(data["results"]) > MAX_RECORDS:
        parsed.warnings.append("record cap reached; rest skipped")
    parsed = _dedupe(parsed)
    for host in sorted(by_host):
        hist = ", ".join(f"{code}×{n}" for code, n
                         in sorted(by_host[host].items()))
        parsed.facts.append({
            "title": f"ffuf: discovered endpoints on {host} ({hist})",
            "detail": {"source": "ffuf", "host": host,
                       "status_histogram": {str(k): v for k, v
                                            in sorted(by_host[host].items())}},
            "anchor_url": f"http://{host}", "anchor_node": f"host:{host}"})
    return parsed


# --------------------------------------------------------------- format glue

def _signature(rec) -> str | None:
    """Which scanner produced this JSON record? (deterministic keys)"""
    if not isinstance(rec, dict):
        return None
    if isinstance(rec.get("results"), list) and (
            "commandline" in rec or "config" in rec or "time" in rec):
        return "ffuf"
    if rec.get("template-id") or rec.get("template_id") \
            or rec.get("matcher-name") \
            or (isinstance(rec.get("info"), dict)
                and (rec.get("matched-at") or rec.get("matched_at"))):
        return "nuclei"
    if (rec.get("url") or rec.get("input")) and any(
            k in rec for k in ("status_code", "status-code", "webserver",
                               "tech", "technologies", "content_length",
                               "content-length", "title", "failed")):
        return "httpx"
    return None


def detect_format(text: str, filename: str = "") -> str:
    """Auto-detect scanner format from content (filename is a hint only)."""
    stripped = text.lstrip("\ufeff \t\r\n")
    if stripped.startswith("<"):
        if "<nmaprun" in stripped[:4096]:
            return "nmap"
        raise ValueError("XML input is not nmap output (no <nmaprun>)")
    try:
        data = json.loads(stripped)
    except ValueError:
        data = None
    if data is not None:
        if isinstance(data, dict):
            fmt = _signature(data)
            if fmt:
                return fmt
            if isinstance(data.get("results"), list):
                return "ffuf"
        elif isinstance(data, list) and data:
            fmt = _signature(data[0])
            if fmt in ("nuclei", "httpx"):
                return fmt
        raise ValueError(
            "could not detect scanner format from JSON content; pass "
            "--format nmap|nuclei|httpx|ffuf")
    # JSONL: first parseable line decides.
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        fmt = _signature(rec)
        if fmt in ("nuclei", "httpx"):
            return fmt
        break
    raise ValueError(
        "could not detect scanner format; pass --format "
        "nmap|nuclei|httpx|ffuf (nmap XML / nuclei JSONL / httpx JSONL / "
        "ffuf JSON)")


def _parse_json_records(text: str, fmt: str) -> ParsedIngest:
    """nuclei/httpx: JSONL, a JSON array, or one JSON object."""
    records: list[dict] = []
    skipped = 0
    stripped = text.strip()
    data = None
    try:
        data = json.loads(stripped)
    except ValueError:
        data = None
    if isinstance(data, list):
        records = [r for r in data if isinstance(r, dict)]
        skipped = len(data) - len(records)
    elif isinstance(data, dict):
        records = [data]
    else:
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            if len(records) >= MAX_RECORDS:
                break
            try:
                rec = json.loads(line)
            except ValueError:
                skipped += 1
                continue
            if isinstance(rec, dict):
                records.append(rec)
            else:
                skipped += 1
    if not records:
        raise ValueError(f"no {fmt} records found in input")
    parsed = ParsedIngest(format=fmt, skipped=skipped)
    handler = _nuclei_record if fmt == "nuclei" else _httpx_record
    for rec in records[:MAX_RECORDS]:
        handler(parsed, rec)
    if len(records) > MAX_RECORDS:
        parsed.warnings.append("record cap reached; rest skipped")
    return _dedupe(parsed)


def parse_ingest(text: str, fmt: str = "auto",
                 filename: str = "") -> ParsedIngest:
    """Parse scanner output text. ``fmt``: auto|nmap|nuclei|httpx|ffuf."""
    fmt = (fmt or "auto").lower()
    if fmt == "auto":
        fmt = detect_format(text, filename)
    if fmt not in FORMATS:
        raise ValueError(f"unknown ingest format {fmt!r} "
                         f"(auto|{'|'.join(FORMATS)})")
    if fmt == "nmap":
        return parse_nmap(text)
    if fmt == "ffuf":
        try:
            data = json.loads(text)
        except ValueError as e:
            raise ValueError(f"not valid ffuf JSON: {e}") from e
        return parse_ffuf(data)
    # Explicit format that contradicts the content signature is an
    # operator error — fail loudly instead of ingesting zero records.
    detected = None
    try:
        detected = detect_format(text, filename)
    except ValueError:
        detected = None
    if detected and detected != fmt:
        raise ValueError(f"input looks like {detected}, not {fmt} — "
                         "pass --format auto or the right format")
    return _parse_json_records(text, fmt)


# ---------------------------------------------------------------- graph write

def ingest_parsed(parsed: ParsedIngest, *, graph_db=None,
                  target: str | None = None) -> dict:
    """Write a parsed scanner file into the dual graph.

    With ``target`` declared, out-of-scope hosts are skipped + counted
    (scope never widens). Findings are re-calibrated here too — the
    summary's ``confirmed`` is 0 by construction.
    """
    from .graph import DualGraph
    from .validation import calibrate

    scope = Scope.from_target(target) if target else None

    def in_scope(host: str) -> bool:
        return scope is None or scope.allows(host)

    skipped_oos = 0
    graph = DualGraph(graph_db)
    try:
        hosts_written = 0
        for h in parsed.hosts:
            if not in_scope(h["host"]):
                skipped_oos += 1
                continue
            graph.record_asset(
                "host", h["host"], host=h["host"],
                attrs={"ip": h.get("ip", ""), "hostnames": h.get("hostnames", []),
                       "status": h.get("status", ""), "source": parsed.format})
            hosts_written += 1

        services_written = 0
        for s in parsed.services:
            if s.get("state") != "open":
                continue
            if not in_scope(s["host"]):
                skipped_oos += 1
                continue
            key = f"{s['protocol']}://{s['host']}:{s['port']}"
            node = graph.record_asset(
                "service", key, label=key, host=s["host"],
                attrs={"port": s["port"], "protocol": s["protocol"],
                       "service": s.get("service", ""),
                       "banner": s.get("banner", ""),
                       "source": parsed.format})
            graph.record_edge(f"host:{s['host']}", node, "hosts")
            services_written += 1

        # Endpoints grouped by origin -> record_surface builds
        # host/service/endpoint/param nodes+edges in one pass.
        by_origin: dict[str, list[dict]] = {}
        endpoints_written = 0
        for e in parsed.endpoints:
            if not in_scope(_host_of(e["url"])):
                skipped_oos += 1
                continue
            parts = urlsplit(e["url"])
            by_origin.setdefault(_origin(e["url"]), []).append({
                "method": e["method"], "path": parts.path or "/",
                "params": [k for k, _v in parse_qsl(parts.query)]})
            endpoints_written += 1
        for origin in sorted(by_origin):
            graph.record_surface(origin, surface=by_origin[origin])

        facts_written = 0
        for f in parsed.facts:
            anchor_host = _host_of(f.get("anchor_url") or "")
            if anchor_host and not in_scope(anchor_host):
                skipped_oos += 1
                continue
            digest = hashlib.sha256(
                f"{parsed.format}|{f['title']}|"
                f"{f.get('anchor_node') or f.get('anchor_url') or ''}"
                .encode()).hexdigest()[:16]
            graph.record_fact(
                f["title"], anchor=f.get("anchor_node") or None,
                detail=f.get("detail") or {}, status="observed",
                dedupe_key=f"ingest:{parsed.format}:{digest}")
            facts_written += 1

        findings_written = 0
        for finding in parsed.findings:
            origin = _origin(finding.evidence.url if finding.evidence else "")
            if not in_scope(_host_of(origin or finding.endpoint)):
                skipped_oos += 1
                continue
            calibrate(finding)
            if finding.classification == "confirmed":  # pragma: no cover
                finding.classification = "lead"
                finding.confidence = "suspected"
            graph.record_finding(finding, target=origin)
            findings_written += 1
        graph.commit()
        graph_path = str(graph.path)
    finally:
        graph.close()

    summary = parsed.summary()
    summary.update({
        "graph_db": graph_path,
        "target_scope": redact_url(target) if target else None,
        "hosts_written": hosts_written,
        "services_written": services_written,
        "endpoints_written": endpoints_written,
        "facts_written": facts_written,
        "findings_written": findings_written,
        "skipped_out_of_scope": skipped_oos,
        "findings_detail": [f.as_dict() for f in parsed.findings],
    })
    return summary


def ingest_file(path: str, *, fmt: str = "auto", graph_db=None,
                target: str | None = None) -> dict:
    """Read + parse + graph one scanner file. Sends nothing."""
    p = Path(path).expanduser()
    raw = p.read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError(f"{path} is {len(raw)} bytes — ingest cap is "
                         f"{MAX_BYTES} bytes; split the scanner output")
    text = raw.decode("utf-8", errors="replace")
    parsed = parse_ingest(text, fmt, filename=p.name)
    summary = ingest_parsed(parsed, graph_db=graph_db, target=target)
    summary["file"] = str(p)
    return summary


def render_ingest(summary: dict) -> str:
    lines = [
        f"Ingested {summary.get('file', 'scanner output')} "
        f"({summary['format']}) into the dual graph "
        f"({summary['graph_db']}):",
        f"  hosts {summary['hosts_written']} · open services "
        f"{summary['services_written']} · endpoints "
        f"{summary['endpoints_written']} · facts {summary['facts_written']}",
        f"  findings: {summary['leads']} lead(s) unverified · "
        f"{summary['hardening']} hardening · 0 confirmed "
        "(scanner output is never auto-confirmed)",
    ]
    if summary.get("skipped_out_of_scope"):
        lines.append(f"  skipped {summary['skipped_out_of_scope']} "
                     "out-of-scope record(s) — scope never widens")
    if summary.get("skipped_records"):
        lines.append(f"  skipped {summary['skipped_records']} "
                     "malformed/failed record(s) in the file")
    for f in (summary.get("findings_detail") or [])[:20]:
        lines.append(f"  🟡 LEAD (unverified) [{f['severity']}] {f['title']} "
                     f"— {f['endpoint']} [{f['stable_id']}]")
    lines.append("Next: hunt the target — ingested endpoints feed "
                 "enumeration/coverage, leads get verified or dropped.")
    return "\n".join(lines)
