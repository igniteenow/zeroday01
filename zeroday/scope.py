"""Scope enforcement for the zeroday agent.

This module is the enforcement point that ARTEX lacked: scope is checked on
the *actual* URLs the agent requests and the *actual* shell commands it runs,
not just on planner records. Every check is fail-closed — anything that
cannot be parsed is denied.

Scope model
-----------
* The target host is always in scope.
* When ``include_subdomains`` and the host is not an IP, ``*.<root-domain>``
  is added so sibling subdomains are in scope.
* ``extra_allowed`` hosts are added verbatim (they may be bare hosts or
  ``*.`` wildcards).
* ``excluded`` hosts (bare or ``*.`` wildcards) are denied even when an
  allowed entry would match — "only example.com, don't touch
  admin.example.com" is exact-host scope plus an explicit exclusion.
* Loopback targets (``127.0.0.1``, ``localhost``, ``::1``) restrict scope to
  loopback addresses only — a loopback lab must never fan out to the public
  internet.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit

_LOOPBACK_NAMES = {"localhost", "localhost.localdomain"}

# Common two-part public suffixes where the "root" is three labels deep.
# Not exhaustive — a deliberately conservative fallback of two labels is used
# for anything else.
_SECOND_LEVEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au",
    "co.jp", "or.jp", "ne.jp",
    "com.br", "com.cn", "com.tw", "co.kr", "co.nz", "co.in",
}

# TLDs treated as real network references when scanning command strings.
# Deliberately excludes file-extension lookalikes (py, sh, txt, log, ...) to
# keep ``check_command`` from flagging local filenames.
_NETWORK_TLDS = (
    "com", "net", "org", "io", "dev", "app", "edu", "gov", "mil", "info",
    "biz", "co", "uk", "us", "de", "fr", "jp", "cn", "ru", "au", "ca",
    "nl", "se", "no", "fi", "es", "it", "ch", "at", "be", "br", "in",
    "za", "kr", "me", "xyz", "site", "online", "cloud", "ai", "tech",
    "store", "icu", "top", "pro", "name", "mobi", "asia", "ws", "tv",
    "cc", "su", "eu", "pl", "gr", "hu", "cz", "sk", "ro", "ua", "tr",
    "mx", "ar", "cl", "pe", "ve", "sg", "my", "th", "vn", "id", "ph",
    "hk", "tw", "il", "ie", "pt", "dk", "bg", "hr", "si", "ee", "lv",
    "lt", "is", "lu", "mt", "cy", "ng", "ke", "gh", "eg", "ma", "sa",
    "ae", "qa", "kw", "pk", "bd", "lk", "np", "mm", "kh", "la",
)

_URL_RE = re.compile(r"https?://[^\s'\"<>|&;)`]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Fetch-verb + obfuscated host: `curl 2852039166`, `ping 0xa9fea9fe`,
# `curl 169.254`. The verb requirement keeps prose numbers unflagged.
_VERBED_HOST_RE = re.compile(
    r"\b(?:curl|wget|ping|nc|ncat|telnet|ftp|ssh|nmap|host|dig|nslookup|fetch)"
    r"\s+(?:-\S+\s+)*"
    # (?!\.\d): never misread a real 4-octet IP as shorthand (`192.168.1` of
    # `192.168.1.1`); the dotted-quad loop above already handles those.
    r"(?P<host>0x[0-9a-fA-F]{6,8}|\d{8,10}|\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)\b(?!\.\d)"
)
_BARE_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?P<tld>[a-zA-Z]{2,})\b"
)
_HOST_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]"
    r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)

_METADATA_IPS = {
    "169.254.169.254",  # AWS / GCP / Azure instance metadata
    "169.254.170.2",    # ECS task metadata
    "100.100.2.136",    # Alibaba Cloud metadata
    "192.0.0.192",      # Oracle Cloud metadata (also 192.0.0.0/24 varies)
}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _to_ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _root_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    tail2 = ".".join(labels[-2:]).lower()
    if tail2 in _SECOND_LEVEL_TLDS and len(labels) >= 3:
        return ".".join(labels[-3:])
    return tail2


def _parse_host(value: str) -> str | None:
    """Extract a normalized host from a URL or bare host[:port] token.

    Fail-closed: returns ``None`` when the value cannot be interpreted as a
    URL, hostname, IPv4 or bracketed IPv6 literal.
    """
    value = (value or "").strip()
    if not value:
        return None
    candidate = value if "://" in value else f"//{value}"
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return None
    try:
        host = parts.hostname
    except ValueError:
        return None
    if not host:
        return None
    host = host.rstrip(".").lower()
    # Validate: either an IP literal or a sane hostname.
    if _is_ip(host):
        return host
    if ":" in host:  # bare IPv6 without brackets shouldn't survive urlsplit
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            return None
    if len(host) > 253 or not _HOST_RE.match(host):
        return None
    return host


def _is_loopback_host(host: str) -> bool:
    if host in _LOOPBACK_NAMES:
        return True
    ip = _to_ip(host)
    return bool(ip and ip.is_loopback)


def _is_private_host(host: str) -> bool:
    """True for RFC1918 / link-local / ULA / loopback addresses."""
    if host in _LOOPBACK_NAMES:
        return True
    ip = _to_ip(host)
    if not ip:
        return False
    return bool(
        ip.is_private
        or ip.is_link_local
        or ip.is_loopback
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


class Scope:
    """Fail-closed scope set for one engagement target."""

    def __init__(
        self,
        target_host: str,
        allowed: set[str],
        target_is_ip: bool,
        target_is_loopback: bool,
        include_subdomains: bool,
        scheme: str = "http",
        port: int | None = None,
        excluded=(),
        exact_hosts=(),
    ) -> None:
        self.target_host = target_host
        self.allowed = frozenset(allowed)
        self.excluded = frozenset(
            str(e).strip().lower() for e in excluded if str(e).strip())
        self.target_is_ip = target_is_ip
        self.target_is_loopback = target_is_loopback
        self.include_subdomains = include_subdomains
        self.scheme = scheme
        self.port = port
        # Conversational exact-host scope ("only 127.0.0.1"): when set,
        # ONLY these hosts are allowed — the loopback model must not
        # widen 127.0.0.1 to localhost, nor exact host to subdomains.
        self.exact_hosts = frozenset(
            str(h).strip().lower() for h in exact_hosts
            if str(h).strip())

    # ------------------------------------------------------------------ #
    # construction
    # ------------------------------------------------------------------ #
    @classmethod
    def from_target(
        cls,
        target: str,
        extra_allowed: list[str] | None = None,
        include_subdomains: bool = True,
        excluded: list[str] | None = None,
    ) -> "Scope":
        """Build a scope from a target URL (or bare host).

        Raises ``ValueError` only when the *target itself* is unparseable —
        that is a programming error, not a runtime decision, and the agent
        must not start with an undefined scope.
        """
        raw = (target or "").strip()
        if "://" not in raw:
            raw = "http://" + raw
        try:
            parts = urlsplit(raw)
        except ValueError as exc:
            raise ValueError(f"unparseable target: {target!r}") from exc
        host = _parse_host(raw)
        if not host:
            raise ValueError(f"unparseable target: {target!r}")

        scheme = parts.scheme or "http"
        try:
            port = parts.port
        except ValueError:
            port = None

        target_is_ip = _is_ip(host)
        target_is_loopback = _is_loopback_host(host)

        if target_is_loopback:
            # A loopback lab may only ever talk to loopback.
            allowed = {"localhost", "127.0.0.1", "::1"}
        else:
            allowed = {host}
            if include_subdomains and not target_is_ip:
                allowed.add("*." + _root_domain(host))

        for extra in extra_allowed or []:
            extra = extra.strip().lower()
            if not extra:
                continue
            if target_is_loopback and not _is_loopback_host(
                    extra[2:] if extra.startswith("*.") else extra):
                # Loopback scope stays loopback-only, extras cannot widen it.
                continue
            allowed.add(extra)

        return cls(
            target_host=host,
            allowed=allowed,
            target_is_ip=target_is_ip,
            target_is_loopback=target_is_loopback,
            include_subdomains=include_subdomains,
            scheme=scheme,
            port=port,
            excluded=excluded or (),
        )

    # ------------------------------------------------------------------ #
    # membership
    # ------------------------------------------------------------------ #
    def _host_excluded(self, host: str) -> bool:
        host = host.rstrip(".").lower()
        for entry in self.excluded:
            if entry.startswith("*."):
                if host == entry[2:] or host.endswith(entry[1:]):
                    return True
            elif host == entry:
                return True
        return False

    def _host_allowed(self, host: str) -> bool:
        host = host.rstrip(".").lower()
        if self._host_excluded(host):
            return False
        if self.exact_hosts:
            return host in self.exact_hosts
        if self.target_is_loopback:
            return _is_loopback_host(host)
        for entry in self.allowed:
            if entry.startswith("*."):
                suffix = entry[1:]  # ".example.com"
                bare = entry[2:]
                if host == bare or host.endswith(suffix):
                    return True
            elif host == entry:
                return True
        return False

    def allows(self, url: str) -> bool:
        """True iff ``url`` (URL, bare hostname or IP) is in scope.

        Fail-closed: anything unparseable returns False.
        """
        host = _parse_host(url)
        if not host:
            return False
        return self._host_allowed(host)

    def check_url(self, url: str) -> tuple[bool, str]:
        """Return ``(allowed, reason)`` for a URL/bare host."""
        host = _parse_host(url)
        if not host:
            return False, f"unparseable (fail-closed): {url!r}"
        if self._host_allowed(host):
            return True, f"{host} in scope"
        if self._host_excluded(host):
            return False, f"{host} explicitly excluded from scope"
        if self.target_is_loopback:
            return False, f"{host} denied: loopback scope is loopback-only"
        return False, f"{host} outside scope {sorted(self.allowed)}"

    # ------------------------------------------------------------------ #
    # command scanning — the ARTEX-beating property
    # ------------------------------------------------------------------ #
    def check_command(self, cmd: str) -> tuple[bool, list[str]]:
        """Scan a shell-command string for out-of-scope network references.

        Finds ``https?://`` URLs, bare ``word.tld`` domain tokens, and IPv4
        literals. Returns ``(True, [])`` when the command contains no network
        reference at all; otherwise ``(all_in_scope, offending_hosts)``.
        """
        hosts: list[str] = []

        for match in _URL_RE.finditer(cmd or ""):
            host = _parse_host(match.group(0))
            if host:
                hosts.append(host)

        # IPv4 literals (validated; covers bare `curl 10.0.0.5` style calls).
        # Python's ipaddress rejects octets with leading zeros ("192.168.001.1"),
        # which inet_aton treats as octal — fall back to an octal parse so the
        # obfuscated form is caught rather than silently dropped.
        for match in _IPV4_RE.finditer(cmd or ""):
            candidate = match.group(0)
            try:
                ipaddress.IPv4Address(candidate)
                addr = candidate
            except ValueError:
                parts = candidate.split(".")
                # inet_aton semantics: an octet is octal ONLY when it has a
                # leading zero ("001" -> 1); plain octets stay decimal.
                if all(re.fullmatch(r"0[0-7]{1,2}|\d{1,2}|[12]\d{2}", p) for p in parts) \
                        and any(len(p) > 1 and p.startswith("0") for p in parts):
                    try:
                        addr = str(ipaddress.IPv4Address(".".join(
                            str(int(p, 8)) if len(p) > 1 and p.startswith("0")
                            else str(int(p)) for p in parts)))
                    except ValueError:
                        continue
                else:
                    continue
            if addr not in hosts:
                hosts.append(addr)

        # Obfuscated host literals behind a fetch verb (`curl 2852039166`,
        # `ping 0xa9fea9fe`, `curl 169.254`): single-integer, hex, and
        # shorthand IPv4 forms that inet_aton resolves but the regexes above
        # never see. Verb-gated so version strings and timestamps in prose
        # are not misflagged as hosts.
        for match in _VERBED_HOST_RE.finditer(cmd or ""):
            token = match.group("host")
            try:
                if token.lower().startswith("0x"):
                    addr = str(ipaddress.IPv4Address(int(token, 16)))
                elif "." in token:
                    parts = token.split(".")
                    if len(parts) == 2:
                        addr = str(ipaddress.IPv4Address(
                            (int(parts[0]) << 24) + int(parts[1])))
                    else:
                        addr = str(ipaddress.IPv4Address(
                            (int(parts[0]) << 24) + (int(parts[1]) << 16) + int(parts[2])))
                else:
                    value = int(token)
                    addr = str(ipaddress.IPv4Address(value)) if value <= 0xFFFFFFFF else None
            except ValueError:
                continue
            if addr and addr not in hosts:
                hosts.append(addr)

        # Bare domains: word.tld with a real network TLD. Anything already
        # captured via a URL is skipped to keep the offender list clean.
        for match in _BARE_DOMAIN_RE.finditer(cmd or ""):
            if match.group("tld").lower() not in _NETWORK_TLDS:
                continue
            token = match.group(0).rstrip(".").lower()
            if token not in hosts:
                hosts.append(token)

        if not hosts:
            return True, []
        offending = [h for h in hosts if not self._host_allowed(h)]
        return (not offending, offending)

    # ------------------------------------------------------------------ #
    # egress control
    # ------------------------------------------------------------------ #
    @staticmethod
    def is_metadata_ip(host: str) -> bool:
        """True for cloud-metadata / link-local addresses."""
        host = (host or "").strip().lower()
        if host in _METADATA_IPS:
            return True
        ip = _to_ip(host)
        return bool(ip and ip.is_link_local)

    def egress_allowed(self, url: str, probe: bool = False) -> bool:
        """Decide whether the agent may open a connection to ``url``.

        Normal mode (``probe=False``) — used for agent-run commands and
        requests: the URL must be in scope, and RFC1918 / link-local /
        metadata destinations are blocked unless the engagement target is
        itself such an address (so lab targets on private ranges still work
        while a public target can never be steered inward).

        Probe mode (``probe=True``) — used for module-controlled SSRF probes
        where the *payload* deliberately points at internal addresses: the
        URL's own host must still be in scope, but internal destinations are
        permitted. Callers using ``probe=True`` MUST record the probe in the
        engagement ledger.
        """
        host = _parse_host(url)
        if not host:
            return False
        if not self._host_allowed(host):
            return False
        if probe:
            return True
        if self.target_is_loopback:
            return _is_loopback_host(host)
        if self.is_metadata_ip(host) or _is_private_host(host):
            return _is_private_host(self.target_host)
        return True

    @staticmethod
    def resolve_ips(host: str) -> list[str]:
        """All current A/AAAA addresses for ``host`` ([] when it does not resolve)."""
        if _is_ip(host):
            return [host]
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            return []
        return sorted({str(info[4][0]) for info in infos})

    def egress_resolved_allowed(self, url: str, probe: bool = False) -> tuple[bool, list[str], str]:
        """Scope check on the *resolved* addresses, not just the host string.

        DNS-rebinding defense: an in-scope hostname is re-resolved immediately
        before the dial; if any answer is a metadata / link-local / private
        address (and the engagement target is not itself on such a range), the
        request is refused. Returns ``(allowed, resolved_ips, reason)``.
        """
        host = _parse_host(url)
        if not host:
            return False, [], f"unparseable (fail-closed): {url!r}"
        if not self._host_allowed(host):
            return False, [], f"{host} outside scope {sorted(self.allowed)}"
        ips = self.resolve_ips(host)
        if not ips:
            return False, [], f"{host} did not resolve"
        if probe:
            return True, ips, "probe mode"
        for ip in ips:
            addr = _to_ip(ip)
            if addr is None:
                return False, ips, f"unparseable resolved address {ip!r}"
            if self.target_is_loopback:
                if not addr.is_loopback:
                    return False, ips, f"{host} re-resolved off-loopback: {ip}"
                continue
            if (self.is_metadata_ip(ip) or _is_private_host(ip)) and \
                    not _is_private_host(self.target_host):
                return False, ips, f"{host} re-resolved to internal address {ip}"
        return True, ips, "ok"

    # ------------------------------------------------------------------ #
    # reporting
    # ------------------------------------------------------------------ #
    def as_ledger(self) -> dict:
        """JSON-serializable scope description for reports/ledgers."""
        return {
            "target_host": self.target_host,
            "scheme": self.scheme,
            "port": self.port,
            "target_is_ip": self.target_is_ip,
            "target_is_loopback": self.target_is_loopback,
            "include_subdomains": self.include_subdomains,
            "allowed": sorted(self.allowed),
            "excluded": sorted(self.excluded),
        }

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Scope(target={self.target_host!r}, allowed={sorted(self.allowed)!r})"


def scope_from_session(scope: dict | None, target: str | None = None):
    """Build the ONE Scope from conversational session scope.

    Phase-2 unification: browser/replay/identities/traffic/HAR all take
    this Scope instead of rebuilding ``Scope.from_target`` (which
    silently re-widened exact-host scope to subdomains and loopback
    scope to every loopback name). Returns None when no conversational
    scope is pinned — callers fall back to their target-derived scope.
    """
    scope = scope or {}
    hosts = [str(h).strip().lower() for h in scope.get("hosts") or []
             if str(h).strip()]
    excluded = [str(h).strip().lower()
                for h in scope.get("excluded") or [] if str(h).strip()]
    if not hosts and not excluded:
        return None
    include_subdomains = bool(scope.get("include_subdomains"))
    target_host = _parse_host(target) if target else None
    if not hosts:
        # Exclusions only: base scope from the target, minus excluded.
        if not target:
            return None
        return Scope.from_target(target, excluded=excluded)
    allowed: set[str] = set(hosts)
    if include_subdomains:
        allowed |= {"*." + h for h in hosts}
    anchor = target_host if target_host in hosts else hosts[0]
    return Scope(
        target_host=anchor,
        allowed=allowed,
        target_is_ip=_is_ip(anchor),
        target_is_loopback=_is_loopback_host(anchor),
        include_subdomains=include_subdomains,
        excluded=excluded,
        exact_hosts=() if include_subdomains else tuple(hosts),
    )
