"""30-years playbook layer (human-pentester phase 2).

A senior pentester does not run a scanner checklist in module order;
they look at what recon proved exists, form ranked hypotheses ("JWT in
a cookie + /api/users/{id} → test alg confusion, then BOLA with the
forged identity"), chain tiny bugs into impact ("open redirect alone
is low; open redirect + OAuth code flow is account takeover"), and
say UNKNOWN where nothing was tested — never "safe".

This module is that layer, deterministic and auditable:

* ``METHODOLOGY`` — checklists per surface (auth/session, API/REST,
  GraphQL, upload, SSRF, XSS, SQLi, IDOR/BOLA, cloud, JWT, OAuth,
  websocket, business logic, race, cache, deserialization).
* ``hypotheses(observations)`` — ranked, evidence-grounded hypotheses
  with the next concrete test and the modules that run it. Wired into
  the hunt decision phase (module ordering) and chat ("what would you
  check next", "plan of attack for X").
* ``capability_ledger`` / ``chain_paths`` — tiny-vuln chaining: what
  each finding/lead GRANTS, and low+low paths to real impact. A chain
  is only as confirmed as its weakest parent.
* ``unknown_notes`` — negative-result reasoning: untested surface is
  UNKNOWN in reports/status, never a clean bill.
* Lessons — persisted per target/tech in the knowledge store and
  recalled at hunt/task start ("last time on this tech…").
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

__all__ = [
    "METHODOLOGY", "hypotheses", "order_modules", "capability_ledger",
    "chain_paths", "impact_rank", "unknown_notes", "plan_of_attack",
    "record_lesson", "recall_lessons", "lessons_text",
]

# surface -> (checklist, modules that execute it, impact 1-5)
METHODOLOGY: dict[str, dict] = {
    "auth/session": {
        "impact": 5,
        "modules": ["broken_authentication", "session_security",
                    "default_credentials", "password_reset",
                    "cookie_flags", "csrf"],
        "checks": [
            "login throttling / credential stuffing resistance",
            "password reset token entropy, expiry, host-header poisoning",
            "session fixation, rotation on login/privilege change",
            "cookie flags (HttpOnly/Secure/SameSite) + scope/domain",
            "logout invalidation server-side; concurrent sessions",
            "MFA enrollment/skip paths; remember-me token strength",
            "username enumeration via timing/message differences",
        ]},
    "api/rest": {
        "impact": 4,
        "modules": ["idor", "idor_auth", "mass_assignment",
                    "http_methods", "cors", "api_xss"],
        "checks": [
            "object-level authz on every id-bearing route (BOLA)",
            "function-level authz: admin routes as low-priv user",
            "mass assignment of role/is_admin/owner fields",
            "verb tampering (GET-only checks bypassed by PUT/PATCH)",
            "version skew: /v1 routes missing /v2 fixes",
            "rate limits + pagination caps on list/export routes",
            "error verbosity leaking stack/SQL/paths",
        ]},
    "graphql": {
        "impact": 4,
        "modules": ["graphql"],
        "checks": [
            "introspection enabled in production",
            "field-level authz (query user(id) as another user)",
            "batching/aliasing to bypass rate limits",
            "nested query depth/complexity DoS bounds",
            "mutations without CSRF/auth checks",
        ]},
    "upload": {
        "impact": 5,
        "modules": ["file_upload_rce", "upload_abuse", "xxe_upload",
                    "zip_slip"],
        "checks": [
            "extension/content-type bypass (double ext, null byte, case)",
            "stored file reachable + executed by the server",
            "path traversal in filename; overwrite of existing files",
            "SVG/HTML upload → stored XSS; XXE in docx/xlsx/svg",
            "zip slip on archive extraction",
            "size/type limits and AV/processing pipeline abuse",
        ]},
    "ssrf": {
        "impact": 5,
        "modules": ["ssrf", "cloud_admin_jwt"],
        "checks": [
            "URL-accepting params reaching internal services",
            "cloud metadata (169.254.169.254) via redirect/DNS rebinding",
            "allowlist bypass: 0x7f.0.0.1, [::1], @-confusion, redirects",
            "blind SSRF via OAST callback (token-matched only)",
            "PDF/image/import fetchers as SSRF carriers",
        ]},
    "xss": {
        "impact": 4,
        "modules": ["reflected_xss", "stored_xss", "dom_xss",
                    "header_xss", "api_xss"],
        "checks": [
            "reflected params with context-aware encoding checks",
            "stored fields rendered to other users/admins",
            "DOM sinks (innerHTML, document.write) from location/hash",
            "CSP strength; cookie HttpOnly decides session-theft impact",
            "file/name/header reflection (Content-Disposition, Referer)",
        ]},
    "sqli": {
        "impact": 5,
        "modules": ["sqli", "blind_sqli", "json_sqli",
                    "nosql_injection", "nosql_body"],
        "checks": [
            "error/boolean/time differentials with negative controls",
            "auth-bypass shape on login queries",
            "second-order: stored value later used in a query",
            "JSON body / NoSQL operator injection ($gt, $where)",
            "sort/order/filter params (often unparameterized)",
        ]},
    "idor/bola": {
        "impact": 4,
        "modules": ["idor", "idor_auth", "data_export_theft"],
        "checks": [
            "swap ids across identities; diff private fields",
            "UUID predictability / sequential ids in exports",
            "nested routes: /users/{a}/orders/{b} cross-owner",
            "bulk/export endpoints ignoring per-object authz",
        ]},
    "cloud metadata/storage": {
        "impact": 5,
        "modules": ["ssrf", "sensitive_data", "obscure_files"],
        "checks": [
            "metadata endpoint reachability from app context",
            "public buckets/containers; listing + write tests",
            "signed URL expiry/scope; presigned upload abuse",
            "exposed .env/config/backup in web root or buckets",
        ]},
    "jwt": {
        "impact": 5,
        "modules": ["jwt", "cloud_admin_jwt", "weak_crypto_informer"],
        "checks": [
            "alg=none / alg confusion (RS256→HS256 with public key)",
            "weak HMAC secret (dictionary) + kid injection",
            "exp/nbf not enforced; role claim tampering",
            "token in URL/localStorage; no revocation on logout",
        ]},
    "oauth": {
        "impact": 5,
        "modules": ["open_redirect", "redirect_allowlist",
                    "oauth_derived_password", "csrf"],
        "checks": [
            "redirect_uri allowlist strictness (prefix/subdomain tricks)",
            "state parameter presence + validation (login CSRF)",
            "code reuse / PKCE absence on public clients",
            "scope escalation; token leakage via Referer/open redirect",
        ]},
    "websocket": {
        "impact": 3,
        "modules": ["websocket"],
        "checks": [
            "origin check on upgrade (CSWSH)",
            "auth on connect vs per-message authorization",
            "message-level IDOR/injection over the socket",
        ]},
    "business logic": {
        "impact": 4,
        "modules": ["business_logic", "logic_flaws",
                    "coupon_minting", "registration_abuse"],
        "checks": [
            "price/quantity/discount trusted from the client",
            "workflow step skipping (pay → confirm without paying)",
            "coupon/referral/credit minting and reuse",
            "negative amounts, currency/rounding abuse",
        ]},
    "race": {
        "impact": 4,
        "modules": ["race_condition"],
        "checks": [
            "parallel redeem/transfer/withdraw (TOCTOU)",
            "limit checks raced: invites, votes, one-time tokens",
            "registration uniqueness race → account confusion",
        ]},
    "cache": {
        "impact": 3,
        "modules": ["cache_poisoning", "host_header"],
        "checks": [
            "unkeyed headers (X-Forwarded-Host) reflected + cached",
            "cache deception: /account.css serving private page",
            "CDN caching authenticated responses",
        ]},
    "deserialization": {
        "impact": 5,
        "modules": ["deserialization", "yaml_bomb"],
        "checks": [
            "Java/PHP/Python serialized blobs in cookies/params",
            "ViewState MAC validation; pickle/yaml unsafe load",
            "gadget availability → RCE proof with marker only",
        ]},
}


def _text_of(observations: dict) -> str:
    parts: list[str] = []
    for key in ("tech", "waf", "endpoints", "js_endpoints", "urls",
                "subdomains", "live_hosts", "cookie_names"):
        parts += [str(v) for v in observations.get(key) or []]
    for row in observations.get("surface") or []:
        if isinstance(row, dict):
            parts.append(str(row.get("path") or ""))
            parts += [f"?{p}=" for p in row.get("params") or []]
    for path, names in (observations.get("params") or {}).items():
        parts.append(str(path))
        parts += [f"?{n}=" for n in names or []]
    for f in observations.get("findings") or []:
        if isinstance(f, dict):
            parts.append(str(f.get("title") or ""))
            parts.append(str(f.get("endpoint") or ""))
        else:
            parts.append(str(getattr(f, "title", "")))
            parts.append(str(getattr(f, "endpoint", "")))
    headers = observations.get("headers") or {}
    parts += [f"{k}: {v}" for k, v in headers.items()]
    return " ".join(parts).lower()


# (surface, trigger regex, evidence label, next test, base priority)
_RULES = [
    ("jwt", r"\bjwt\b|bearer|authorization|eyj[a-z0-9_-]{8,}",
     "JWT/bearer auth observed",
     "alg=none + RS256→HS256 confusion + weak-secret dictionary; "
     "tamper role claim and replay", 90),
    ("oauth", r"oauth|/authorize|redirect_uri|client_id|sso|saml|oidc",
     "OAuth/SSO flow observed",
     "redirect_uri allowlist tricks + missing state (login CSRF); "
     "code reuse without PKCE", 88),
    ("graphql", r"graphql|graphiql",
     "GraphQL endpoint observed",
     "introspection query; field-level BOLA user(id) cross-identity; "
     "batching rate-limit bypass", 85),
    ("idor/bola", r"/\d+(?:/|$)|[?&]id=|/users?/|/orders?/|/accounts?/",
     "id-bearing resource routes observed",
     "identity-diff: replay as anon/userA/userB/admin, confirm only "
     "on cross-identity private-data exposure", 86),
    ("upload", r"upload|multipart|/files?/|avatar|attachment|import",
     "upload/import surface observed",
     "extension bypass + stored-file reachability/execution; SVG "
     "stored-XSS; filename traversal", 87),
    ("ssrf", r"[?&](url|uri|src|image|callback|webhook|fetch|proxy|"
             r"endpoint|target|dest|redirect)=",
     "URL-accepting parameter observed",
     "internal/metadata fetch with OAST token callback; redirect "
     "and DNS-rebinding allowlist bypasses", 89),
    ("cloud metadata/storage",
     r"169\.254|s3\.amazonaws|storage\.googleapis|blob\.core|bucket|"
     r"\.env|backup|\.git",
     "cloud/storage or exposed-file signal",
     "metadata reachability from app context; public bucket "
     "list/write; .env/.git content proof (marker only)", 84),
    ("sqli", r"login|search|filter|sort|order|query|[?&]q=",
     "query/search/login inputs observed",
     "boolean+time differentials vs negative control; sort/order "
     "params; JSON/NoSQL operator shapes", 83),
    ("xss", r"comment|message|profile|name=|search|[?&]q=|callback=",
     "reflectable/storable input observed",
     "context-aware reflected + stored probes; DOM sink trace; "
     "check cookie HttpOnly for session impact", 80),
    ("auth/session", r"login|signin|register|signup|password|session|"
                     r"reset|mfa|otp",
     "auth surface observed",
     "reset-token entropy/host poisoning; session rotation; "
     "throttling; cookie flags", 82),
    ("api/rest", r"/api/|/rest/|/v[12]/|swagger|openapi",
     "REST API surface observed",
     "BOLA + mass assignment + verb tampering + version skew "
     "(/v1 missing /v2 fixes)", 81),
    ("websocket", r"websocket|/ws\b|socket\.io|wss://",
     "websocket surface observed",
     "origin check (CSWSH); per-message authz; socket IDOR", 70),
    ("business logic", r"coupon|discount|price|checkout|cart|order|"
                       r"transfer|balance|credit|redeem",
     "money/coupon workflow observed",
     "client-trusted price/quantity; step skipping; coupon reuse", 78),
    ("race", r"coupon|redeem|transfer|withdraw|vote|claim|invite|"
             r"one-time|otp",
     "one-time/limited action observed",
     "parallel-request TOCTOU on redeem/transfer/limit checks", 76),
    ("cache", r"cloudflare|akamai|fastly|varnish|cdn|x-cache|age:",
     "CDN/cache layer observed",
     "unkeyed-header poisoning + cache deception on private pages", 68),
    ("deserialization",
     r"java|spring|tomcat|asp\.net|viewstate|php|pickle|yaml|"
     r"serialized|remember-me",
     "serialization-prone stack observed",
     "serialized blob in cookie/param; ViewState MAC; unsafe "
     "yaml/pickle load with marker gadget", 79),
]


def hypotheses(observations: dict | None = None, *,
               limit: int = 12) -> list[dict]:
    """Ranked hypotheses from observations. Each: surface, title,
    evidence (what triggered it), next_test, modules, priority,
    impact. No observations → the methodology baseline order, labelled
    as such (a plan, not evidence)."""
    obs = observations or {}
    haystack = _text_of(obs)
    tech = " ".join(str(t) for t in obs.get("tech") or []).lower()
    out: list[dict] = []
    seen: set[str] = set()
    for surface, pattern, evidence, next_test, priority in _RULES:
        if surface in seen:
            continue
        if re.search(pattern, haystack):
            seen.add(surface)
            meta = METHODOLOGY[surface]
            out.append({
                "surface": surface,
                "title": f"{surface}: {evidence}",
                "evidence": evidence,
                "next_test": next_test,
                "modules": list(meta["modules"]),
                "checks": list(meta["checks"]),
                "priority": priority,
                "impact": meta["impact"],
                "source": "observation",
            })
    # Tech-specific senior instincts.
    tech_rules = [
        (r"wordpress", "sqli", "WordPress fingerprint",
         "plugin/theme vuln surface + wp-json user enumeration + "
         "xmlrpc abuse", 77),
        (r"django|jinja|flask", "xss", "Python template stack",
         "SSTI probe {{7*7}} with computed canary; debug-mode leaks", 79),
        (r"laravel|php", "deserialization", "PHP/Laravel fingerprint",
         "LFI wrappers, unserialize cookies, .env exposure", 78),
        (r"node|express|next\.js|react|angular|vue", "api/rest",
         "JS SPA + API fingerprint",
         "JS bundle endpoint mining, prototype pollution, JWT in "
         "localStorage", 80),
        (r"spring|java|tomcat", "deserialization",
         "Java/Spring fingerprint",
         "actuator endpoints, SpEL/SSTI, Java deserialization", 80),
    ]
    for pattern, surface, evidence, next_test, priority in tech_rules:
        if re.search(pattern, tech) and surface not in seen:
            seen.add(surface)
            meta = METHODOLOGY[surface]
            out.append({
                "surface": surface, "title": f"{surface}: {evidence}",
                "evidence": evidence, "next_test": next_test,
                "modules": list(meta["modules"]),
                "checks": list(meta["checks"]),
                "priority": priority, "impact": meta["impact"],
                "source": "tech",
            })
    if not out:
        for surface in ("auth/session", "api/rest", "idor/bola",
                        "xss", "sqli", "ssrf"):
            meta = METHODOLOGY[surface]
            out.append({
                "surface": surface,
                "title": f"{surface}: baseline (no observation yet)",
                "evidence": "no recon observation yet — recon first",
                "next_test": meta["checks"][0],
                "modules": list(meta["modules"]),
                "checks": list(meta["checks"]),
                "priority": 50, "impact": meta["impact"],
                "source": "baseline",
            })
    out.sort(key=lambda h: (-h["priority"], -h["impact"], h["surface"]))
    return out[:limit]


def order_modules(modules: list[str], hyps: list[dict]) -> list[str]:
    """Reorder a module plan by playbook hypothesis priority.
    Hypothesized modules first (highest priority surface first),
    everything else keeps its relative order — learning/playbook
    reorders the hunt, never amputates coverage."""
    rank: dict[str, int] = {}
    for h in hyps or []:
        for module in h.get("modules") or []:
            rank[module] = max(rank.get(module, 0), h.get("priority", 0))
    indexed = list(enumerate(modules or []))
    indexed.sort(key=lambda pair: (-rank.get(pair[1], 0), pair[0]))
    return [m for _i, m in indexed]


def impact_rank(findings) -> list[dict]:
    """Findings ranked by demonstrated impact: confirmed first, then
    severity, then chain potential. Leads never outrank proof."""
    sev = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    rows = []
    for f in findings or []:
        if isinstance(f, dict):
            title, severity = f.get("title", "?"), f.get("severity", "info")
            confidence = f.get("confidence", "suspected")
            endpoint = f.get("endpoint", "")
        else:
            title = getattr(f, "title", "?")
            severity = getattr(f, "severity", "info")
            confidence = getattr(f, "confidence", "suspected")
            endpoint = getattr(f, "endpoint", "")
        score = sev.get(str(severity).lower(), 1) * (
            3 if confidence == "confirmed" else 1)
        rows.append({"title": title, "severity": severity,
                     "confidence": confidence, "endpoint": endpoint,
                     "score": score})
    return sorted(rows, key=lambda r: -r["score"])


# --------------------------------------------------------------------------- #
# Tiny-vuln chaining: capability ledger
# --------------------------------------------------------------------------- #

# finding-title pattern -> capability it grants
_CAPABILITIES = [
    (r"open redirect", "redirect victim browser to attacker URL"),
    (r"reflected xss|stored xss|dom xss|\bxss\b",
     "execute JS in victim origin"),
    (r"cookie.*(httponly|flag)|missing httponly",
     "session cookie readable by JS"),
    (r"csrf", "forge state-changing requests as victim"),
    (r"\bssrf\b", "server-side fetch to internal addresses"),
    (r"idor|bola|broken access|authz", "read other users' objects"),
    (r"sql injection|sqli", "database read/write via injection"),
    (r"information disclosure|info disclosure|verbose error|"
     r"stack trace|version disclosure",
     "internal detail (versions/paths/schema)"),
    (r"\.env|config.*expos|credential.*expos|secret.*expos|api key",
     "leaked secret/credential material"),
    (r"jwt", "forge or tamper auth tokens"),
    (r"upload", "store attacker-controlled file on server"),
    (r"path traversal|lfi|file read", "read arbitrary server files"),
    (r"cors", "cross-origin read of authenticated responses"),
    (r"subdomain takeover", "control a trusted subdomain"),
    (r"cache poison", "serve attacker content to other users"),
    (r"host header", "poison generated links/cache via Host"),
    (r"password reset", "reset-flow token/link manipulation"),
    (r"graphql.*introspection|introspection",
     "full API schema knowledge"),
    (r"mass assignment", "set privileged fields on own object"),
    (r"race", "exceed one-time/limit checks"),
    (r"business logic|coupon|price", "manipulate price/credit"),
]

# (capability A pattern, capability B pattern, combined impact, path)
_CHAIN_RULES = [
    ("execute JS", "session cookie readable",
     "session theft → account takeover",
     "XSS reads the non-HttpOnly session cookie and exfiltrates it"),
    ("redirect victim", "forge or tamper|reset-flow",
     "OAuth/reset code interception → account takeover",
     "open redirect in the auth flow leaks code/token to attacker"),
    ("server-side fetch", "internal detail|leaked secret",
     "cloud metadata credential theft",
     "SSRF reaches metadata service; disclosed detail targets it"),
    ("read other users", "execute JS|forge state-changing",
     "mass account compromise",
     "IDOR enumerates victims; XSS/CSRF acts as each of them"),
    ("store attacker-controlled file", "execute JS",
     "stored XSS / webshell foothold",
     "uploaded HTML/SVG executes in origin (or as code)"),
    ("read arbitrary server files", "leaked secret|database",
     "credential + data compromise",
     "file read pulls config/keys, unlocking DB/cloud"),
    ("control a trusted subdomain", "session cookie|redirect victim",
     "cookie tossing / trusted phishing → takeover",
     "takeover subdomain sets/reads parent-domain cookies"),
    ("cross-origin read", "read other users",
     "authenticated data exfiltration at scale",
     "CORS reflection reads victim API responses cross-origin"),
    ("set privileged fields", "read other users",
     "privilege escalation to admin",
     "mass-assign role=admin, then admin object access"),
    ("poison generated links", "reset-flow",
     "password-reset link poisoning → takeover",
     "Host-header poisoned reset email points to attacker"),
    ("full API schema", "read other users|set privileged",
     "targeted BOLA/mass-assignment at scale",
     "introspection maps every field worth attacking"),
    ("manipulate price", "exceed one-time",
     "financial loss multiplication",
     "price manipulation raced past limit checks"),
]


def capability_ledger(findings) -> list[dict]:
    """What each finding/lead grants, with its confidence. The ledger
    is the chaining substrate: capabilities, not severities."""
    rows: list[dict] = []
    for f in findings or []:
        if isinstance(f, dict):
            title = str(f.get("title") or "")
            confidence = f.get("confidence") or "suspected"
            severity = f.get("severity") or "info"
        else:
            title = str(getattr(f, "title", ""))
            confidence = getattr(f, "confidence", "suspected")
            severity = getattr(f, "severity", "info")
        for pattern, capability in _CAPABILITIES:
            if re.search(pattern, title, re.IGNORECASE):
                rows.append({"finding": title, "severity": severity,
                             "confidence": confidence,
                             "capability": capability})
                break
    return rows


def chain_paths(findings) -> list[dict]:
    """Low+low paths: pairs of capabilities whose combination is
    high impact. Status is 'confirmed' only when BOTH parents are
    confirmed — one suspected link keeps the chain suspected."""
    ledger = capability_ledger(findings)
    paths: list[dict] = []
    for i, a in enumerate(ledger):
        for b in ledger[i + 1:]:
            for pat_a, pat_b, impact, path in _CHAIN_RULES:
                if (re.search(pat_a, a["capability"])
                        and re.search(pat_b, b["capability"])) or (
                        re.search(pat_b, a["capability"])
                        and re.search(pat_a, b["capability"])):
                    confirmed = a["confidence"] == "confirmed" and \
                        b["confidence"] == "confirmed"
                    paths.append({
                        "path": path, "impact": impact,
                        "parents": [a["finding"], b["finding"]],
                        "capabilities": [a["capability"],
                                         b["capability"]],
                        "status": "confirmed" if confirmed
                        else "suspected",
                    })
    # Dedupe identical paths.
    seen, unique = set(), []
    for p in paths:
        key = (p["path"], tuple(sorted(p["parents"])))
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def unknown_notes(observations: dict | None = None, *,
                  tested_surfaces=None) -> list[str]:
    """Negative-result reasoning: what was NOT established is UNKNOWN,
    never safe. Used in reports, status, and plan-of-attack answers."""
    obs = observations or {}
    notes: list[str] = []
    if not obs.get("tech"):
        notes.append("stack fingerprint UNKNOWN — no tech identified "
                     "yet (not proof of a clean/hardened stack)")
    if not (obs.get("endpoints") or obs.get("js_endpoints")):
        notes.append("endpoint surface UNKNOWN — enumeration/JS "
                     "extraction has not mapped it yet")
    if not obs.get("subdomains") and not obs.get("live_hosts"):
        notes.append("subdomain/live-host surface UNKNOWN — passive "
                     "discovery may miss hosts; absence is not proof")
    tested = set(tested_surfaces or [])
    hyps = hypotheses(obs, limit=20)
    untested = [h["surface"] for h in hyps
                if h["surface"] not in tested
                and h["source"] != "baseline"]
    if untested:
        notes.append("hypothesized but untested surfaces (UNKNOWN): "
                     + ", ".join(untested))
    findings = obs.get("findings") or []
    if findings and not any(
            (f.get("confidence") if isinstance(f, dict)
             else getattr(f, "confidence", "")) == "confirmed"
            for f in findings):
        notes.append("no confirmed findings yet — leads are unverified; "
                     "absence of proof is not proof of absence")
    return notes


# --------------------------------------------------------------------------- #
# Lessons: persist per target/tech, recall at hunt/task start
# --------------------------------------------------------------------------- #

def record_lesson(knowledge, *, target: str = "", tech=None,
                  surface: str = "", lesson: str = "",
                  outcome: str = "") -> bool:
    """Persist one lesson keyed by target host + stack signature."""
    if knowledge is None or not lesson:
        return False
    try:
        from .learning import stack_signature
        host = (urlsplit(target).hostname or target or "").lower() \
            if target else ""
        sig = stack_signature({"tech": list(tech or [])}, target)
        knowledge.record_lesson(host=host, stack_sig=sig,
                                surface=surface, lesson=lesson,
                                outcome=outcome)
        return True
    except Exception:
        return False


def recall_lessons(knowledge, *, target: str = "", tech=None,
                   limit: int = 5) -> list[dict]:
    """Lessons for this target host or this tech stack, newest first."""
    if knowledge is None:
        return []
    try:
        from .learning import stack_signature
        host = (urlsplit(target).hostname or target or "").lower() \
            if target else ""
        sig = stack_signature({"tech": list(tech or [])}, target)
        return knowledge.recall_lessons(host=host, stack_sig=sig,
                                        limit=limit)
    except Exception:
        return []


def lessons_text(lessons: list[dict]) -> str:
    if not lessons:
        return ""
    lines = ["**Lessons recalled** (last time on this target/tech):"]
    for row in lessons[:3]:
        where = row.get("host") or row.get("stack_sig") or "prior hunt"
        lines.append(f"- [{where}] {row.get('lesson', '')}"
                     + (f" ({row['outcome']})" if row.get("outcome")
                        else ""))
    return "\n".join(lines)


def plan_of_attack(observations: dict | None = None, *,
                   target: str = "", lessons: list[dict] | None = None,
                   limit: int = 8) -> dict:
    """'Plan of attack for X' / 'what would you check next': ranked
    hypotheses + chains + UNKNOWNs + recalled lessons, from
    observations — demonstrably the same ordering the hunt uses."""
    obs = observations or {}
    hyps = hypotheses(obs, limit=limit)
    chains = chain_paths(obs.get("findings") or [])
    unknowns = unknown_notes(obs)
    lines = [f"**Plan of attack{f' for {target}' if target else ''}** "
             f"(ranked by evidence × impact; confirmed means proof, "
             f"leads stay leads):"]
    if lessons:
        lines.append(lessons_text(lessons))
    for i, h in enumerate(hyps, 1):
        lines.append(
            f"{i}. **{h['surface']}** (priority {h['priority']}, "
            f"impact {h['impact']}/5) — {h['evidence']}.\n"
            f"   next test: {h['next_test']}\n"
            f"   modules: {', '.join(h['modules'])}")
    if chains:
        lines.append("**Tiny-vuln chains** (low+low → impact):")
        for c in chains[:6]:
            lines.append(f"- [{c['status']}] {c['path']} → "
                         f"**{c['impact']}** (parents: "
                         f"{' + '.join(c['parents'])})")
    if unknowns:
        lines.append("**UNKNOWN** (not tested ≠ safe):")
        lines += [f"- {n}" for n in unknowns]
    return {"hypotheses": hyps, "chains": chains, "unknowns": unknowns,
            "text": "\n".join(lines)}
