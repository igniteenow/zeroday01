"""Bug-class taxonomy — the 'cover ALL classes of bug' claim, made data.

A senior hacker never says "looks clean". They say what was tested, what was
not, and why. This module is the complete map of bug classes zeroday hunts,
each mapped to the attack modules that exercise it, and a coverage matrix
that turns the engagement's module ledger into a per-class verdict:

- ``tested`` — every module for the class ran.
- ``partial`` — some ran; the class is not fully covered.
- ``not_applicable`` — class disabled by operator flags (--no-browser, ...).
- ``untested`` — NOTHING for this class ran. Stated as **unknown**, never as
  safe. 'Never assume safe' means an untested class is a gap on the record,
  not a footnote.

Any registered module missing from the taxonomy lands in ``other`` so the
matrix is always complete — a module can never fall through the cracks
silently.
"""

from __future__ import annotations

from .attack import module_names

# class id -> (human label, [module names]). Modules not listed anywhere are
# swept into "other" by coverage_matrix() so the map can never silently miss
# a registered capability.
TAXONOMY: dict[str, tuple[str, list[str]]] = {
    "injection": ("Injection (SQL/NoSQL/Cmd/SSTI/XXE/LDAP/XPath/CRLF)", [
        "sqli", "blind_sqli", "json_sqli", "nosql_injection",
        "command_injection", "blind_command_injection", "ssti",
        "xxe", "ldap_injection", "xpath_injection", "crlf", "sjs_injection",
        "prototype_pollution", "xxe_upload", "nosql_body", "login_harvest",
        "data_export_injection", "ephemeral_accountant", "video_xss_subtitle",
        "ssti_auth",
    ]),
    "xss": ("Cross-Site Scripting (reflected/DOM/client)", [
        "reflected_xss", "dom_xss", "stored_xss", "reflected_xss_html",
        "header_xss", "api_xss", "username_csp_xss",
    ]),
    "access_control": ("Broken Access Control (IDOR/admin/CORS/CSRF/redirect)", [
        "idor", "idor_auth", "admin_access", "cors", "csrf",
        "open_redirect", "client_redirect", "mass_assignment", "csrf_profile_proof",
        "redirect_allowlist", "feedback_forgery", "endpoint_behavior",
        "hidden_seasonal_product", "data_export_theft",
    ]),
    "file_access": ("File Access & Upload (traversal/upload RCE)", [
        "path_traversal", "file_upload_rce", "upload_abuse",
        "forbidden_file_retrieval", "decode_and_follow", "zip_slip", "zip_slip_legal", "nested_rot13",
    ]),
    "auth": ("Authentication (default creds/weak policy/JWT/session)", [
        "default_credentials", "broken_authentication", "registration_abuse", "password_reset", "jwt",
        "session_security", "captcha_bypass", "captcha_reuse", "registration_abuse_extra",
        "credential_lore", "security_question_reset", "lore_reset_extended",
        "password_change_no_current", "oauth_derived_password",
        "source_informed_logins", "twofactor_theft", "nft_unlock", "cloud_admin_jwt",
    ]),
    "crypto": ("Cryptography (TLS/secrets exposure)", [
        "tls_config", "client_secrets", "js_secret_scan", "log_credential_harvest",
        "weak_crypto_informer", "iac_key_extraction", "padding_oracle",
        "jsonp_email_leak", "leaked_api_key_disclosure",
    ]),
    "misconfiguration": ("Security Misconfiguration (headers/methods/errors/host/WAF)", [
        "security_headers", "cookie_flags", "http_methods",
        "verbose_errors", "host_header", "subdomain_takeover",
        "websocket", "cache_poisoning", "obscure_files", "waf_bypass",
        "error_response_intel", "hidden_routes", "policy_surface", "missing_encoding",
        "missing_encoding_exact",
        "browser_finishers", "cross_site_imaging", "hidden_paywall", "token_sale_pixel",
    ]),
    "components": ("Vulnerable & Outdated Components", [
        "outdated_components", "typosquat_informer",
    ]),
    "integrity": ("Software & Data Integrity (deserialization/smuggling)", [
        "deserialization", "smuggling", "yaml_bomb",
    ]),
    "ssrf": ("Server-Side Request Forgery", [
        "ssrf",
    ]),
    "business_logic": ("Business Logic (price tampering/race conditions)", [
        "logic_flaws", "business_logic", "race_condition", "feedback_rigging",
        "coupon_minting", "imaginary_continue_code",
    ]),
    "api": ("API Security (GraphQL/excessive data)", [
        "graphql", "sensitive_data", "api_only_xss", "content_disclosures",
    ]),
}


def coverage_matrix(module_ledger: dict, *, enable_browser: bool = True,
                    enable_race: bool = True, enable_smuggling: bool = True) -> dict:
    """Per-bug-class coverage verdict from the engagement's module ledger.

    Returns ``{class_id: {label, state, modules, ran, findings, reason?}}``
    plus a ``_summary`` row with tested/total counts. Unknown ≠ safe: any
    class that did not fully run is explicit about it.
    """
    disabled = set()
    if not enable_browser:
        disabled |= {"dom_xss"}
    if not enable_race:
        disabled |= {"race_condition"}
    if not enable_smuggling:
        disabled |= {"smuggling"}

    # Completeness guard: sweep any registered module missing from the
    # taxonomy into "other" so the matrix always covers every capability.
    mapped = {m for _label, mods in TAXONOMY.values() for m in mods}
    other = sorted(n for n in module_names() if n not in mapped)
    taxonomy = dict(TAXONOMY)
    if other:
        taxonomy["other"] = ("Other capabilities", other)

    matrix: dict[str, dict] = {}
    tested = 0
    for cls, (label, mods) in taxonomy.items():
        applicable = [m for m in mods if m not in disabled]
        ran = [m for m in applicable if module_ledger.get(m, {}).get("runs", 0) > 0]
        findings = sum(int(module_ledger.get(m, {}).get("findings", 0)) for m in applicable)
        if not applicable:
            state = "not_applicable"
            reason = "disabled by operator flags"
        elif len(ran) == len(applicable):
            state = "tested"
            reason = ""
        elif ran:
            state = "partial"
            missing = sorted(set(applicable) - set(ran))
            reason = "not run: " + ", ".join(missing)
        else:
            state = "untested"
            reason = "no module for this class executed — status UNKNOWN, not safe"
        if state == "tested":
            tested += 1
        matrix[cls] = {
            "label": label,
            "state": state,
            "modules": len(applicable),
            "ran": len(ran),
            "findings": findings,
        }
        if reason:
            matrix[cls]["reason"] = reason
    matrix["_summary"] = {
        "classes": len(taxonomy),
        "tested": tested,
        "unknown": sum(1 for k, v in matrix.items()
                       if not k.startswith("_") and v["state"] in ("untested", "partial")),
        "pct": round(100.0 * tested / max(1, len(taxonomy)), 1),
    }
    return matrix
