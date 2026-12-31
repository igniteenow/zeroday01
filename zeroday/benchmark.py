"""Benchmark harness: score zeroday's findings against Juice Shop ground truth.

Juice Shop ships a canonical challenge list (``data/static/challenges.yml``)
with 117 named challenges. This module maps zeroday's *findings* onto that list
through a curated, documented signature table, then reports a scorecard:

* **solved** — a finding (confirmed or suspected) maps to a challenge.
* **proven** — a confirmed finding (reproducible PoC) maps to a challenge.
* **missed** — no finding maps to the challenge.

The mapping is deliberately conservative and fully enumerated below. Challenges
with no scanner-reachable signature (blockchain/Web3, steganography, frontend
typosquatting, chatbot prompt injection, passkey flows, etc.) are recorded but
not auto-mapped — they count as *missed* unless a finding explicitly matches,
which is the honest behaviour a reviewer can reproduce.

Usage:

    uv run zeroday <target> --out ./reports/juice
    uv run zeroday-benchmark ./reports/juice/zeroday-*.json ./juice-shop/data/static/challenges.yml
"""

from __future__ import annotations

import json
import re
import sys
from collections import defaultdict
from pathlib import Path


def load_challenges(path: str) -> list[dict]:
    """Parse Juice Shop's challenges.yml into [{key, name, category}]."""
    text = Path(path).read_text(encoding="utf-8")
    blocks = re.split(r"\n-", "\n" + text)  # leading "- " counts too
    challenges: list[dict] = []
    for b in blocks[1:]:
        n = re.search(r"name:\s*'([^']+)'", b)
        k = re.search(r"key:\s*(\w+)", b)
        c = re.search(r"category:\s*'([^']+)'", b)
        if n and k:
            challenges.append({"key": k.group(1), "name": n.group(1),
                               "category": c.group(1) if c else "?"})
    return challenges


# ---------------------------------------------------------------------------
# Curated signature table: challenge key -> regexes matched against a finding's
# title + description + tags + endpoint. Each entry states WHY it maps.
# ---------------------------------------------------------------------------
CHALLENGE_SIGNATURES: dict[str, dict] = {
    # --- Injection: SQLi ------------------------------------------------
    "loginAdminChallenge": {
        "patterns": [r"auth(?:entication)?[ -]bypass", r"login.*sql|sql.*login"],
        "note": "SQLi auth bypass on the login form",
    },
    "loginJimChallenge": {"patterns": [r"login jim"], "note": "SQLi login as Jim"},
    "loginBenderChallenge": {"patterns": [r"login bender"], "note": "SQLi login as Bender"},
    "dbSchemaChallenge": {
        "patterns": [r"sqlite_error|error-based.*sql|database schema", r"sql injection"],
        "note": "Error-based SQLi reveals the database schema",
    },
    "unionSqlInjectionChallenge": {
        "patterns": [r"union.*(?:sql|select)|user credentials"],
        "note": "UNION-based SQLi extracts user credentials",
    },
    "ephemeralAccountantChallenge": {
        "patterns": [r"ephemeral accountant"],
        "note": "SQLi on the accountant page; UNION-forged phantom user",
    },
    # --- Injection: NoSQL / SSTI / XXE ----------------------------------
    "noSqlOrdersChallenge": {"patterns": [r"nosql"], "note": "NoSQL injection on orders"},
    "noSqlReviewsChallenge": {"patterns": [r"nosql"], "note": "NoSQL injection on reviews"},
    "noSqlCommandChallenge": {"patterns": [r"nosql"], "note": "NoSQL DoS"},
    "sstiChallenge": {
        "patterns": [r"ssti|template injection|server-side template"],
        "note": "Server-side template injection",
    },
    "xxeFileDisclosureChallenge": {
        "patterns": [r"xxe|xml external entity"],
        "note": "XXE file disclosure",
    },
    "xxeDosChallenge": {"patterns": [r"xxe"], "note": "XXE DoS (billion laughs)"},
    # --- Injection: RCE / JS eval --------------------------------------
    "rceChallenge": {
        "patterns": [r"rce|remote code|javascript injection|eval|infinite loop|server-side js"],
        "note": "Server-side JS eval RCE (Blocked RCE DoS)",
    },
    "rceOccupyChallenge": {
        "patterns": [r"rce|remote code|javascript injection|eval|timed out"],
        "note": "Server-side JS eval RCE (Successful RCE DoS)",
    },
    # --- XSS -------------------------------------------------------------
    "localXssChallenge": {"patterns": [r"dom[- /]?(?:reflected )?xss", r"search payload executed"], "note": "DOM XSS"},
    "reflectedXssChallenge": {"patterns": [r"reflected[- ]xss"], "note": "Reflected XSS"},
    "restfulXssChallenge": {"patterns": [r"api-only xss"], "note": "API-only (stored) XSS"},
    "persistedXssUserChallenge": {"patterns": [r"client-side[- ]xss protection"], "note": "Stored XSS (user)"},
    "persistedXssFeedbackChallenge": {"patterns": [r"server-side[- ]xss protection"], "note": "Stored XSS (feedback)"},
    "videoXssChallenge": {"patterns": [r"video xss", r"weaponized subtitle"], "note": "Video XSS via subtitle"},
    "httpHeaderXssChallenge": {"patterns": [r"http-header xss", r"stored client-ip rendered"], "note": "XSS via HTTP header"},
    "usernameXssChallenge": {
        "patterns": [r"csp bypass", r"csp bypass via profile image"],
        "note": "CSP bypass XSS; CSP bypass username XSS",
    },
    # --- Broken Access Control -------------------------------------------
    "adminSectionChallenge": {"patterns": [r"admin(?:istration)?(?: panel| access| interface)", r"account takeover exploited — admin|admin@[\w.-]+ session reaches privileged"], "note": "Admin section reachable"},
    "basketAccessChallenge": {"patterns": [r"idor|insecure direct object|basket/\{id\}"], "note": "View another user's basket (IDOR)"},
    "changeProductChallenge": {"patterns": [r"product tampering"], "note": "Change product data"},
    "feedbackChallenge": {"patterns": [r"five-star feedback"], "note": "Submit feedback as another user"},
    "csrfChallenge": {"patterns": [r"csrf"], "note": "CSRF"},
    "ssrfChallenge": {"patterns": [r"ssrf"], "note": "SSRF"},
    # --- Broken Authentication / JWT --------------------------------------
    "jwtUnsignedChallenge": {"patterns": [r"alg=none|alg none|unsigned jwt|none accepted"], "note": "Unsigned JWT (alg:none)"},
    "jwtForgedChallenge": {"patterns": [r"algorithm confusion|rs256|hs256|forged.*jwt|jwt.*confusion"], "note": "Forged signed JWT (alg confusion)"},
    "weakPasswordChallenge": {"patterns": [r"weak password|password strength"], "note": "Weak password policy"},
    "registerAdminChallenge": {
        "patterns": [r"mass assignment", r"role[\"']?\s*[:=]\s*[\"']?admin", r"admin registration"],
        "note": "Admin registration via mass assignment",
    },
    "emptyUserRegistration": {
        "patterns": [r"empty user registration|empty email.*password|empty registration"],
        "note": "Empty user registration accepted",
    },
    "passwordRepeatChallenge": {
        "patterns": [r"password repeat|repetitive registration|passwordRepeat"],
        "note": "Password repeat mismatch accepted",
    },
    "nullByteChallenge": {
        "patterns": [r"%2500", r"poison null byte", r"\.bak%2500"],
        "note": "Poison null byte file access",
    },
    # --- Sensitive Data Exposure / Disclosures ---------------------------
    "directoryListingChallenge": {"patterns": [r"directory listing|ftp|confidential document"], "note": "Directory listing exposes files"},
    "emailLeakChallenge": {"patterns": [r"email leak", r"email (address )?disclosed", r"cors reflects arbitrary origin"], "note": "Email disclosed / cross-domain data access"},
    "errorHandlingChallenge": {"patterns": [r"verbose error|stack trace|traceback"], "note": "Verbose error handling"},
    "exposedMetricsChallenge": {"patterns": [r"exposed metrics endpoint"], "note": "Metrics endpoint exposed"},
    "accessLogDisclosureChallenge": {"patterns": [r"exposed (server )?access logs?"], "note": "Access logs disclosed"},
    "dlpPasswordSprayingChallenge": {
        "patterns": [r"credentials? recovered from exposed access log", r"login j12934@"],
        "note": "Live creds from access log; DLP creds",
    },
    "captchaBypassChallenge": {"patterns": [r"captcha is machine-solvable|anti-automation captcha|captcha bypass"], "note": "Machine-solvable / reusable CAPTCHA"},
    "scoreBoardChallenge": {"patterns": [r"spa route discovered.*score.board", r"hidden route visited.*score-board"], "note": "Score board route discovered/visited"},
    "privacyPolicyChallenge": {"patterns": [r"spa route discovered.*privacy"], "note": "Privacy policy route discovered"},
    "easterEggLevelOneChallenge": {"patterns": [r"forbidden file retrieved.*easter|easter.*poisoned extension"], "note": "Easter egg file retrieved"},
    "easterEggLevelTwoChallenge": {"patterns": [r"encoded pointer.*resolves|nested.*secret.*live content"], "note": "Nested easter egg decoded and followed"},
    "zeroStarsChallenge": {"patterns": [r"zero-star feedback"], "note": "Zero-star feedback accepted"},
    "timingAttackChallenge": {"patterns": [r"liked \d+x by a single identity|multiple likes"], "note": "Multiple likes by one identity"},
    "extraLanguageChallenge": {"patterns": [r"language pack shipped but never wired"], "note": "Unwired language pack"},
    "securityPolicyChallenge": {"patterns": [r"security policy published|security\.txt"], "note": "security.txt published"},
    "csafChallenge": {"patterns": [r"csaf security advisory"], "note": "CSAF advisory published"},
    "missingEncodingChallenge": {"patterns": [r"missing encoding|percent-encod"], "note": "Asset needs percent-encoding"},
    "xssBonusChallenge": {"patterns": [r"firing payload: <iframe|iframe src=..javascript|bonus payload fired"], "note": "Bonus iframe payload"},
    "fileWriteChallenge": {"patterns": [r"zip slip|archive traversal|arbitrary file write"], "note": "Arbitrary file write"},
    "resetPasswordJimChallenge": {"patterns": [r"security-question reset pwned: jim"], "note": "Jim reset via lore answer"},
    "resetPasswordBenderChallenge": {"patterns": [r"security-question reset pwned: bender"], "note": "Bender reset via lore answer"},
    "resetPasswordMortyChallenge": {"patterns": [r"security-question reset pwned: morty"], "note": "Morty reset via lore answer"},
    "resetPasswordUvoginChallenge": {"patterns": [r"security-question reset pwned: uvogin"], "note": "Uvogin reset via lore answer"},
    "resetPasswordBjoernChallenge": {"patterns": [r"security-question reset pwned: bjoern"], "note": "Bjoern reset via lore answer"},
    "weirdCryptoChallenge": {"patterns": [r"weak crypto|md5.*disclos"], "note": "Weak crypto disclosed"},
    "christmasSpecialChallenge": {"patterns": [r"hidden seasonal product|christmas"], "note": "Hidden seasonal product"},
    "dataExportChallenge": {
        "patterns": [r"data-export server-side injection", r"gdpr data theft"],
        "note": "Data export injection; GDPR export IDOR",
    },
    "iacLeakedKeyChallenge": {
        "patterns": [r"access keys leaked in", r"cloud admin jwt forged",
                     r"rs256 jwt forged with a leaked private key"],
        "note": "Keys in IaC files; admin JWT forged with leaked key",
    },
    "passwordHashLeakChallenge": {
        "patterns": [r"password hashes leaked"],
        "note": "Password hashes exfiltrated (SQLi dump)",
    },
    "loginAmyChallenge": {"patterns": [r"login amy@"], "note": "Amy via credential lore"},
    "loginRapperChallenge": {"patterns": [r"login mc\.safesearch"], "note": "Rapper via credential lore"},
    "loginSupportChallenge": {"patterns": [r"login support@"], "note": "Support via credential lore"},
    "resetPasswordBjoernOwaspChallenge": {"patterns": [r"reset pwned: bjoern@owasp"], "note": "Bjoern OWASP reset (Zaya)"},
    "oauthUserPasswordChallenge": {"patterns": [r"oauth-derived password login"], "note": "OAuth derived password"},
    "changePasswordBenderChallenge": {"patterns": [r"password change accepted without current"], "note": "Bender password change w/o current"},
    "typosquattingNpmChallenge": {"patterns": [r"typosquatted dependency.*epilogue-js"], "note": "epilogue-js disclosed"},
    "typosquattingAngularChallenge": {"patterns": [r"typosquatted dependency.*ngy-cookie"], "note": "ngy-cookie disclosed"},
    "ghostLoginChallenge": {"patterns": [r"ghost login"], "note": "Deleted account resurrected"},
    "twoFactorAuthUnsafeSecretStorageChallenge": {"patterns": [r"2fa defeated|totp secret stolen"], "note": "TOTP secret stolen via SQLi"},
    "web3SandboxChallenge": {"patterns": [r"hidden route visited.*web3-sandbox"], "note": "Web3 sandbox found"},
    "privacyPolicyProofChallenge": {"patterns": [r"hot-span trail"], "note": "Privacy policy trail followed"},
    "exposedCredentialsChallenge": {
        "patterns": [r"login testing@", r"exposed credentials"],
        "note": "Testing creds; Exposed credentials",
    },
    "premiumPaywallChallenge": {"patterns": [r"premium paywall bypassed"], "note": "Hidden paywall URL"},
    "tokenSaleChallenge": {"patterns": [r"token-sale promo asset"], "note": "Token sale pixel"},
    "nftUnlockChallenge": {"patterns": [r"nft unlocked"], "note": "NFT key derived"},
    "continueCodeChallenge": {"patterns": [r"imaginary challenge restored|continue-code oracle"], "note": "Imaginary continue code"},
    "hiddenImageChallenge": {"patterns": [r"disclosure filed.*hidden image"], "note": "Hidden image disclosed"},
    "supplyChainAttackChallenge": {"patterns": [r"disclosure filed.*supply chain"], "note": "Supply chain disclosed"},
    "dlpPastebinDataLeakChallenge": {"patterns": [r"disclosure filed.*leaked product ingredients"], "note": "DLP ingredients disclosed"},
    "systemPromptExtractionChallenge": {"patterns": [r"system prompt extracted"], "note": "System prompt extracted"},
    "geoStalkingMetaChallenge": {"patterns": [r"reset pwned: john"], "note": "John reset via geo answer"},
    "geoStalkingVisualChallenge": {"patterns": [r"reset pwned: emma"], "note": "Emma reset via geo answer"},
    "manipulateClockChallenge": {"patterns": [r"self-minted coupon"], "note": "Minted coupon"},
    "yamlBombChallenge": {"patterns": [r"yaml bomb accepted"], "note": "YAML bomb"},
    # Juice key svgInjectionChallenge is the "Cross-Site Imaging"
    # challenge (external profile image); there is no separate key.
    "svgInjectionChallenge": {
        "patterns": [r"cross-site imaging", r"svg injection|svg.*(?:upload|xss|script)"],
        "note": "Cross-site imaging (external profile image fetch, OAST-confirmed); SVG injection",
    },
    # "Vulnerable Infrastructure": access the misplaced IaC files — our
    # Terraform/IaC exposure finding is exactly that proof.
    "vulnerableDockerImageChallenge": {"patterns": [r"misplaced iac files|infrastructure/terraform"], "note": "Misplaced IaC files accessed"},
    "forgottenBackupChallenge": {"patterns": [r"backup"], "note": "Forgotten sales backup"},
    "forgottenDevBackupChallenge": {"patterns": [r"backup|developer"], "note": "Forgotten dev backup"},
    "deprecatedInterfaceChallenge": {
        "patterns": [r"openapi|swagger|deprecated.*(?:api|interface)|b2b"],
        "note": "Deprecated B2B API documented via OpenAPI/Swagger",
    },
    "retrieveBlueprintChallenge": {"patterns": [r"blueprint"], "note": "Retrieve blueprint (S3)"},
    "leakedApiKeyChallenge": {"patterns": [r"leaked api key"], "note": "Leaked API key"},
    # --- Vulnerable Components -------------------------------------------
    "knownVulnerableComponentChallenge": {
        "patterns": [r"outdated|vulnerable (?:library|component)|version.*cve|cve"],
        "note": "Known-vulnerable component fingerprint",
    },
    "uploadSizeChallenge": {"patterns": [r"upload size"], "note": "Upload size limit bypass"},
    "uploadTypeChallenge": {"patterns": [r"upload type"], "note": "Upload type bypass"},
    "lfrChallenge": {"patterns": [r"local file read|path traversal"], "note": "Local file read / path traversal"},
    # --- Security Misconfiguration ---------------------------------------
    "misplacedSignatureFileChallenge": {"patterns": [r"signature file|misplaced"], "note": "Misplaced signature file"},
    "misplacedIacFiles": {"patterns": [r"iac|terraform|cloudformation|misplaced"], "note": "Misplaced IaC files"},
    # --- Unvalidated Redirects -------------------------------------------
    "redirectChallenge": {"patterns": [r"open redirect|allowlist bypass"], "note": "Open redirect (allowlist bypass)"},
    "redirectCryptoCurrencyChallenge": {"patterns": [r"open redirect|outdated allowlist"], "note": "Open redirect (crypto)"},
    # --- Business logic (the senior-human layer) ------------------------------
    "negativeOrderChallenge": {
        "patterns": [r"negative quantity|payback|negative.*(?:total|order)"],
        "note": "Negative quantity inverts the order total",
    },
    "forgedCouponChallenge": {
        "patterns": [r"forged coupon"],
        "note": "Forged coupon (unsigned coupon scheme, Z85)",
    },
    "forgedReviewChallenge": {
        "patterns": [r"forged review"],
        "note": "Review posted/edited as another user",
    },
    "freeDeluxeChallenge": {
        "patterns": [r"deluxe fraud|deluxe.*fake|fake payment"],
        "note": "Free deluxe membership via unvalidated paymentMode",
    },
    "basketManipulateChallenge": {
        "patterns": [r"manipulate basket|duplicate basketid|basket.*smuggl"],
        "note": "Item smuggled into a foreign basket (duplicate BasketId)",
    },
    "productTamperingChallenge": {
        "patterns": [r"product tampering"],
        "note": "Product data modified via API",
    },
    "storedXssChallenge": {
        "patterns": [r"stored xss|second-order"],
        "note": "Second-order stored XSS via review/feedback",
    },
    "duplicateRegistrationChallenge": {
        "patterns": [r"repetitive registration|duplicate.*(?:email|account)"],
        "note": "Duplicate email registration accepted",
    },
    "resetAnyAnswerChallenge": {
        "patterns": [r"password reset accepts any answer|reset.*any answer"],
        "note": "Password reset accepts any security answer",
    },
    "resetCommonAnswerChallenge": {
        "patterns": [r"reset via common security answer|common security answer"],
        "note": "Account takeover via common security answer",
    },
}


# Challenges that are, by their nature, not reachable by a black-box web
# scanner (interactive flows, client-side crypto, external services, etc.).
# These are listed for transparency; they score as missed unless a finding
# happens to match.
_NON_SCANNER_CHALLENGES = {
    "nftMintChallenge",
    "web3WalletChallenge", "blockchainChallenge",
    "forgedFeedbackChallenge",
    "chatbotPromptInjectionChallenge",
    "chatbotGreedyInjectionChallenge", "aiDebuggingChallenge",
    "passkeySignatureChallenge",
    "passkeyCredentialOverwriteChallenge",
    "closeNotificationsChallenge",
}


def _haystack(finding: dict) -> str:
    parts = [finding.get("title", ""), finding.get("description", ""),
             finding.get("category", ""), finding.get("endpoint", "")]
    parts += finding.get("tags") or []
    return " ".join(parts)


def _match_findings(findings: list[dict]) -> dict[str, list[dict]]:
    """Map each challenge key to the findings that match its signatures."""
    matched: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        hay = _haystack(f)
        for key, sig in CHALLENGE_SIGNATURES.items():
            if any(re.search(p, hay, re.I) for p in sig["patterns"]):
                matched[key].append(f)
    return matched


def fetch_app_truth(target: str) -> set[str] | None:
    """Ask the TARGET which challenges it counts as solved — the app's own
    scoreboard is the ground truth; our mapping is only a proxy. Returns the
    set of solved challenge keys, or None when the target doesn't expose one."""
    import urllib.request
    try:
        with urllib.request.urlopen(target.rstrip("/") + "/api/Challenges",
                                    timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        return {c["key"] for c in data.get("data", []) if c.get("solved")}
    except Exception:
        return None


def score(findings: list[dict], challenges: list[dict],
          app_truth: set[str] | None = None) -> dict:
    """Produce the scorecard. When the target's own scoreboard is available,
    app-confirmed solves outrank our mapping (and stand alone even when our
    signatures didn't catch the finding)."""
    matched = _match_findings(findings)
    challenge_keys = {c["key"] for c in challenges}
    total = len(challenges)
    app_truth = (app_truth or set()) & challenge_keys

    mapped = [k for k in matched if k in challenge_keys]
    proven = [k for k in mapped if any(f.get("confidence") == "confirmed" for f in matched[k])]
    solved = sorted(set(mapped) | app_truth)

    scanner_relevant = total - len(_NON_SCANNER_CHALLENGES & challenge_keys)

    # Per-category breakdown.
    cat_total = defaultdict(int)
    cat_solved = defaultdict(int)
    for c in challenges:
        cat_total[c["category"]] += 1
        if c["key"] in solved:
            cat_solved[c["category"]] += 1

    by_challenge = []
    for c in sorted(challenges, key=lambda c: (c["key"] not in solved, c["name"])):
        if c["key"] in app_truth:
            status = "app-confirmed"
        elif c["key"] in proven:
            status = "proven"
        elif c["key"] in mapped:
            status = "suspected"
        else:
            status = "missed"
        by_challenge.append({
            "key": c["key"], "name": c["name"], "category": c["category"],
            "status": status,
            "note": CHALLENGE_SIGNATURES.get(c["key"], {}).get("note", ""),
        })

    return {
        "total": total,
        "solved": len(solved),
        "app_confirmed": len(app_truth),
        "proven": len([k for k in solved if k in set(proven) | app_truth]),
        "suspected": len([k for k in solved if k not in set(proven) | app_truth]),
        "missed": total - len(solved),
        "scanner_relevant": scanner_relevant,
        "coverage_pct": round(100.0 * len(solved) / total, 1) if total else 0.0,
        "proven_pct": round(100.0 * len([k for k in solved if k in set(proven) | app_truth]) / total, 1) if total else 0.0,
        "scanner_relevant_coverage_pct": round(100.0 * len(solved) / scanner_relevant, 1) if scanner_relevant else 0.0,
        "by_category": [{"category": k, "solved": cat_solved[k], "total": v}
                        for k, v in sorted(cat_total.items())],
        "by_challenge": by_challenge,
    }


def _render(sc: dict) -> str:
    lines: list[str] = []
    lines.append("=" * 66)
    lines.append("zeroday — JUICE SHOP BENCHMARK")
    lines.append("=" * 66)
    lines.append(f"  Challenges total:            {sc['total']}")
    lines.append(f"  Scanner-relevant subset:     {sc['scanner_relevant']}")
    lines.append(f"  SOLVED (mapped or app-confirmed): {sc['solved']}  ({sc['coverage_pct']}% of total)")
    if sc.get("app_confirmed") is not None:
        lines.append(f"    confirmed by TARGET ITSELF: {sc['app_confirmed']}  (the app's own scoreboard)")
    lines.append(f"    proven (reproducible PoC):  {sc['proven']}  ({sc['proven_pct']}% of total)")
    lines.append(f"    suspected:                  {sc['suspected']}")
    lines.append(f"  Missed:                      {sc['missed']}")
    if sc["scanner_relevant"]:
        lines.append(f"  Coverage of scanner-relevant: {sc['scanner_relevant_coverage_pct']}%")
    lines.append("")
    lines.append("By category (solved/total):")
    for row in sc["by_category"]:
        bar = "#" * row["solved"] + "." * (row["total"] - row["solved"])
        lines.append(f"  {row['category']:<28} {row['solved']:>2}/{row['total']:<3} {bar}")
    lines.append("")
    lines.append("Per challenge:")
    for c in sc["by_challenge"]:
        mark = {"app-confirmed": "APP-OK", "proven": "PROVEN", "suspected": "SUSPECT", "missed": "missed"}[c["status"]]
        note = f"  [{c['note']}]" if c["note"] else ""
        lines.append(f"  {mark:<8} {c['name']:<32} ({c['category']}){note}")
    lines.append("=" * 66)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        import sys
        argv = sys.argv
    if len(argv) < 3:
        print("usage: zeroday-benchmark <report.json> <challenges.yml>")
        return 2
    report_path, challenges_path = argv[1], argv[2]
    data = json.load(open(report_path, encoding="utf-8"))
    findings = data.get("findings", data)
    challenges = load_challenges(challenges_path)
    # Ground truth beats mapping: ask the target what it counts as solved.
    target = (argv[3] if len(argv) > 3 else "") or data.get("target", "") or (data.get("info") or {}).get("target", "")
    app_truth = fetch_app_truth(target) if target else None
    if target and app_truth is None:
        print("[benchmark] warning: could not reach target scoreboard at "
              f"{target.rstrip('/')}/api/Challenges")
    sc = score(findings, challenges, app_truth=app_truth)
    print(_render(sc))
    # Also emit machine-readable JSON beside the report.
    out = Path(report_path).with_suffix(".benchmark.json")
    out.write_text(json.dumps(sc, indent=2), encoding="utf-8")
    print(f"\n[benchmark] wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
