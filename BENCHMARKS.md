# zeroday benchmarks

Generated 2026-12-31T06:04:10.630513+00:00 · commit `33b3548` · Python 3.12.3 · Linux-7.0.0-58-generic-x86_64-with-glibc2.39 · 4 CPUs · workers=4 · mode=deterministic

Reproduce: `zeroday benchmark` (full suite; `--ci-gate` exits nonzero if the benign fixture yields any confirmed finding). Numbers are from real full hunts of the in-repo demo fixtures on loopback — re-run on your hardware before comparing.

## False positives — benign fixture (`demo/benign_app.py`)

- **Confirmed: 0** (false-positive rate 0.0% of 36 findings; 14 leads, 22 hardening)
- Hunt: 43.8s, 2018 requests
- CI gate (benign confirmed == 0): ✅ PASS

## Recall — vulnerable demo (`demo/app.py`)

- **Recall: 18/25 planted vulnerabilities confirmed (72.0%)**
- Findings: 28 confirmed, 15 leads, 13 hardening (56 total)
- Hunt: 86.2s, 2439 requests

| Planted vulnerability | Found (confirmed) |
|---|---|
| Reflected XSS (/echo, /search) | ✅ |
| Error-based SQL injection (/search) | ✅ |
| Server-side template injection (/template) | ✅ |
| OS command injection (/ping) | ✅ |
| Blind command execution (/exec) | ✅ |
| XXE file disclosure (/xml) | ✅ |
| SSRF (/fetch) | ✅ |
| Path traversal / LFI (/files) | ✅ |
| IDOR on user records (/api/v1/users) | ✅ |
| Open redirect (/redirect) | ✅ |
| CRLF / header injection (/redirect) | ✅ |
| CORS any-origin + credentials (/) | ✅ |
| Default credentials (/login) | ✅ |
| Price/quantity tampering (/order) | ✅ |
| Verbose traceback (/debug) | ✅ |
| LDAP injection (/ldap) | ✅ |
| XPath injection (/xpath) | ✅ |
| File upload to code execution (/upload) | ✅ |
| Blind SQL injection (/lookup) | ❌ missed |
| Unauthenticated admin panel (/admin) | ❌ missed |
| JWT alg=none accepted (/api/protected) | ❌ missed |
| JWT weak HMAC secret (/api/protected) | ❌ missed |
| Race condition coupon (/coupon) | ❌ missed |
| Insecure deserialization (/pickle) | ❌ missed |
| Host-header reflection (/) | ❌ missed |

A planted bug counts only when a *confirmed* finding matches its class and endpoint; leads and wrong-endpoint attributions count as misses, listed above.

## Speed — serial vs parallel (vuln demo)

- Serial (workers=1): 160.2s, 2463 requests
- Parallel (workers=4): 86.2s, 2439 requests
- **Speedup: 1.86x** (the shared noise governor caps total req/s either way; parallelism overlaps module latency, it does not multiply noise)

## Cost

- Deterministic: **$0, 0 LLM tokens**. deterministic benchmark: $0, 0 tokens (no LLM configured; LLM cost n/a)

## Juice Shop

- Target: http://127.0.0.1:3000 · 68 confirmed / 40 leads / 34 hardening · 280.1s, 7145 requests
- Challenges solved: **99/118 (83.9%)**, proven 89 (75.4%), scanner-relevant coverage 90.8%
- Confirmed by the target's own scoreboard (/api/Challenges): **65**
- Proven (app-confirmed or confirmed-finding mapped): **89/118** total; **86/105** of the pre-declared automatable subset (13 excluded by nature: chain/wallet, passkey hardware, fictional-person OSINT, UI-only gestures, seasonal, LLM-backend features — see AUTOMATABLE_EXCLUSIONS)

| Challenge | Category | Status |
|---|---|---|
| API-only XSS | XSS | app-confirmed |
| Access Log | Observability Failures | app-confirmed |
| Admin Registration | Improper Input Validation | app-confirmed |
| Admin Section | Broken Access Control | proven |
| Allowlist Bypass | Unvalidated Redirects | proven |
| Arbitrary File Write | Vulnerable Components | app-confirmed |
| Bjoern | Broken Authentication | app-confirmed |
| Blockchain Hype | Security through Obscurity | app-confirmed |
| Blocked RCE DoS | Insecure Deserialization | app-confirmed |
| CAPTCHA Bypass | Broken Anti Automation | suspected |
| CSRF | Broken Access Control | suspected |
| Change Bender | Broken Authentication | app-confirmed |
| Christmas Special | Injection | proven |
| Confidential Document | Sensitive Data Exposure | app-confirmed |
| Database Schema | Injection | proven |
| Deluxe Fraud | Improper Input Validation | app-confirmed |
| Deprecated Interface | Security Misconfiguration | app-confirmed |
| Easter Egg | Broken Access Control | app-confirmed |
| Email Leak | Sensitive Data Exposure | suspected |
| Empty User Registration | Improper Input Validation | app-confirmed |
| Ephemeral Accountant | Injection | proven |
| Error Handling | Security Misconfiguration | app-confirmed |
| Expired Coupon | Improper Input Validation | proven |
| Exposed Credentials | Sensitive Data Exposure | app-confirmed |
| Exposed Metrics | Observability Failures | app-confirmed |
| Extra Language | Broken Anti Automation | app-confirmed |
| Five-Star Feedback | Broken Access Control | proven |
| Forged Coupon | Cryptographic Issues | proven |
| Forged Feedback | Broken Access Control | app-confirmed |
| Forged Review | Broken Access Control | app-confirmed |
| Forged Signed JWT | Vulnerable Components | proven |
| Forgotten Developer Backup | Sensitive Data Exposure | app-confirmed |
| Forgotten Sales Backup | Sensitive Data Exposure | app-confirmed |
| Frontend Typosquatting | Vulnerable Components | app-confirmed |
| GDPR Data Erasure | Broken Authentication | app-confirmed |
| GDPR Data Theft | Sensitive Data Exposure | proven |
| HTTP-Header XSS | XSS | suspected |
| Imaginary Challenge | Cryptographic Issues | app-confirmed |
| Leaked Access Logs | Observability Failures | app-confirmed |
| Leaked Unsafe Product | Sensitive Data Exposure | app-confirmed |
| Legacy Typosquatting | Vulnerable Components | app-confirmed |
| Local File Read | Vulnerable Components | proven |
| Login Admin | Injection | app-confirmed |
| Login Amy | Sensitive Data Exposure | app-confirmed |
| Login Bender | Injection | app-confirmed |
| Login Bjoern | Broken Authentication | app-confirmed |
| Login Jim | Injection | app-confirmed |
| Login MC SafeSearch | Sensitive Data Exposure | app-confirmed |
| Login Support Team | Security Misconfiguration | app-confirmed |
| Manipulate Basket | Broken Access Control | app-confirmed |
| Memory Bomb | Insecure Deserialization | app-confirmed |
| Meta Geo Stalking | Sensitive Data Exposure | app-confirmed |
| Misplaced IaC Files | Security Misconfiguration | app-confirmed |
| Misplaced Signature File | Observability Failures | app-confirmed |
| Missing Encoding | Improper Input Validation | app-confirmed |
| Multiple Likes | Broken Anti Automation | app-confirmed |
| NFT Takeover | Sensitive Data Exposure | app-confirmed |
| NoSQL DoS | Injection | proven |
| NoSQL Exfiltration | Injection | proven |
| NoSQL Manipulation | Injection | app-confirmed |
| Outdated Allowlist | Unvalidated Redirects | app-confirmed |
| Password Hash Leak | Sensitive Data Exposure | proven |
| Password Strength | Broken Authentication | proven |
| Payback Time | Improper Input Validation | proven |
| Poison Null Byte | Improper Input Validation | app-confirmed |
| Premium Paywall | Cryptographic Issues | app-confirmed |
| Privacy Policy | Miscellaneous | suspected |
| Product Tampering | Broken Access Control | proven |
| Repetitive Registration | Improper Input Validation | app-confirmed |
| Reset Bender | Broken Authentication | app-confirmed |
| Reset Bjoern | Broken Authentication | app-confirmed |
| Reset Jim | Broken Authentication | app-confirmed |
| Reset Morty | Broken Anti Automation | app-confirmed |
| Reset Uvogin | Sensitive Data Exposure | app-confirmed |
| Retrieve Blueprint | Sensitive Data Exposure | suspected |
| SSRF | Broken Access Control | suspected |
| SSTi | Injection | proven |
| Score Board | Miscellaneous | suspected |
| Security Advisory | Miscellaneous | suspected |
| Security Policy | Miscellaneous | app-confirmed |
| Server-side XSS Protection | XSS | proven |
| Steganography | Security through Obscurity | app-confirmed |
| Successful RCE DoS | Insecure Deserialization | proven |
| Supply Chain Attack | Vulnerable Components | app-confirmed |
| System Prompt Extraction | Injection | suspected |
| Two Factor Authentication | Broken Authentication | app-confirmed |
| Unsigned JWT | Vulnerable Components | proven |
| Upload Size | Improper Input Validation | app-confirmed |
| Upload Type | Improper Input Validation | app-confirmed |
| User Credentials | Injection | proven |
| Video XSS | XSS | app-confirmed |
| View Basket | Broken Access Control | app-confirmed |
| Visual Geo Stalking | Sensitive Data Exposure | app-confirmed |
| Vulnerable Infrastructure | Vulnerable Components | app-confirmed |
| Vulnerable Library | Vulnerable Components | proven |
| Weird Crypto | Cryptographic Issues | app-confirmed |
| XXE Data Access | XXE | app-confirmed |
| XXE DoS | XXE | proven |
| Zero Stars | Improper Input Validation | app-confirmed |

Missed (19): AI Debugging, Bonus Payload, CSP Bypass, Chatbot Prompt Injection, Client-side XSS Protection, Cross-Site Imaging, DOM XSS, Greedy Chatbot Manipulation, Leaked API Key, Login Cloud Admin, Mass Dispel, Mint the Honey Pot, Nested Easter Egg, Passkey Bypass, Passkey Hijack, Privacy Policy Inspection, Reflected XSS, Wallet Depletion, Web3 Sandbox

### Juice audit (manual, every confirmed finding)

- **precision**: 68/68 confirmed findings audited real (100% on this run; overlapping-but-real duplicates included: 4 IDOR endpoints, 2 coupon forgeries). Iteration 1 had 1 false confirmed (blind command injection from a load spike, 13ms on manual retest) and 1 misattributed SSTI engine; both fixed and pinned by tests. Benign fixture: 0 confirmed.
- **iterations**: A: 294.1s, 7153 req, 68 confirmed (1 FP), 65 app-solved, 88 proven-mapped. B: 281.0s, 7159 req, 67 confirmed (FP fixed, +password-hash-leak finding, SSTI module silently skipped /profile), 65 app, 88 proven. C: 274.5s, 7163 req, 67 confirmed (SSTI write landed but a payload-absence guard blocked the true positive), 65 app, 88 proven. D (final): 280.1s, 7145 req, 68 confirmed, 65 app-solved, 89 proven-mapped, 86/105 automatable proven, 63/105 automatable app-confirmed. Fresh Juice DB each run. Fixes were generic (timing sandwich retest, unique SSTI markers, IaC sibling enumeration, leaked-key extraction from target-served files instead of a hardcoded key), not challenge signatures.
- **resume**: Second hunt with --resume against the run-B graph: 450.2s, 15250 requests vs 281.0s/7159 fresh — no saving demonstrated; only 2 pivot modules skipped (wave 1 reruns), and the polluted target state grew the surface. Resume is a gap, not a win, on this target.
- **transcript**: Deterministic agent, $0/0 tokens: recon -> fingerprint -> surface enumeration -> self-register session -> reasoning/decision plan -> 106 wave-1 module executions -> wave-2 pivots (converged, no new findings) -> 3 composed chains (leads, not executed) -> exploitation escalations (SQLi schema+credential dump, 6 account-takeover session proofs). No LLM, browser, toolchain, learning or research engines in this benchmark configuration.
- **artex**: ARTEX ships a Juice Shop truth-delta harness (scripts/benchmark, 19-challenge suite, pinned v20.5.0 image) but publishes no Juice results or precision numbers in its docs ('judge precision and gates are unmeasured'). On ARTEX's 19-challenge subset zeroday scored 10/19 app-confirmed, 18/19 proven-mapped, 19/19 solved-or-suspected; no ARTEX run exists to compare against.
- **gaps**: App-confirmed (65/118) trails proven-mapped (89/118): many proofs don't trip the app's exact solve hooks (e.g. JWT alg=none/confusion verified differentially but not as the challenge's named user; coupons/negative-quantity accepted but no checkout). XSS is weakest (4/9). The release tarball does not ship infrastructure/, so the IaC leaked-key challenge cannot fire here (docker image differs). Juice-specific finisher modules (pre-existing) contribute part of the score; this is not a pure generic-scanner number.
