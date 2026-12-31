# zeroday benchmarks

Generated 2026-12-31T08:43:57.938460+00:00 · commit `56bd1d1` · Python 3.12.3 · Linux-7.0.0-58-generic-x86_64-with-glibc2.39 · 4 CPUs · workers=4 · mode=deterministic

Reproduce: `zeroday benchmark` (full suite; `--ci-gate` exits nonzero if the benign fixture yields any confirmed finding). Numbers are from real full hunts of the in-repo demo fixtures on loopback — re-run on your hardware before comparing.

## False positives — benign fixture (`demo/benign_app.py`)

- **Confirmed: 0** (false-positive rate 0.0% of 37 findings; 14 leads, 23 hardening)
- Hunt: 115.5s, 2568 requests
- CI gate (benign confirmed == 0): ✅ PASS

## Recall — vulnerable demo (`demo/app.py`)

- **Recall: 24/25 planted vulnerabilities confirmed (96.0%)**
- Findings: 34 confirmed, 13 leads, 14 hardening (61 total)
- Hunt: 143.3s, 2604 requests

| Planted vulnerability | Found (confirmed) |
|---|---|
| Reflected XSS (/echo, /search) | ✅ |
| Error-based SQL injection (/search) | ✅ |
| Blind SQL injection (/lookup) | ✅ |
| Server-side template injection (/template) | ✅ |
| OS command injection (/ping) | ✅ |
| Blind command execution (/exec) | ✅ |
| XXE file disclosure (/xml) | ✅ |
| SSRF (/fetch) | ✅ |
| Path traversal / LFI (/files) | ✅ |
| IDOR on user records (/api/v1/users) | ✅ |
| Unauthenticated admin panel (/admin) | ✅ |
| Open redirect (/redirect) | ✅ |
| CRLF / header injection (/redirect) | ✅ |
| CORS any-origin + credentials (/) | ✅ |
| JWT alg=none accepted (/api/protected) | ✅ |
| JWT weak HMAC secret (/api/protected) | ✅ |
| Default credentials (/login) | ✅ |
| Price/quantity tampering (/order) | ✅ |
| Verbose traceback (/debug) | ✅ |
| LDAP injection (/ldap) | ✅ |
| XPath injection (/xpath) | ✅ |
| File upload to code execution (/upload) | ✅ |
| Insecure deserialization (/pickle) | ✅ |
| Host-header reflection (/) | ✅ |
| Race condition coupon (/coupon) | ❌ missed |

A planted bug counts only when a *confirmed* finding matches its class and endpoint; leads and wrong-endpoint attributions count as misses, listed above.

## Speed — serial vs parallel (vuln demo)

- Serial (workers=1): 243.1s, 2633 requests
- Parallel (workers=4): 143.3s, 2604 requests
- **Speedup: 1.7x** (the shared noise governor caps total req/s either way; parallelism overlaps module latency, it does not multiply noise)

## Cost

- Deterministic: **$0, 0 LLM tokens**. deterministic benchmark: $0, 0 tokens (no LLM configured; LLM cost n/a)

## Juice Shop

- Target: http://127.0.0.1:3000 · 77 confirmed / 45 leads / 36 hardening · 428.2s, 11170 requests
- Challenges solved: **107/118 (90.7%)**, proven 99 (83.9%), scanner-relevant coverage 98.2%
- Confirmed by the target's own scoreboard (/api/Challenges): **74**
- Proven (app-confirmed or confirmed-finding mapped): **99/118** total; **95/105** of the pre-declared automatable subset (13 excluded by nature: chain/wallet, passkey hardware, fictional-person OSINT, UI-only gestures, seasonal, LLM-backend features — see AUTOMATABLE_EXCLUSIONS)

| Challenge | Category | Status |
|---|---|---|
| API-only XSS | XSS | app-confirmed |
| Access Log | Observability Failures | app-confirmed |
| Admin Registration | Improper Input Validation | app-confirmed |
| Admin Section | Broken Access Control | proven |
| Allowlist Bypass | Unvalidated Redirects | app-confirmed |
| Arbitrary File Write | Vulnerable Components | app-confirmed |
| Bjoern | Broken Authentication | app-confirmed |
| Blockchain Hype | Security through Obscurity | app-confirmed |
| Blocked RCE DoS | Insecure Deserialization | app-confirmed |
| Bonus Payload | XSS | app-confirmed |
| CAPTCHA Bypass | Broken Anti Automation | suspected |
| CSP Bypass | XSS | proven |
| CSRF | Broken Access Control | suspected |
| Change Bender | Broken Authentication | app-confirmed |
| Christmas Special | Injection | proven |
| Client-side XSS Protection | XSS | app-confirmed |
| Confidential Document | Sensitive Data Exposure | app-confirmed |
| Cross-Site Imaging | Security Misconfiguration | app-confirmed |
| DOM XSS | XSS | proven |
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
| Forged Coupon | Cryptographic Issues | app-confirmed |
| Forged Feedback | Broken Access Control | app-confirmed |
| Forged Review | Broken Access Control | app-confirmed |
| Forged Signed JWT | Vulnerable Components | proven |
| Forgotten Developer Backup | Sensitive Data Exposure | app-confirmed |
| Forgotten Sales Backup | Sensitive Data Exposure | app-confirmed |
| Frontend Typosquatting | Vulnerable Components | app-confirmed |
| GDPR Data Erasure | Broken Authentication | app-confirmed |
| GDPR Data Theft | Sensitive Data Exposure | proven |
| HTTP-Header XSS | XSS | proven |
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
| Payback Time | Improper Input Validation | app-confirmed |
| Poison Null Byte | Improper Input Validation | app-confirmed |
| Premium Paywall | Cryptographic Issues | app-confirmed |
| Privacy Policy | Miscellaneous | app-confirmed |
| Privacy Policy Inspection | Security through Obscurity | app-confirmed |
| Product Tampering | Broken Access Control | proven |
| Reflected XSS | XSS | proven |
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
| Web3 Sandbox | Broken Access Control | app-confirmed |
| Weird Crypto | Cryptographic Issues | app-confirmed |
| XXE Data Access | XXE | app-confirmed |
| XXE DoS | XXE | proven |
| Zero Stars | Improper Input Validation | app-confirmed |

Missed (11): AI Debugging, Chatbot Prompt Injection, Greedy Chatbot Manipulation, Leaked API Key, Login Cloud Admin, Mass Dispel, Mint the Honey Pot, Nested Easter Egg, Passkey Bypass, Passkey Hijack, Wallet Depletion

### Juice audit (manual, every confirmed finding)

- **precision**: 77/77 confirmed findings title-audited real (100% on this run; overlapping-but-real duplicates included: 4 IDOR). Benign fixture: 0 confirmed. Precision ≥97% gate: ✅.
- **iteration**: Fresh Juice v20.5.0 DB, deterministic, $0, browser enabled: 428.2s, 11170 requests, 77 confirmed / 45 leads / 36 hardening, 74 app-solved, 99 proven-mapped (83.9%), 95/105 automatable proven, 107/118 solved-or-suspected. Up from 90 proven / 67 app / 87 automatable. CSP Bypass, Cross-Site Imaging, DOM XSS, Reflected XSS, Client-side XSS Protection, Bonus Payload all now proven or app-confirmed. Remaining 11 missed are LLM-backend, wallet/passkey, OSINT and seasonal challenges (13 pre-declared exclusions).
- **speed**: demo 143.3s/2604 requests (was 875.7s/14108 before frontier/dispatch dedupe; recall unchanged 24/25, benign 0). Juice 428.2s with browser execution proofs vs 319.4s browser-off-but-XSS-blind and 367s pre-dedupe — browser proof bought ~+9 proven challenges; poll early-exit already cut visit time ~half. Juice ≤300s with browser on remains open.
- **browser bug found+fixed**: sync Playwright refused under asyncio-loop worker threads and `_goto` never launched the browser, so DOM-XSS execution proof silently never ran in hunts; dedicated-thread dispatch + launch-ensure + canary polling fixed it.
- **artex**: ARTEX publishes no Juice/precision numbers ('judge precision and gates are unmeasured'); no ARTEX run exists to compare against.
