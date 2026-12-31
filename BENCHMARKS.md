# zeroday benchmarks

Generated 2026-12-31T09:47:00.989319+00:00 · commit `e721b46` · Python 3.12.3 · Linux-7.0.0-58-generic-x86_64-with-glibc2.39 · 4 CPUs · workers=4 · mode=deterministic

Reproduce: `zeroday benchmark` (full suite; `--ci-gate` exits nonzero if the benign fixture yields any confirmed finding). Numbers are from real full hunts of the in-repo demo fixtures on loopback — re-run on your hardware before comparing.

## False positives — benign fixture (`demo/benign_app.py`)

- **Confirmed: 0** (false-positive rate 0.0% of 37 findings; 13 leads, 24 hardening)
- Hunt: 102.9s, 2231 requests
- CI gate (benign confirmed == 0): ✅ PASS

## Recall — vulnerable demo (`demo/app.py`)

- **Recall: 24/25 planted vulnerabilities confirmed (96.0%)**
- Findings: 33 confirmed, 13 leads, 14 hardening (60 total)
- Hunt: 131.6s, 2371 requests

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

- Serial (workers=1): 212.7s, 2398 requests
- Parallel (workers=4): 131.6s, 2371 requests
- **Speedup: 1.62x** (the shared noise governor caps total req/s either way; parallelism overlaps module latency, it does not multiply noise)

## Cost

- Deterministic: **$0, 0 LLM tokens**. deterministic benchmark: $0, 0 tokens (no LLM configured; LLM cost n/a)

## Juice Shop

- Target: http://127.0.0.1:3000 · 81 confirmed / 45 leads / 37 hardening · 359.4s, 7996 requests
- Probe cache: 739 duplicate GETs served from cache, 169 coalesced in flight, 5831 wire GETs, 793 write invalidations
- Slowest modules (wall, summed runs): blind_command_injection 68.6s, blind_sqli 59.98s, command_injection 53.31s, security_question_reset 49.07s, ldap_injection 48.56s, username_csp_xss 46.92s, websocket 46.05s, nosql_injection 46.03s
- Challenges solved: **108/118 (91.5%)**, proven 104 (88.1%), scanner-relevant coverage 99.1%
- Confirmed by the target's own scoreboard (/api/Challenges): **78**
- Proven (app-confirmed or confirmed-finding mapped): **104/118** total; **100/105** of the pre-declared automatable subset (13 excluded by nature: chain/wallet, passkey hardware, fictional-person OSINT, UI-only gestures, seasonal, LLM-backend features — see AUTOMATABLE_EXCLUSIONS)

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
| CAPTCHA Bypass | Broken Anti Automation | app-confirmed |
| CSP Bypass | XSS | proven |
| CSRF | Broken Access Control | proven |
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
| Email Leak | Sensitive Data Exposure | app-confirmed |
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
| Nested Easter Egg | Cryptographic Issues | app-confirmed |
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
| Score Board | Miscellaneous | app-confirmed |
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

Missed (10): AI Debugging, Chatbot Prompt Injection, Greedy Chatbot Manipulation, Leaked API Key, Login Cloud Admin, Mass Dispel, Mint the Honey Pot, Passkey Bypass, Passkey Hijack, Wallet Depletion

## Juice audit (manual, this run)

- **precision**: 81/81 confirmed findings title-audited real (100% on this run; overlapping-but-real duplicates included: 4 IDOR). Benign fixture: 0 confirmed. Precision >=97% gate: PASS.
- **iteration**: Fresh Juice v20.5.0 DB, deterministic, $0, browser enabled: 359.4s, 7996 requests, 81 confirmed / 45 leads / 37 hardening, 78 app-solved, 104 proven-mapped (88.1%), 100/105 automatable proven, 108/118 solved-or-suspected. Up from 99 proven / 74 app / 95 automatable. New completions: CAPTCHA reuse, JSONP email leak, nested ROT13, score-board route (app-solved); CSRF profile proof confirmed (app scoreboard wants its configured origin).
- **speed**: Juice 428.2s/11170 requests -> 359.4s/7996 (probe cache: 739 hits + 169 coalesced; sink caps for injection modules; browser instrument-once + param dedupe). <=300s browser-on NOT reached: workers=8 was flat (376.9s vs 380.4s at workers=4 in isolated reruns) - serial browser/frontier phases and timing-module floors dominate; slowest modules blind_command 68.6s, blind_sqli 60.0s, command_injection 53.3s (summed runs). Demo 131.6s/2371, recall 24/25, benign 0.
- **missed**: 10 missed: 7 pre-declared exclusions (LLM-backend x3, passkey x2, wallet/mint, Mass Dispel UI gesture) + Leaked API Key and Login Cloud Admin, whose key material lives in the infrastructure/ tree absent from the v20.5.0 release tarball (verified: tarball has no infrastructure/; modules now complete both when the files are served). Suspected-not-proven: Retrieve Blueprint, SSRF, Security Advisory (+ System Prompt Extraction, excluded).
- **artex**: ARTEX publishes no Juice/precision numbers ('judge precision and gates are unmeasured'); no ARTEX run exists to compare against.
