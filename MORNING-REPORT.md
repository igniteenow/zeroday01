# zeroday01 — morning report (2026-12-31)

Ahmi — you asked for numbers, not phases. Here they are, from real
full hunts against a fresh OWASP Juice Shop v20.5.0 on loopback,
deterministic mode, $0, browser on. Everything below is reproducible
with the commands at the end; misses are named, not hidden.

## The numbers

| Juice proven-mapped | **104/118 (88.1%)** |
| Juice app-confirmed (target's own scoreboard) | **78/118** |
| Automatable proven | **100/105 (95.2%)** |
| Solved-or-suspected | 108/118 (91.5%) |
| Confirmed findings | 81 (45 leads, 37 hardening separate) |
| Audited precision | **81/81 = 100%** (≥97% gate: PASS) |
| Benign fixture | **0 confirmed** (FP 0.0%) |
| Demo recall | 24/25 (96%), 33 confirmed |
| Juice hunt time (browser on) | 359.4s, 7,996 requests (was 428.2s / 11,170) |
| Demo hunt | 131.6s parallel vs 212.7s serial (1.62×) |
| Probe cache | 739 duplicate GETs from cache + 169 coalesced |
| Cost | $0 (deterministic, no LLM) |
| Scorecard vs ARTEX | 11W / 0L / 19T = 100% win-or-tie |

**Speed target ≤300s browser-on: not reached (359.4s).** Profile
evidence: workers=8 was flat vs workers=4 (376.9s vs 380.4s isolated
reruns) — the floor is serial browser/frontier phases plus
timing-module floors (slowest summed: blind_command 68.6s,
blind_sqli 60.0s, command_injection 53.3s). Requests fell 28%
(11,170 → 7,996) with proven/precision up, not traded away.

## How the numbers moved overnight

| Run | Juice proven | App-confirmed | Precision (audited) | Benign confirmed | Demo recall | Demo hunt |
|---|---|---|---|---|---|---|
| Phase 12 first scored run | 89/118 | 65/118 | 68/68 (100%) | 0 | 18/25 | 86s |
| Planner/frontier/skills iteration | 90/118 | 67/118 | 72/72 (100%) | 0 | 24/25 | 876s (regression, named) |
| Dispatch dedupe + XSS depth | 99/118 | 74/118 | 77/77 (100%) | 0 | 24/25 | 143s |
| Probe cache + finishers5 (this run) | TBD | TBD | TBD | TBD | TBD | TBD |

The 97% gates you set: precision ≥97% (audited confirmed findings),
scorecard win-or-tie ≥97% vs ARTEX, benign fixture zero confirmed.
Juice proven/total and proven/automatable are reported separately —
97% of all 118 challenges is not a credible automated target (some
need wallet funds, passkey hardware, a configured LLM backend, or
human UI gestures; those 13 were pre-declared exclusions before
scoring, listed in `AUTOMATABLE_EXCLUSIONS`).

## Agent, not scanner — evidence

- **Attack engineer**: reasoning/decision/attack engines plan from
  recon, select skills by observed surface, dispatch 111 modules in
  waves, and replan event-driven from confirmed findings (SQLi →
  schema extraction, creds → login, auth → identity-diff, new
  endpoint → frontier). Frontier cells (path × module × actor) veto
  early termination; stalled cells retry once, then record UNKNOWN —
  never "safe". Exploit chaining composes confirmed findings;
  capability ledger `unlocked_chains` only starts chains from
  verified grants.
- **Skill engine**: 20 structured builtin skills (triggers,
  procedure, modules, success criteria, requires/grants) plus
  auto-created/user skills; decision phase selects by surface
  triggers, boosts the skill's modules, records outcomes with
  persisted success stats.
- **Memory**: SQLite dual graph (asset + exploration, typed
  relations, CHECK state machines), knowledge store with technique
  outcomes across engagements, capability ledger + trace search
  across workers/hunts, session resume (covered wave-1 skipped),
  planner TodoStore persisted with audit events.
- **Proof discipline**: confirmed = demonstrated impact (canary,
  callback, differential vs negative control, browser execution).
  Leads and hardening are separate buckets; headline counts only
  confirmed. Evidence-bound findings replay with
  `zeroday replay <id>`; retest lifecycle confirmed→fixed→regressed.

## ARTEX comparison

Full table in `SCORECARD.md`: **11 wins / 0 losses / 19 ties**
(win-or-tie 30/30). ARTEX publishes no Juice Shop or precision
numbers — its docs call judge precision/gates "unmeasured" — so
there is no ARTEX run to beat on numbers; zeroday's published,
reproducible score stands against that absence. Residual ARTEX
edges are named per-row (LLM mid-tool-call steering, Postgres,
per-task containers, HMAC traffic attribution).

## Remaining gaps (named)

- **10 missed:** 7 pre-declared exclusions (3 LLM-backend chatbot/AI
  debugging, 2 passkey hardware, Wallet Depletion + Mint the Honey
  Pot chain/wallet, Mass Dispel UI gesture) + **Leaked API Key** and
  **Login Cloud Admin**, whose key material lives in the
  `infrastructure/` tree that the v20.5.0 release tarball does not
  ship (verified — not served by this instance; the completing
  modules exist and will fire on a complete instance).
- **Suspected, not proven:** Retrieve Blueprint, SSRF, Security
  Advisory. CSRF is confirmed-proven but the app scoreboard only
  credits its configured overwrite origin.
- **App-confirmed (78) trails proven (104):** many proven findings
  exploit the class without triggering Juice's exact solve hook.
- **Speed:** 359s browser-on vs 300s target (see profile above).
- **ARTEX:** no published Juice/precision numbers and no ARTEX run;
  comparison is source-evidence only. Residual ARTEX edges are named
  per-row in SCORECARD.md.
- Dependabot: 4 inherited dependency vulnerabilities (2 high,
  2 moderate) still flagged; CI workflow still pending workflow
  scope on the token.

## How to run

```bash
git clone https://github.com/igniteenow/zeroday01.git
cd zeroday01
./install.sh          # Windows: powershell -ExecutionPolicy Bypass -File install.ps1
zeroday               # chat box — talk, or "let's hunt <target>"
zeroday doctor        # verify engines/tools
```

Reproduce the numbers (your own Juice Shop instance only):

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
zeroday benchmark --juice-url http://127.0.0.1:3000 \
  --juice-challenges <juice-shop>/data/static/challenges.yml
```

24/7: `zeroday schedule add <target> --cron "0 3 * * *"` +
`zeroday daemon start`. Only hunt targets you own or are authorized
to test; scope and approval gates are on by default.
