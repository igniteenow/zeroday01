# zeroday vs ARTEX — scorecard

Aspect-by-aspect comparison, scored **win / lose / tie** from zeroday's
side, with evidence for both. This is deliberately not a victory lap:
loses are named, and aspects we could not verify on the ARTEX side are
excluded rather than scored as wins.

**Sources.** ARTEX: `docs/research/artex-architecture.md` — a source-level
read of `github.com/BaaRai/ARTEX` @ `main` (v0.7.2+): README,
`docs/ARCHITECTURE.md`, `db/schema.sql`, `agent/planner.go`,
`agent/worker.go`, `intercept/argv.go` + `intercept.go`,
`skills/api-recon/SKILL.md`, `docs/vulnerability-traffic-evidence.md`,
`docs/rsi-lessons.md`, `CHANGELOG.md`, plus Café Security / CSA writeups
(older v0.3.15/v0.3.30, flagged where historical). zeroday: this repo after the scorecard-gap iteration (skills engine,
argv intercept rules, capability ledger, trace search, frontier
termination), `BENCHMARKS.md` (Phase 12 real runs, not rerun for this
iteration), and the test suite (808 passed, 2 skipped). **No ARTEX run was executed** — ARTEX
publishes no Juice Shop or precision numbers to compare against, which
is itself one of the scored aspects. Re-score when ARTEX publishes
numbers or this repo closes a named gap.

**Headline numbers (zeroday, measured):** Juice Shop v20.5.0 fresh
instance, deterministic, $0: 89/118 proven-mapped (75.4%), 65/118
app-confirmed, 86/105 automatable proven; audited precision 68/68
confirmed real (100% on that run); benign fixture 0 confirmed; demo
recall 18/25 planted. ARTEX: Juice harness ships (19-challenge suite)
but no published results; its docs state judge precision/gates are
"unmeasured". On ARTEX's own 19-challenge subset zeroday scored 10/19
app-confirmed, 18/19 proven-mapped.

## Scorecard

| # | Aspect | Verdict | Evidence |
|---|---|---|---|
| 1 | Measured precision (false positives) | **Win** | zeroday: benign fixture 0 confirmed (CI gate), Juice 68/68 audited, precision gate confirmed/lead/hardening. ARTEX: precision "unmeasured" per its docs. |
| 2 | Published benchmark results | **Win** | zeroday: `BENCHMARKS.md`/`benchmarks.json` with date/commit/env, misses listed. ARTEX: harness only, no published Juice/precision results. |
| 3 | Deterministic no-LLM mode | **Win** | zeroday: full hunt with no key, $0/0 tokens, reproducible. ARTEX: planner/workers are LLM sessions; no deterministic mode in the architecture docs. |
| 4 | Install / operational footprint | **Win** | zeroday: Python ≥3.10 + 4 deps, one install script, SQLite state. ARTEX: Go panel + Next.js + PostgreSQL + runner + per-task containers + egress proxy + CA management; install docs dominated by Docker failure modes. |
| 5 | Evidence replay / retest lifecycle | **Win** | zeroday: `zeroday replay <id>` (still-reproducible/fixed/changed, exit codes), `zeroday retest` lifecycle confirmed→fixed→regressed + scheduled regression watch. ARTEX: traffic replay from detail view; no finding-lifecycle retest found in docs read. |
| 6 | Identity-diff authz (BOLA/IDOR proof) | **Win** | zeroday: anon/userA/userB/admin matrix, confirm only on cross-identity exposure, env-ref credentials. ARTEX: scoped negatives per actor exist; no identity-matrix proof tool found. |
| 7 | Built-in OAST canary | **Win** | zeroday: loopback canary listener, per-probe tokens, blind SSRF/XXE confirmed only on callback. ARTEX: `oob_callback` trigger exists; no built-in listener described (external OOB assumed). |
| 8 | Client-grade reporting + tracker exports | **Win** | zeroday: HTML exec summary/CWE/CVSS 3.1/evidence bundles/print CSS + Jira/GitHub/CSV per-confirmed-finding exports. ARTEX: evidence md-zip export + offline verify; client report/tracker exports not in docs read. |
| 9 | Scope gate on actual egress (commands/requests) | **Win** | zeroday: every command/request/browser/proxy/replay/MCP action scope-checked pre-send, obfuscated host forms canonicalized. ARTEX: target gate governs declared targets, "not a sandboxed worker's sockets" (README); Café found scope never checked against executed commands (pre-sandbox). |
| 10 | Secrets hygiene for agent-run commands | **Win** | zeroday: sandbox env scrub (keys never inherited), env-ref config/identities, redaction audit test. ARTEX: Café found model keys/DB password readable by agent commands by default (v0.3.x; sandbox egress since added, env scrub unverified). |
| 11 | Chat TUI (talk normally, hunt live) | **Win** | zeroday: Hermes/Robo-pattern chat, live step feed, approval in chat, deterministic fallback conversation. ARTEX: panel/chat exists (`chat.go`); no deterministic chat or live module feed described. |
| 12 | Planner sophistication | **Lose** | ARTEX: event-driven planner, debounce/quiet mode, per-task TodoStore surviving wake-ups, steer/kill running workers, frontier completeness gate, mutation leases. zeroday: reasoning/decision engines + pivot waves, no mid-run steering or todo chains. |
| 13 | Coverage frontier / termination proof | **Tie** | ARTEX: `coverage_frontier` cells (surface×risk×actor×vector), stagnation counting, retry-once gate vetoing early termination. zeroday: frontier cells (path × risk-module × authenticated actor) seeded at plan, late-discovered paths extend the frontier and veto termination, untested cells dispatched in frontier rounds until empty/budget/round-cap, feed shows frontier size, stalled cells retried once then recorded UNKNOWN. ARTEX stagnation counting has no direct analog; zeroday cell resolution distinguishes tested (requested) from resolved (dispatched, module chose no probe). |
| 14 | Dual-graph richness | **Lose** | ARTEX: Postgres asset+exploration graphs, CHECK-constrained state machines, anchors, coverage ledger/frontier tables. zeroday: lite SQLite dual graph (host/service/endpoint/param + goal/intent/fact/finding/coverage + module runs) — same idea, thinner schema. |
| 15 | Skills library | **Tie** | ARTEX: 18 shipped skills with prohibition tables, hard gates, output contracts; selection survives compaction, unlocks MCP tools. zeroday: 20 builtin structured skills (trigger conditions, procedure steps, modules/tools, success criteria, requires/grants) + auto-created/user skills; decision phase selects by observed surface triggers, boosts the skill's modules in the plan, feed names skill+trigger, outcomes recorded to ledger/graph/knowledge with persisted success stats. No MCP unlocking or compaction-surviving selection — hence tie, not win. |
| 16 | Intercept rules (argv-level allow/deny/ask) | **Tie** | ARTEX: DB rules, fail-closed compiler, argv simple-command matcher (pipelines/wrappers/substitutions don't inherit allow), auditable decisions. zeroday: JSON config rules (`~/.zeroday/intercept_rules.json`, argv-prefix + regex, allow/deny/ask, configurable default), fail-closed compiler (invalid config denies everything), simple-command grammar (pipelines/substitutions never inherit allow, wrappers don't inherit allow but cannot launder deny), builtin deny floor (rm -rf /, secret-file reads, env dump, exfil upload shapes, out-of-scope fetch) no user allow overrides, every decision persisted to the ledger + report. Config file vs ARTEX DB rules — comparable, hence tie. |
| 17 | Sandbox network enforcement | **Lose** | ARTEX: per-task containers + egress-allowlist proxy checked before recording proxy; DNS pinning at dial time (ADR-002). zeroday: process hygiene sandbox (env/cwd/timeout/approval), explicitly no net namespace or DNS pinning. |
| 18 | MITM recording proxy maturity | **Lose** | ARTEX: go-mitmproxy, HMAC per-task attribution, hash-addressed immutable evidence blobs, evidence-version optimistic lock, offline verify CLI, retention sweep, browser extension ingest. zeroday: loopback proxy (HTTP capture, CONNECT metadata, opt-in MITM), SQLite store, HAR in/out, repeater — functional, less mature. |
| 19 | Capability ledger / chain computation | **Tie** | ARTEX: verified `grants` ledger, `unlocked_chains` shortest paths, unverified grants start no chain. zeroday: persisted capability ledger (per-module/per-skill: what was tried, where, outcome, findings/confirmed, across hunts; `zeroday capabilities`/chat `ledger`), verified grants recorded only on confirmed skill outcomes, `unlocked_chains` BFS over skill requires/grants (unverified grants start no chain), plus exploit chaining + composed chains. |
| 20 | Cross-worker memory / trace search | **Tie** | ARTEX: workers search sibling traces, resumable worker sessions, platform-synthesized incomplete-fact on worker death. zeroday: persisted trace events per worker/module/skill/frontier decision, unified search across trace ledger + dual-graph exploration + knowledge findings (`zeroday trace search <query>`, chat), plan phase consults prior traces for the host, identical module+surface+actor dispatches are not repeated, frontier dispatch is untested-cells-only. No resumable worker sessions or synthesized incomplete-fact on worker death — hence tie, not win. |
| 21 | Attack-module breadth | **Tie** | zeroday: 106 registered modules across injection/authz/logic/crypto/browser classes, evidence-bound. ARTEX: workers run Kali tooling + skills (nuclei, playwright, ghidra, RE) — broader tooling, less deterministic module proof. Different shapes, neither clearly ahead. |
| 22 | Browser tool | **Tie** | Both Playwright-based, scope-gated; zeroday adds DOM/JS surface into graph + honest http-fallback degradation; ARTEX has playwright-cli skill + shared browser (same-UID caveat in its README). |
| 23 | MCP server | **Tie** | zeroday: stdio MCP, 12 tools, approval+scope-gated dangerous tools, closed schemas. ARTEX: skills can unlock MCP tools; norma SDK MCP support. Comparable surface. |
| 24 | Web console / dashboard | **Tie** | zeroday: loopback token-auth console (SSE feed, evidence/coverage/traffic/retest) + self-contained dashboard. ARTEX: full Next.js panel over Postgres — richer, heavier. |
| 25 | Parallel workers + noise governor + budgets | **Tie** | Both: bounded parallel workers, per-host token bucket/backoff, token/turn/request budgets with wrap-up. ARTEX adds proxy hot-loop preemption; zeroday adds deterministic result ordering. |
| 26 | Resume / checkpointing | **Tie** | zeroday: module-run records skip covered wave-1 (demo: 21→0 requests), graph-persisted coverage. ARTEX: resumable worker sessions + incomplete-fact checkpoints. Both real, different layers. |
| 27 | Prompt-injection framing | **Tie** | Both: nonce-framed untrusted-output envelopes, goal anchor / scope-never-widens rules, derived content as data. ARTEX's is more elaborate (named fields, todo envelopes); zeroday's gates are deterministic. |
| 28 | Scanner/tool ingest | **Tie** | zeroday: nmap/nuclei/httpx/ffuf ingest, leads-only, into graph. ARTEX: nuclei-scan skill + traffic ingest endpoint. Comparable. |
| 29 | Scheduling / 24-7 operation | **Tie** | zeroday: scheduler + daemon + systemd/cron/Task Scheduler installers, retest watch. ARTEX: task system with budgets/pause/cancel; unattended scheduling not in docs read. Slight zeroday edge, scored tie for lack of ARTEX evidence. |
| 30 | Cross-engagement learning | **Tie** | zeroday: knowledge store, technique outcomes, auto-skills. ARTEX: RSI lessons (rule-based, ≤8 lessons, shadow mode, "support is not causal evidence"). Both primitive; zeroday's is more wired into dispatch. |

## Tally

- **Wins: 11** (aspects 1–11)
- **Loses: 4** (aspects 12, 14, 17, 18)
- **Ties: 15** (aspects 13, 15, 16, 19, 20, 21–30)
- **Win-or-tie: 26/30 = 86.7%**

That is the honest number today. It is not 97%, and claiming otherwise
would require scoring unverified ARTEX aspects as zeroday wins or
ignoring the planner/graph/sandbox/MITM gaps below. The five aspects
that moved lose→tie in this iteration (frontier, skills, intercept,
capability ledger, trace search) are ties, not wins: each closes the
named gap to comparable, with the residual ARTEX edges named in the
rows (MCP skill unlocking, resumable worker sessions, DB-backed rules).

## The loses, and what closing each takes

1. **Planner** — event-driven wake-ups, persistent todos for serial
   chains, steer/kill mid-run. Largest architectural gap.
2. **Dual-graph richness** — state machines, anchors, ledger tables in
   one store; zeroday's graph + capability ledger + trace store are
   three SQLite files with thinner schema than ARTEX's Postgres graphs.
3. **Sandbox network enforcement** — egress-allowlist proxy + DNS
   pinning; zeroday's sandbox is process hygiene by design.
4. **MITM proxy maturity** — hash-addressed evidence blobs,
   evidence-version locks, offline verify CLI, retention policy.

Closed in the scorecard-gap iteration (lose→tie, evidence in the rows
above and `tests/test_scorecard_gaps.py`): coverage-frontier
termination, skills library (4→20 structured, surface-selected),
argv intercept rules, capability ledger + verified grants/unlocked
chains, cross-worker trace search. `BENCHMARKS.md` was not rerun for
this iteration; Juice/precision numbers above are the Phase 12 runs.

## Caveats

- ARTEX evidence is a source read, not a run; runtime behavior (model
  quality, actual precision, speed, cost) is unmeasured on that side.
- Café Security findings are against ARTEX v0.3.15/v0.3.30; BaaRai's
  fork has since added sandbox/egress layers. Aspects 9–10 credit
  zeroday for deterministic gates verified in this repo today; if
  current ARTEX source shows equivalent env scrubbing / command-level
  scope checks, re-score those as ties (win-or-tie would stay
  26/30 (win→tie does not change win-or-tie); wins would drop to 9).
- zeroday's Juice score includes Juice-specific finisher modules
  (pre-existing); it is not a pure generic-scanner number, and
  app-confirmed (65/118) trails proven-mapped (89/118).
- Aspect selection is ours. A buyer weighting planner autonomy or
  sandbox isolation above measured precision would rank ARTEX ahead;
  a buyer weighting reproducible numbers, $0 deterministic runs, and
  install simplicity would rank zeroday ahead.
