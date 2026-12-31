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
(older v0.3.15/v0.3.30, flagged where historical). zeroday: this repo at
the Phase 13 commit, `BENCHMARKS.md` (Phase 12 real runs), and the test
suite (792 passed, 2 skipped). **No ARTEX run was executed** — ARTEX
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
| 13 | Coverage frontier / termination proof | **Lose** | ARTEX: `coverage_frontier` cells (surface×risk×actor×vector), stagnation counting, retry-once gate vetoing early termination. zeroday: endpoint×module coverage computed + dispatch ordering, but no frontier termination veto. |
| 14 | Dual-graph richness | **Lose** | ARTEX: Postgres asset+exploration graphs, CHECK-constrained state machines, anchors, coverage ledger/frontier tables. zeroday: lite SQLite dual graph (host/service/endpoint/param + goal/intent/fact/finding/coverage + module runs) — same idea, thinner schema. |
| 15 | Skills library | **Lose** | ARTEX: 18 shipped skills with prohibition tables, hard gates, output contracts; selection survives compaction, unlocks MCP tools. zeroday: 4 shipped skills + auto-created/user skills, search-loaded. |
| 16 | Intercept rules (argv-level allow/deny/ask) | **Lose** | ARTEX: DB rules, fail-closed compiler, argv simple-command matcher (pipelines/wrappers/substitutions don't inherit allow), auditable decisions. zeroday: scope + destructive/obfuscated pattern gates + approval; no user rule engine or argv grammar. |
| 17 | Sandbox network enforcement | **Lose** | ARTEX: per-task containers + egress-allowlist proxy checked before recording proxy; DNS pinning at dial time (ADR-002). zeroday: process hygiene sandbox (env/cwd/timeout/approval), explicitly no net namespace or DNS pinning. |
| 18 | MITM recording proxy maturity | **Lose** | ARTEX: go-mitmproxy, HMAC per-task attribution, hash-addressed immutable evidence blobs, evidence-version optimistic lock, offline verify CLI, retention sweep, browser extension ingest. zeroday: loopback proxy (HTTP capture, CONNECT metadata, opt-in MITM), SQLite store, HAR in/out, repeater — functional, less mature. |
| 19 | Capability ledger / chain computation | **Lose** | ARTEX: verified `grants` ledger, `unlocked_chains` shortest paths, unverified grants start no chain. zeroday: exploit chaining + composed chains (leads not executed); no capability ledger. |
| 20 | Cross-worker memory / trace search | **Lose** | ARTEX: workers search sibling traces, resumable worker sessions, platform-synthesized incomplete-fact on worker death. zeroday: knowledge store + graph + learning; no sibling-trace search or synthesized checkpoint. |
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
- **Loses: 9** (aspects 12–20)
- **Ties: 10** (aspects 21–30)
- **Win-or-tie: 21/30 = 70.0%**

That is the honest number today. It is not 97%, and claiming otherwise
would require scoring unverified ARTEX aspects as zeroday wins or
ignoring the planner/graph/skills/intercept/sandbox gaps above.

## The loses, and what closing each takes

1. **Planner** — event-driven wake-ups, persistent todos for serial
   chains, steer/kill mid-run. Largest architectural gap.
2. **Coverage frontier** — (surface×risk×actor×vector) cells with a
   termination veto; zeroday coverage informs dispatch, not stopping.
3. **Dual-graph richness** — state machines, anchors, ledger tables;
   zeroday's lite graph would need schema growth (still SQLite-viable).
4. **Skills** — 4 shipped vs 18, and no compaction-surviving selection
   or MCP unlocking.
5. **Intercept rules** — user allow/deny/ask rules with argv grammar
   and fail-closed compilation.
6. **Sandbox network enforcement** — egress-allowlist proxy + DNS
   pinning; zeroday's sandbox is process hygiene by design.
7. **MITM proxy maturity** — hash-addressed evidence blobs,
   evidence-version locks, offline verify CLI, retention policy.
8. **Capability ledger** — verified grants + computed unlock chains.
9. **Cross-worker trace search** — sibling-trace retrieval and
   platform-synthesized incomplete-facts on worker death.

## Caveats

- ARTEX evidence is a source read, not a run; runtime behavior (model
  quality, actual precision, speed, cost) is unmeasured on that side.
- Café Security findings are against ARTEX v0.3.15/v0.3.30; BaaRai's
  fork has since added sandbox/egress layers. Aspects 9–10 credit
  zeroday for deterministic gates verified in this repo today; if
  current ARTEX source shows equivalent env scrubbing / command-level
  scope checks, re-score those as ties (win-or-tie would fall to
  21/30 → still 70% only if both flip win→tie; wins would drop to 9).
- zeroday's Juice score includes Juice-specific finisher modules
  (pre-existing); it is not a pure generic-scanner number, and
  app-confirmed (65/118) trails proven-mapped (89/118).
- Aspect selection is ours. A buyer weighting planner autonomy or
  sandbox isolation above measured precision would rank ARTEX ahead;
  a buyer weighting reproducible numbers, $0 deterministic runs, and
  install simplicity would rank zeroday ahead.
