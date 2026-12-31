# zeroday

An **autonomous, end-to-end web application pentest agent**. One command runs
the whole engagement with no human check-ins: passive recon, stack fingerprinting,
WAF/CDN detection, **research** (the agent looks up what your stack is already
known to suffer from before firing a payload), endpoint enumeration,
evidence-backed vulnerability probing across **12 bug classes / 46 attack
modules**, an **iterative plan → attack → observe → pivot → re-attack loop**,
**exploit chaining** (tiny proven bugs composed into the biggest attack path),
**cross-engagement learning** (it gets measurably better every run), an optional
LLM reasoning layer, and professional reporting (JSON + Markdown + self-contained
HTML) plus a full request/response audit trail.

**Every finding ships a reproducible proof of concept (a ready-to-run `curl`
command), not just an assertion.** A finding is "confirmed" only when the response
demonstrates the flaw — or, for blind/SSRF classes, when an out-of-band canary
proves it — otherwise it is labeled "suspected". Untested bug classes are
reported as **UNKNOWN, never as safe**.

**Precision gate:** every finding is classified before it is shown or counted —
**confirmed** (demonstrated impact; the only class called a vulnerability),
**lead** (unverified signal, severity capped, shown as `LEAD (unverified)`), or
**hardening** (missing headers, fingerprint, redirects to protected paths —
info-level observations, never vulnerabilities). Injection modules run
negative controls (benign + nonexistent-target baselines) so page furniture
cannot confirm a bug. `demo/benign_app.py` is the hardened negative-control
fixture: a correct hunt against it yields **0 confirmed, 0 high/critical**.

## Baby steps — first time? Start here 👣

You talk to zeroday in a chat box, like a person. It greets you, asks what
you're hunting today, chats normally when you don't feel like hunting, and
the moment you say *"let's hunt this target"* it hunts — recon, attack,
findings streaming live, confirmed bugs exploited to proof. Follow these
steps exactly; nothing else is required.

### Step 1 — Get the code

You need **Python 3.10 or newer** and **git**. Then, in any terminal
(Kali, Linux, macOS, or Windows PowerShell):

```bash
git clone https://github.com/igniteenow/zeroday01.git
cd zeroday01
```

### Step 2 — Install (one command)

```bash
# Kali / Linux / macOS:
./install.sh

# Windows (PowerShell):
powershell -ExecutionPolicy Bypass -File install.ps1
```

This creates a `.venv` folder, installs zeroday into it, and verifies the
install. It is safe to re-run any time.

### Step 3 — Verify it works

```bash
# Kali / Linux / macOS:
.venv/bin/zeroday doctor

# Windows (PowerShell):
.venv\Scripts\zeroday.exe doctor
```

`doctor` prints your Python version, which external tools it found, and
whether an LLM brain is configured. "disabled — no key" is **fine** —
see Step 4.

> **Tip:** on Linux/macOS the installer also links `zeroday` into
> `~/.local/bin`, so after installing you can usually just type `zeroday`
> from any folder. If your shell says `command not found`, either use the
> full path `.venv/bin/zeroday` from inside the `zeroday` folder, or add
> `export PATH="$HOME/.local/bin:$PATH"` to your `~/.bashrc` / `~/.zshrc`
> and open a new terminal. On Windows, use `.venv\Scripts\zeroday.exe`
> from inside the folder (or activate the venv first:
> `.venv\Scripts\Activate.ps1`, then plain `zeroday` works).

### Step 4 — (Optional) Give it a brain — bring your own key

**No key is required.** With no LLM configured, zeroday runs in
deterministic mode: the greeting, every hunt/read/report command below,
and the full engine still work. A key adds free-form conversation and an
LLM that picks its own next tools.

Easiest way — run the setup wizard and answer its questions
(name, persona, provider, model, API key). Your key is saved to
`~/.zeroday/config.json` with private permissions:

```bash
zeroday setup        # or: .venv/bin/zeroday setup
```

Or set environment variables instead (these always win over the config
file). Pick **one** provider:

```bash
# DeepSeek
export PENTEST_LLM_PROVIDER=deepseek
export DEEPSEEK_API_KEY="your-key-here"

# Kimi / Moonshot
export PENTEST_LLM_PROVIDER=kimi
export MOONSHOT_API_KEY="your-key-here"     # KIMI_API_KEY also works

# OpenAI
export PENTEST_LLM_PROVIDER=openai
export OPENAI_API_KEY="your-key-here"

# Ollama (local model, no key needed — have Ollama running first)
export PENTEST_LLM_PROVIDER=ollama

# Any other OpenAI-compatible endpoint
export PENTEST_LLM_API_KEY="your-key-here"
export PENTEST_LLM_BASE_URL="https://your-endpoint.example/v1"
export PENTEST_LLM_MODEL="your-model-name"
```

**Optional alloy — two models alternating.** Configure a second model
and the coordinator alternates worker objectives between primary and
secondary (a failed objective retries on the *other* model, with the
proven facts transferred). One model, or none, works exactly as before:

```bash
export PENTEST_LLM_SECONDARY_API_KEY="your-second-key"
export PENTEST_LLM_SECONDARY_BASE_URL="https://your-endpoint.example/v1"
export PENTEST_LLM_SECONDARY_MODEL="your-second-model"
# or secondary_provider / secondary_model / secondary_base_url /
# secondary_api_key_env in ~/.zeroday/config.json
```

On Windows PowerShell, use `$env:DEEPSEEK_API_KEY="your-key-here"` style
instead of `export`. Never paste your key into the chat box — zeroday
reads it from setup/environment only. Run `zeroday doctor` again to
confirm the brain shows as configured (values are never printed).

### Step 5 — Start the agent and just talk

```bash
zeroday              # or: .venv/bin/zeroday   (Windows: .venv\Scripts\zeroday.exe)
```

The chat box opens and greets you: *"Hey — I'm zeroday, healthy and
ready. How can I help you? What are we hunting today?"* Type like you'd
talk to a person and
press **Enter** to send (**Ctrl+J** = new line, **Ctrl+C** = quit,
**Ctrl+L** = clear chat, **Tab** = show/hide the Activity panel):

```
❯ hey, how are you?
❯ no, I'm not in the mood to hunt. let's talk
❯ what can you do?
❯ help
```

### Step 6 — Your first hunt (safe, local, 2 terminals)

zeroday ships an intentionally-vulnerable demo app so you can see a full
hunt without touching anyone else's system. **Only ever hunt targets you
own or have explicit permission to test.**

**Terminal 1** — start the demo target (leave it running):

```bash
cd zeroday01
.venv/bin/python demo/app.py 5001     # Windows: .venv\Scripts\python.exe demo\app.py 5001
```

**Terminal 2** — start zeroday and tell it to hunt:

```bash
cd zeroday01
zeroday
```

Then in the chat box:

```
❯ hey, now let's start hunting on http://127.0.0.1:5001
```

Watch the chat: it reads like a **colleague narrating the hunt** —
plain-English lines for what I'm doing, what I found, and why next
("🗺 Found 67 endpoints and 12 input surfaces…", "🔑 Login found but
no self-register — hand me test credentials…"). Confirmed findings
appear the moment they're proven, severity-colored (🔴 CRITICAL /
🟠 HIGH / 🟡 MEDIUM). Noise never floods chat: leads/hardening are
**grouped** ("⚪ 38 sensitive-path redirects grouped — none exposed"),
module/tool calls collapse to one spinner line + a per-phase summary,
and skill/planner/decision internals go to the **Activity panel**,
which keeps every raw step with durations. A spinner + elapsed timer
+ running tally stays in the status bar. Scroll back anytime with the **mouse wheel, PgUp/PgDn, or
Up/Down** (composer empty); **Home/End** jump to top/bottom. While you
are scrolled up reading, new steps don't yank the view down — the
footer counts them (`▼ N new steps below`) until you return to the
bottom. Clicking/moving the mouse never types into the input.
When it finishes, keep talking in the same chat:

```
❯ summarize findings
❯ now attack injection
❯ report
```

Reports (JSON + Markdown + HTML) are written under `./reports/agent-chat/`
in the folder you launched from. Press **Ctrl+C** in Terminal 1 to stop
the demo app when done.

**SPA/API demo** — a second fixture whose HTML shell has *zero* forms
or links; the whole input surface (login, search, user records) lives
in its JS bundle, like a modern single-page app:

```bash
.venv/bin/python demo/spa_app.py 5002   # Terminal 1
# Terminal 2 chat:  hunt http://127.0.0.1:5002
```

### Step 6b — Just say "hunt it": it decides, then reports Hermes-style

You do not have to drive it step by step. A vague order is enough:

```
❯ hunt https://your-authorized-target.example
```

**It decides itself** — and says each decision out loud as
`Deciding: X because Y (confidence …, EV …); skipping Z because …`:

- **Scope**: a bare domain starts **exact-host first**. Deciding never
  widens authorization; to include subdomains say so explicitly
  (e.g. `scope: include subdomains` / pin the scope first).
- **Recon order, specialists, hypotheses**: ordered by expected value
  (impact × confidence ÷ cost) from what recon actually proved;
  recon/surface narration comes before the validator/chainer, and
  parallel specialist work is labelled `[parallel …]`.
- **Pivot/stop**: when a surface is stuck it pivots itself; when the
  blocker truly needs a human (a second account, a token, scope) it
  says so — then pivots to the next-best surface that needs no human
  instead of stopping, unless you said `then stop`.
- **Slow external tools** (nmap/whatweb/nuclei/ffuf) have hard caps
  (60/45/120/90s) inside one 180s budget, heartbeat narration naming
  the tool + elapsed time, and an explicit
  `Deciding: abandoning nuclei after 120s …` line — never a silent
  freeze. Override with `ZERODAY_TOOL_TIMEOUT` /
  `ZERODAY_TOOLCHAIN_BUDGET` (seconds).
- Ask `❯ why did you do that` or `❯ why did you stop` anytime —
  answered from the decision log (also in Activity/trace/graph).

**The final report is Hermes-structured**, in chat and in the
evidence file (`*.hermes.md` beside the Markdown report):

```
Hunt done. Here's the state, tight and evidence-backed.
WHAT I DID
CONFIRMED (live, right now)   ← numbered, stable IDs + dates, proof only
NEW SINCE LAST SESSION        ← real snapshot delta (or honest
                                 "first session — no delta")
THE ONE BLOCKER               ← highest-value untested lead, the exact
                                 question, and what's needed
Full evidence + delta: `…hermes.md`
One ask: (a) …, or (b) …?
Self-improvement review: Skill '<name>' patched (references/<case>.md)
Session: edited 1 file · read 3 skills · ran 38 commands · … requests
```

Leads/hardening are **aggregated counts only** — never a flood, and
never called vulnerabilities until proven. The `Session:` line counts
only work that actually ran (unknown categories are omitted, never
invented). After each hunt the agent patches its own skill notes with
the lessons + a case-study reference under
`~/.zeroday/skills/<name>/` (`SKILL.md` version-bumped,
`references/<case>.md`, append-only `history.jsonl` — builtin skills
are never overwritten), and the next hunt visibly recalls that lesson
before probing.

### Step 7 — Point it at code and other work

Same chat box, plain English:

```
❯ read the source in ./demo
❯ audit ./demo
❯ read ./demo/app.py
❯ read that file
❯ recon http://127.0.0.1:5001
❯ schedule http://127.0.0.1:5001 every 2h
❯ jobs
❯ doctor
❯ skills
❯ stop
```

`stop` cancels a running task. For a real target you are authorized to
test: `❯ let's hunt https://your-authorized-target.example`.

### Step 7b — Talk to it like a pentester (exact phrases that work)

Copy-paste these into the chat box (swap in a target you own or are
authorized to test). A work order is never treated as small talk, even
when it starts with "hey":

```
❯ Hey We are going to hunt on only microsoft.com and that is the only domain allowed so you need to thoroughly download the har file and go through all of that and also make sure if you can deeply run a hunt on it without ignoring a single gap or anything
❯ only example.com, download the HAR from https://example.com/cap.har and hunt deep
❯ start recon on http://127.0.0.1:5001
❯ enumerate subdomains of example.com
❯ fuzz directories on http://127.0.0.1:5001
❯ port scan 127.0.0.1
❯ check live hosts · collect urls for example.com · look at the subdomains · look at live targets
❯ extract endpoints from JS on http://127.0.0.1:5001 · find parameters on http://127.0.0.1:5001/search
❯ fingerprint http://127.0.0.1:5001 · plan of attack for example.com · what would you check next
❯ download https://example.com/app.js · visit https://example.com/login · import capture.har
❯ install ffuf dry run · install ffuf · tool status · is ffuf installed
❯ write probe.py with content: print(1) · run python code: print(6*7)
❯ what are you doing · where did you stop · why did you stop · are you stuck
❯ only example.com · scope is example.com, include subdomains · don't touch admin.example.com · clear scope
```

What to expect: `only <host>` pins **exact-host scope** (subdomains
excluded, reported passive-only, never probed, until you say
`include subdomains`). **Your order is authorization** — a multi-part
order becomes a visible plan and then **starts immediately** (default
`autonomous` approval mode; no "reply yes" baby gate). Only genuinely
dangerous or out-of-scope actions ask, inline, once. Status questions
answer from the persistent task record, even after a restart.
`install <tool> dry run` shows the exact fixed command for your OS and
runs nothing; plain `install <tool>` (your order) runs it and verifies
the installed version. Say `approval mode` any time to see/change how
often it asks (table below).

### Step 8 — Run it 24/7 (autonomous, on a schedule)

zeroday can hunt on a clock while you sleep. You schedule only targets you
are authorized to test — that authorization is recorded with the job, and
the scheduler never widens scope on its own.

```bash
# Schedule recurring hunts (interval OR cron expression):
zeroday schedule add http://127.0.0.1:5001 --every 2h
zeroday schedule add https://your-authorized-target.example --cron "0 3 * * *"
zeroday schedule list            # ids, schedule, last status, run count
zeroday schedule cancel <id>     # stop a job

# Start the 24/7 daemon (detached; PID + log under ~/.zeroday/):
zeroday daemon start
zeroday daemon status
zeroday daemon stop
```

Jobs live in `~/.zeroday/jobs.json`, survive restarts, keep run history and
report paths, and back off automatically if a target keeps failing. In the
chat box the same thing is: `schedule <url> every 2h`, `jobs`,
`cancel job <id>`.

**Survive reboots** — pick your OS:

| OS | One command |
|---|---|
| Kali / Ubuntu / Debian / Red Hat / Fedora (systemd) | `./scripts/service/install-systemd.sh` |
| Any Linux/macOS (cron) | paste the line from `scripts/service/zeroday.cron` into `crontab -e` |
| Windows (Task Scheduler) | `powershell -ExecutionPolicy Bypass -File scripts\service\install-windows-task.ps1` |

### Step 9 — Replay a finding (prove it still exists, or prove it's fixed)

Every confirmed finding is **evidence-bound**: the report stores the exact
payload request/response that proved it, plus the baseline and
negative-control request/response where captured, a verbatim evidence quote
checked against the stored response body, and a stable ID like
`ZD-1a2b3c4d5e6f`. Secrets (Authorization/Cookie/API keys) are redacted in
everything stored. To re-test a finding later — after a patch, in a review:

```bash
# 1. Hunt the demo (Step 6), then list findings in chat to see the IDs:
#    ❯ summarize findings        →  1. [critical] SQL injection … `ZD-…`

# 2. Replay by stable ID (newest report is found automatically),
#    or point at a specific report:
zeroday replay ZD-1a2b3c4d5e6f
zeroday replay ZD-1a2b3c4d5e6f --report reports/zeroday-<timestamp>.json

# 3. Or replay against the patched/staging copy (same path, new origin):
zeroday replay ZD-1a2b3c4d5e6f --target http://127.0.0.1:5002
```

In the chat box the same thing is: `❯ replay finding 1`.

You get a live feed and one honest verdict: **still-reproducible** (the
evidence quote came back), **fixed** (target answers normally, proof gone),
or **changed** (endpoint gone / 5xx / unrelated — no honest call possible).
Exit codes: `0` still-reproducible, `1` fixed, `2` changed/error — so CI
can gate on it. Replay is scope-gated to the report target (or `--target`
origin) and asks for approval before re-sending a payload to any
non-loopback host (`--yes` skips the prompt; only for targets you are
authorized to test).

### Step 10 — The canary (blind SSRF/XXE proof)

Some bugs are **blind**: the server fetches a URL or resolves an XML entity
but shows you nothing back. zeroday proves those with a built-in **OAST
canary** — a tiny listener on `127.0.0.1` that hands every probe a unique
unguessable token URL. If the target itself phones home with that exact
token, the live feed shows `🪤 canary callback received` and the finding is
**confirmed**. No callback = it stays an unverified lead. Never a guess.

It starts automatically during a hunt — nothing to configure for local
targets (the demo's SSRF is confirmed this way). Check it any time:

```bash
zeroday oast status     # listener, base URL, probes/callbacks
zeroday oast serve      # standalone canary (Ctrl+C stops)
# in the chat box:  ❯ canary status
```

For a real (authorized) remote target, the canary must be reachable from
the target: run `zeroday oast serve --port 8899`, expose that loopback port
through your own tunnel/reverse proxy, and tell zeroday the public base:

```bash
export ZERODAY_OAST_BASE_URL="https://canary.your-domain.example"
export ZERODAY_OAST_PORT=8899        # optional: pin the loopback port
# ZERODAY_OAST=off                   # disable (blind classes stay leads)
```

The listener itself only ever binds `127.0.0.1` — exposing it is your
explicit choice. Legacy `PENTEST_CALLBACK_URL` still works as the base URL.

### Step 11 — Identity diff (prove BOLA/IDOR across users)

Some bugs only show up when you compare users: user B reading user A's
private record, or a logged-out visitor reading data that needs a login.
zeroday replays the same requests as **anon / userA / userB / admin** and
diffs the answers. It confirms BOLA/IDOR **only** when one identity
actually receives another identity's private data — identical public
pages and `401`/`403` for non-owners are never flagged.

You need test accounts you own. Credentials come from environment
variables only (never typed into chat, never stored in reports):

```bash
# 1. Start the identity-diff demo target (Terminal 1, leave it running):
.venv/bin/python demo/authz_app.py 5003

# 2. In Terminal 2, point zeroday at the demo's fake test accounts.
#    A "marker" is the email/username as it appears in that user's own
#    private data — it is what turns a diff into proof.
export ZERODAY_ID_USERA_COOKIE="session=usera-demo-session"
export ZERODAY_ID_USERA_MARKER="alice@example.test"
export ZERODAY_ID_USERB_COOKIE="session=userb-demo-session"
export ZERODAY_ID_USERB_MARKER="bob@example.test"
export ZERODAY_ID_ADMIN_COOKIE="session=admin-demo-session"
export ZERODAY_ID_ADMIN_MARKER="admin@example.test"

# 3. Check what is configured (names only — values are never shown):
zeroday identities

# 4. Run the matrix. Exit 1 = a confirmed authz finding, 0 = clean:
zeroday authz-matrix http://127.0.0.1:5003 \
  --endpoint /api/users/1 --endpoint /api/users/2 \
  --endpoint /api/public --endpoint /api/private/notes/1
#    → userB reading alice's record and anon reading her private note
#      are CONFIRMED; bob's protected record and the public page are not.

# Or replay a whole hunt report's endpoint/finding requests:
zeroday authz-matrix reports/zeroday-<timestamp>.json
# In the chat box the same thing is:  ❯ identity diff   (or: authz matrix)
```

For a real target you are authorized to test, use your own test
accounts the same way (`ZERODAY_ID_USERA_AUTHORIZATION="Bearer …"` also
works, as do custom names via `ZERODAY_IDENTITIES`). Non-loopback
targets ask for approval first (`--yes` skips the prompt). If two users
get identical sensitive data but you set no markers, zeroday reports a
**lead**, not a confirmed finding — set the markers and re-run to prove
whose data it is. Config files may hold env-var *names*
(`{"identities": {"userA": {"cookie_env": "MY_COOKIE"}}}` in
`~/.zeroday/config.json`), never credential values.

### Step 12 — Coverage, the dual graph, and resuming a hunt

zeroday remembers what it has actually tested. Every hunt writes a
**dual graph** to `~/.zeroday/graph.db` (one SQLite file, no server):

- **Asset graph** — host → service → endpoint → parameter nodes from
  recon/enumeration, deduped automatically.
- **Exploration graph** — the hunt goal, one intent per planned module,
  facts (fingerprint, enumeration), findings anchored to their
  endpoint, and a coverage record for every endpoint+module pair tested.

Coverage is computed from that graph — tested endpoint×module cells
over the full grid — and shown live in the feed (`🗺 coverage 42% …`)
and in every report. Check it any time, no hunt needed:

```bash
zeroday coverage http://127.0.0.1:5001   # coverage % + least-covered endpoints
zeroday graph http://127.0.0.1:5001      # nodes, edges, hunts, findings
zeroday coverage --json                  # machine-readable (all targets)
# In the chat box:  ❯ coverage     ❯ graph
```

**Resume** a hunt instead of starting over — already-covered
endpoint+module pairs are skipped and untested surface goes first:

```bash
zeroday http://127.0.0.1:5001 --resume
# In the chat box:  ❯ resume hunt
```

Even without `--resume`, dispatch is coverage-driven: modules with the
most untested surface run first (plan order breaks ties, so runs stay
deterministic). Options: `--graph-db PATH` (or `ZERODAY_GRAPH_DB`) moves
the graph file; `--no-graph` / `ZERODAY_GRAPH=off` disables graph
writes. Credentials and evidence bodies never enter the graph —
findings are stored as title/severity/stable-ID anchored to an endpoint.

### Step 13 — Retest everything (did the fix stick? did it regress?)

Replay (Step 9) checks one finding. **Retest** replays *every confirmed
finding* in a hunt report and gives each one a verdict:
**still-vulnerable** (proof came back), **fixed** (target answers
normally, proof gone), **changed** (endpoint moved — no honest call), or
**error** (couldn't run — never counted as fixed). Leads and hardening
notes are skipped; only confirmed findings have a lifecycle.

```bash
# 1. Hunt first (Step 6) so you have a report, then retest it:
zeroday retest reports/zeroday-<timestamp>.json

# 2. Or retest against the patched/staging copy (same paths, new origin):
zeroday retest reports/zeroday-<timestamp>.json --target http://127.0.0.1:5002
#    In the chat box the same thing is:  ❯ retest
```

Each run writes a retest report (JSON + Markdown) under
`./reports/retest/` and updates the lifecycle in
`~/.zeroday/retest/state.json`: **confirmed → fixed → regressed**. If a
finding you already fixed comes back, the feed shouts
`⚠ REGRESSION — was fixed, proof is back`. Exit codes for CI:
`0` everything fixed, `1` something is still-vulnerable/regressed,
`2` changed/error (no honest all-clear). Non-loopback targets ask for
approval first (`--yes` skips the prompt; authorized targets only), and
scope never widens beyond the report target or the `--target` origin.

**Watch for regressions 24/7** — schedule the retest and let the daemon
run it (Step 8):

```bash
zeroday schedule add --retest reports/zeroday-<timestamp>.json --every 24h
zeroday schedule add --retest reports/zeroday-<timestamp>.json \
  --target https://staging.example --cron "0 3 * * *"
zeroday daemon start        # retests on the clock, reports in ./reports/scheduled
# In the chat box:  ❯ schedule retest every 24h     ❯ jobs
```

### Step 14 — Speed, noise, and budgets (workers + governor + caps)

Hunts run through a **coordinator + short-lived objective workers**
(XBOW shape): each worker gets ONE narrow objective (a bug class on a
surface slice), a fresh context containing only that objective and the
proven facts so far, and hard step/time/request budgets — then it
retires. A failed objective is retried by a *fresh* worker taking a
different path with the proven facts attached. Discovery proposes;
a separate **validator stage** (gate + negative control, replay when
verification is on) decides what is confirmed. With two models
configured (Step 4 alloy), objectives alternate between them.

**4 workers run in parallel** by default (`--workers N`). That does
*not* mean 4× the noise: every worker shares one **noise governor** — a
per-host rate limit (default `--rate 0.15`, i.e. ~6.7 requests/sec, with
a small burst allowance and jitter so probes don't march in lockstep).
If the target answers **429/503**, the governor backs that host off
exponentially and honours `Retry-After`. Timing/browser/raw-socket
modules (race, smuggling, DOM XSS) are always serialized — their proof
depends on undisturbed timing. Results are assembled in plan order, so
parallel and serial hunts report the same findings in the same order.

Cap a hunt with **budgets** — when one is hit, zeroday stops dispatching
new work and wraps up with a full report showing exactly what was spent
(untested surface is reported UNKNOWN, never safe):

```bash
# Faster/quieter, with hard caps (authorized targets only):
zeroday http://127.0.0.1:5001 --workers 4 --rate 10/s --burst 5
zeroday http://127.0.0.1:5001 --max-requests 500 --max-time 10m
zeroday http://127.0.0.1:5001 --max-tokens 20000   # LLM cap; brain
#                                                  # degrades to
#                                                  # deterministic
zeroday http://127.0.0.1:5001 --workers 1          # classic serial
zeroday http://127.0.0.1:5001 --rate 0             # unlimited rate
#                                                  # (your own demo)
```

`--rate` accepts seconds-between-requests (`0.15`, the old meaning) or
requests/sec with a suffix (`10/s`). `--jitter 0` disables jitter.
The live feed shows governor backoffs (`🐌 … backing off`) and budget
usage (`💰 budget: requests … · time … · tokens …`), and every report
has a "Budget, noise governor, parallelism" section. In the chat box:

```text
❯ set budget max-requests 500 max-time 10m workers 4 rate 10/s
❯ budget
❯ hunt http://127.0.0.1:5001 workers 2 max-requests 100
```

### Step 15 — Recording proxy, HAR, and the repeater (Burp-shaped capture)

zeroday can sit between your browser and an authorized target, record what
you browse, and let you edit + resend any captured request — with the same
rules as everywhere else: **scope never widens, secrets are redacted before
anything is stored, and TLS verification is never switched off.**

**Terminal 1** — start the proxy for your target (loopback only, port 8080):

```bash
zeroday proxy --target http://127.0.0.1:5001
# a real authorized target, plus one explicit extra host your app needs:
zeroday proxy --target https://your-authorized-target.example \
  --allow-host api.your-authorized-target.example
```

**Terminal 2 / your browser** — set the browser's HTTP *and* HTTPS proxy to
`127.0.0.1:8080`, then browse the target normally. In-scope requests are
forwarded and recorded; anything out of scope gets `403` (recorded as
blocked, never forwarded). Plain HTTP is recorded in full. HTTPS is a
`CONNECT` tunnel by default — only metadata (host, bytes, duration) is
recorded, the contents stay encrypted and zeroday says so.

Want HTTPS contents? Opt in explicitly — zeroday mints a **local CA**
(`~/.zeroday/proxy-ca/`, needs the `openssl` binary; `zeroday doctor` tells
you if it's available). Trust that one CA certificate in your browser, and
only there:

```bash
zeroday proxy --target https://your-authorized-target.example --mitm
# prints the CA path to trust; upstream TLS is still verified against the
# real server — a bad upstream certificate is a recorded 502, never a
# silent downgrade. HTTP/1.1 only; certificate pinning / mTLS will fail.
# Lab PKI? --upstream-ca lab-ca.pem verifies against your CA bundle.
```

Then look at what you captured, and resend one request edited:

```bash
zeroday traffic                  # numbered exchanges, newest first
zeroday traffic show 3           # one exchange in detail (redacted)
zeroday repeater 3               # resend #3 as captured, diff vs original
zeroday repeater 3 --method POST --body 'id=2' --header 'X-Test: 1'
zeroday repeater 3 --edit        # open $EDITOR on the raw request
zeroday repeater https://your-authorized-target.example/api/users/1 --yes
```

Stored Authorization/Cookie values are redacted at capture, so a resend
**cannot** replay your session by itself — zeroday drops the redacted
header, warns you, and you add a fresh one with `--header 'Cookie: …'` if
you want an authenticated resend (used once on the wire, stored redacted
again). Editing the URL to a different host is refused by the scope gate;
non-loopback resends ask for approval (`--yes` skips, authorized targets
only).

Already have a capture from browser devtools / Burp? Import it — importing
sends nothing, secrets are redacted on the way in, and the endpoints/params
feed the dual graph and your next hunt's enumeration:

```bash
zeroday har import capture.har --target https://your-authorized-target.example
zeroday har export out.har       # everything recorded, still redacted
```

In the chat box the same thing is: `traffic`, `repeater`, and
`replay exchange 3`. Captured endpoints also merge into enumeration on the
next hunt of that target automatically.

### Step 16 — Browse it in a real browser (DOM + JS surface)

Some surface only exists after JavaScript runs: `fetch()` calls, SPA routes,
forms built by a framework. zeroday can open an authorized page in headless
Chromium, extract links/forms/scripts/JS endpoints, screenshot it, and feed
everything into the graph + traffic store so the next hunt attacks what the
browser saw:

```bash
zeroday browser status           # is Playwright/Chromium installed?
zeroday browser http://127.0.0.1:5001
zeroday browser https://your-authorized-target.example --yes
zeroday browser http://127.0.0.1:5001 --identity userA   # logged-in session
zeroday browser http://127.0.0.1:5001 --dom-xss          # + DOM XSS probe
```

In chat: `browse http://127.0.0.1:5001`, `browser status`.

The rules hold on the wire: the URL must be in scope, every subresource the
page tries to load is checked (out-of-scope hosts are blocked and named,
never loaded — a tracker or CDN cannot widen scope), non-loopback browsing
asks for approval, TLS verification stays **on**, and `--identity` sessions
come from the same `ZERODAY_ID_*` env vars as identity diff (values go to
the browser only, never printed or stored). Screenshots land in
`~/.zeroday/browser/`.

**No browser installed?** Playwright is an optional extra. `zeroday doctor`
and `zeroday browser status` tell you exactly what's missing:

```bash
.venv/bin/pip install 'zeroday[browser]'
.venv/bin/playwright install chromium
```

Until then, `zeroday browser` degrades honestly: a verified-TLS HTTP fetch
with the same DOM extraction, labeled `http-fallback`, **JS NOT executed**,
no screenshot, client-side surface reported UNKNOWN — never as safe. Hunts
keep running either way; only browser-execution proof (DOM XSS) waits for a
real Chromium.

### Step 17 — Feed it other scanners, and drive it from an MCP client

Already ran nmap / nuclei / httpx / ffuf? Don't throw that work away —
ingest it. zeroday reads the file, puts hosts/services/endpoints/facts
into the dual graph (so the next hunt's enumeration and coverage see
that surface), and files scanner hits as **leads only**:

```bash
nmap -oX scan.xml 127.0.0.1
nuclei -u http://127.0.0.1:5001 -jsonl -o nuclei.jsonl
httpx -l hosts.txt -json -o httpx.jsonl
ffuf -u http://127.0.0.1:5001/FUZZ -w words.txt -of json -o ffuf.json

zeroday ingest scan.xml                      # format auto-detected
zeroday ingest nuclei.jsonl --target http://127.0.0.1:5001
zeroday ingest ffuf.json --format ffuf --json
zeroday coverage http://127.0.0.1:5001       # ingested surface counts
```

The rules: ingest **sends nothing**, a scanner's say-so is **never
auto-confirmed** (even a critical nuclei hit with proof-shaped output
lands as `LEAD (unverified)`, severity capped — zeroday confirms only
what zeroday demonstrates), and `--target` scopes which hosts get
graphed — out-of-scope records are skipped and counted, scope never
widens. Then hunt the target and the leads get verified or dropped.

Want another AI tool to drive zeroday? It is an **MCP server** over
stdio (JSON-RPC, no extra install). Point your MCP client at:

```bash
zeroday mcp        # stdio; stdout is JSON-RPC only, logs on stderr
# client config equivalent: command "zeroday", args ["mcp"]
# pin state if you like: zeroday mcp --graph-db ~/.zeroday/graph.db \
#   --traffic-db ~/.zeroday/traffic/traffic.db --report reports/zeroday-<ts>.json
```

Tools: `hunt`, `coverage`, `graph`, `findings`, `replay`, `retest`,
`identities`, `authz_matrix`, `traffic`, `oast_status`, `doctor`,
`ingest` — each with a documented schema. Read tools send nothing and
never expose credential values. Dangerous tools (`hunt`, `replay`,
`retest`, `authz_matrix`, `ingest`) refuse unless the call carries
**`approval: true` and an explicit scope `target`** you are authorized
to test; a loopback scope refuses non-loopback `allow_hosts`. No
approval, no packets — the refusal is an error result, not a prompt
the model can talk its way around.

### Step 18 — The web console (dashboard in your browser, local only)

Prefer clicking to typing? Start the console and open the URL it
prints (the token in it is your key — it is generated fresh each
launch and never leaves your machine):

```bash
zeroday console                  # http://127.0.0.1:8765/?token=…
zeroday console --port 9000 --report reports/zeroday-<timestamp>.json
# Ctrl+C stops it
```

You get a dark operations page — no internet needed, no external
assets: **dashboard** (confirmed / leads / hardening, coverage,
traffic, retest), a **live feed** of every hunt step as it happens,
**findings with their evidence bundles** (payload / baseline /
negative control, quote, hash), **coverage + dual graph**, **traffic**,
and the **retest lifecycle**. From the same page you can start a hunt,
retest confirmed findings, or replay one finding by its `ZD-…` id.

The safety rules are the same as everywhere else, enforced in code:
the console **binds loopback only** (`--host 0.0.0.0` is refused —
it serves evidence and can start hunts, so it is never exposed to
your network), every read needs the **token**, and every action
additionally needs the token header plus the **"I am authorized"
approval checkbox and an explicit scope target**. One job runs at a
time; scope never widens. Don't share the token URL — anyone holding
it on your machine can drive the console until you stop it.

### Approval modes — your order is authorization

Hermes/OpenClaw-style modes. Default is **autonomous**: in-scope
hunt/recon/enumerate/fuzz/download/visit/browse/retest, workspace
writes, sandboxed code and safe shell commands run immediately — you
ordered them. Approval appears **only mid-work, for genuinely
dangerous or out-of-scope actions**: destructive shell patterns
(`rm -rf /`, `dd` to a device, `mkfs`, shutdown, `curl|sh`, reading
`~/.ssh`/`.aws`/`.env`), script-via-`-c`/`-e` inline execution,
`curl` POST to an external host, out-of-scope expansion, external
data send, planner kill, proxy rule change, write outside the
workspace, graph export to an explicit path. The scope gate is always
enforced in code — approval never widens active probing.

| Mode | Behavior | Set it |
|---|---|---|
| `autonomous` (default) | order = authorization; only dangerous/out-of-scope asks | `approval mode autonomous` |
| `smart` | same, plus agent-initiated code/install asks | `approval mode smart` |
| `manual` | asks before everything (old behavior, opt-in) | `approval mode manual` |

Exact phrases: `approval mode` (show current),
`approval mode autonomous|smart|manual`, `/yolo` (toggle
autonomous↔smart). CLI: `zeroday agent-chat --approval-mode smart`,
`zeroday agent-chat --yolo` (`--no-approval` still works = autonomous).
Env: `ZERODAY_APPROVAL_MODE=smart`. The mode persists in the session
and shows in the status bar (`◆ approvals — autonomous (dangerous
only)`).

A dangerous **command** gets the Hermes inline box — command preview,
reason, then `1 Allow once · 2 Allow for this session · 3 Add to
permanent allowlist · 4 Deny · 5 Show full command` (↑↓/number +
Enter; `y`/`n` also work; countdown auto-denies). Session allowlist
lives in memory; permanent allowlist persists to
`~/.zeroday/allowlist.json`. After allowing, the line shows
`# allowed for session` / `# allowed permanently` and work continues.
Other dangerous actions are one line:
`⚠ Dangerous: <detail> — [y] run once · [n] skip` — never duplicated
in Activity.

### The Hermes shell + five agents

Startup is a boxed panel (ASCII mark, model/provider, **Available
Tools** with real names, **Available Skills** grouped by category,
counts, approvals mode, `/help`) and one welcome line — **no Activity
side pane** (press `F2` to toggle it). While working: rotating status
(`Working…/formulating…/ruminating…/brainstorming…/reasoning…` +
elapsed), hint `Type to redirect this turn · Tab queues it for after`,
footer `model · ctx bar % · ~tokens · elapsed · cwd (branch) | enter
interrupt · tab queue · ctrl+c stop`, right-aligned task title.
**Enter** mid-turn redirects (cooperative cancel, new instruction
runs); **Tab** queues for after. Tool work shows as compact lines
(`Skill <name> 0.1s`, `$ ls … + 2 commands 0.1s`, `Read file 1.0s`,
`Search q 1.0s`) with narration paragraphs between batches.

Every hunt wave runs **five specialized agents together** under the
coordinator — `recon`, `surface` (API/JS/params), `auth` (session/
JWT/access), `injection` (injection/XSS/file/SSRF) and
`validator` (confirm-or-kill + chaining) — each with its own
objective, tool subset, fresh context, budget and narration lines
(`Agent auth: probing session handling…`). Say `five agents` for the
roster. Before probing, the agent recalls **prior work** for the
target (graph/ledger/reports/lessons/findings), revalidates prior
confirmed findings (still-live/fixed + age), and diffs **snapshots**
(config files like `appsettings.json`, GraphQL schema, endpoint
inventory, JS hashes — stored with timestamp+hash+size): "what's new
and why it matters", then hunts the fresh surface first.

Out of box, beyond prewritten modules: when a hypothesis has **no
fitting module**, the agent builds a probe tool (LLM-written, or
deterministic template), sandbox-runs it scope-gated through the
dangerous classifier, validates with a negative control, saves it to
`~/.zeroday/tools/` + a skill entry, and **reuses** it next hunt. Try:
`build a probe tool for http://127.0.0.1:5001/search param q`.

**Whitebox** — read every line: `whitebox ./app`,
`whitebox https://github.com/owner/repo` (clone), or
`whitebox capture.har`. Chunked full read with honest coverage %
(skipped binary/vendor/oversize files listed), LLM-coordinated
analysis with deterministic taint/source-sink fallback, `file:line`
evidence, secrets redacted, and dynamic route→probe confirmation
against a running target where possible (source-only stays
*suspected*, never confirmed on reading alone).

### Troubleshooting

| Problem | Fix |
|---|---|
| `zeroday: command not found` | You're outside the venv/PATH. From the repo folder use `.venv/bin/zeroday` (Windows: `.venv\Scripts\zeroday.exe`), or activate the venv: `source .venv/bin/activate` (Windows: `.venv\Scripts\Activate.ps1`), then `zeroday`. On Linux/macOS also check `~/.local/bin` is on your PATH (Step 3 tip). |
| `Python 3.10+ not found` during install | Install Python 3.10+ from https://python.org (Windows: tick "Add to PATH"), open a new terminal, re-run the installer. |
| It says no API key / deterministic mode | That's normal and fully functional. Add a brain any time with `zeroday setup` or the env vars in Step 4, then restart zeroday. |
| Chat answers feel limited without a key | Free-form conversation needs an LLM (Step 4). All hunt/read/report commands work without one. |
| Hunt of a real site asks for approval | Only in `manual` mode, or for a dangerous/out-of-scope step. Check `approval mode`; default `autonomous` runs your order. Only hunt targets you own or have explicit permission to test. |
| Demo hunt finds nothing / connection refused | The demo app isn't running. Start it in Terminal 1 (Step 6) and check it says it's serving on port 5001, then hunt again. |
| Something looks broken | Run `zeroday doctor` and read its output; re-running `./install.sh` is safe and fixes most install issues. |

That's it — you're deployed. The rest of this README is the deep dive.

## Quickstart (5 minutes, zero config)

```bash
git clone https://github.com/igniteenow/zeroday01.git
cd zeroday01

# one-command install (finds Python, creates the venv, installs, verifies)
./install.sh        # Windows: powershell -ExecutionPolicy Bypass -File install.ps1

# then just run the agent — no flags, no commands:
.venv/bin/zeroday   # Windows: .venv\Scripts\zeroday.exe
```

A bare `zeroday` opens the **operations deck** — a chat-driven terminal UI
(phosphor-on-black, severity-colored live findings panel, 24/7 scheduler).
Talk to it; it hunts:

```
❯ hunt http://127.0.0.1:3000          # full autonomous engagement
❯ /schedule http://target every 2h    # 24/7 recurring watch
❯ /jobs · /status · /help             # the rest
```

![zeroday operations deck](docs/deck.png)

**24/7 headless:** `.venv/bin/zeroday --daemon` runs every job in
`~/.zeroday/jobs.json` forever — hunts are subprocesses, so a crashed hunt
never kills the daemon.

**One-shot modes:** `--fleet` (short-lived parallel workers, ~19× fewer
requests), `--source ./repo` (white-box campaign), `--classic` (original
chat shell).

<details><summary>Classic shell quickstart</summary>

The first classic run asks three questions (agent name, persona, optional LLM
brain), saves them to `~/.zeroday/config.json`:

```
what are we hunting? (target URL) http://127.0.0.1:3000
nightwatch> start hunting, focus on injection
nightwatch> show me what you found
nightwatch> stop
```
</details>

Prefer flags? Everything is still there: `zeroday <target>` (one-shot
pipeline), `zeroday <target> --focus injection` (deep-target one class),
`zeroday --interactive <target>` (chat with a preloaded target),
`zeroday doctor` (environment self-check).

Prove it end-to-end against the bundled intentionally-vulnerable demo app:

```bash
.venv/bin/python demo/app.py 5001 &          # serves http://127.0.0.1:5001
.venv/bin/zeroday http://127.0.0.1:5001 --depth 1 --out ./reports

# open the report
#   reports/zeroday-<timestamp>.dashboard.html — filterable ARTEX-style dashboard
#   reports/zeroday-<timestamp>.html           — human report
#   reports/zeroday-<timestamp>.json           — machine-readable (dashboard input)
#   reports/zeroday-<timestamp>.md             — markdown report
```

No API keys needed — with no LLM configured the agent runs in fully
deterministic mode and still produces a complete, evidence-backed report.
Against your own authorized target, just replace the URL:

```bash
uv run zeroday https://your-authorized-target.com --out ./reports
```

## Install (any OS — Linux, macOS, Windows)

Runs anywhere Python 3.10+ runs. Dependencies are minimal: `requests`,
`beautifulsoup4`, `PyYAML` — everything else is stdlib (plus Playwright as an
optional extra for the browser-based modules).

| OS | Status | Verified by |
|---|---|---|
| Linux (Debian/Ubuntu and derivatives) | supported | CI template (`ubuntu-latest`, pending enable) |
| Windows / Windows Server | supported | CI template (`windows-latest`, pending enable) + dev host |
| macOS | supported | CI template (`macos-latest`, pending enable) |

The codebase is audited for POSIX-only calls — there are none (no `fcntl`,
`termios`, `os.fork`/`setsid`, `/proc`, hardcoded `/tmp`). The one
`shell=True` invocation is the interactive shell tool, which resolves through
the host's native shell on every OS. The CI matrix in
`docs/ci/ci.yml` + `docs/ci/tests.yml` (templates — **not active on GitHub yet**: copy to `.github/workflows/` in the GitHub UI, or push with a `workflow`-scoped token, to enable) run the full test suite + `zeroday doctor` on
all three operating systems on every push.

**One-command install** — clone, run the installer, hunt. It finds your
Python 3.10+, creates the virtualenv, installs zeroday into it, and verifies
the result with `zeroday doctor`:

```bash
git clone https://github.com/igniteenow/zeroday01.git
cd zeroday01

# Linux / macOS / git-bash
./install.sh

# Windows PowerShell
powershell -ExecutionPolicy Bypass -File install.ps1
```

Manual equivalents if you prefer them:

```bash
uv venv && uv pip install -e .      # uv
python -m venv .venv && .venv/bin/pip install -e .   # plain pip (Scripts\ on Windows)
```

Verify with `zeroday doctor` — it checks tools, LLM config, and writable
state directories. Then just run the agent with no arguments:

```bash
.venv/bin/zeroday        # .venv\Scripts\zeroday.exe on Windows
```

Cross-platform notes: on Windows the venv interpreter is
`.venv\Scripts\python.exe` (`.venv/bin/python` on macOS/Linux), but the
`zeroday` console script behaves identically on all three OSes. The
external toolchain (`nmap`/`nuclei`/`ffuf`/`whatweb`) is auto-detected on your
`PATH` and skipped when absent, so the native scanners run everywhere even with
no extra tools installed.

## Run

```bash
zeroday https://target.example.com
# or
uv run zeroday http://127.0.0.1:5001 --depth 1 --out ./reports
```

Options: `--depth` (crawl depth), `--rate` (seconds/request), `--timeout`,
`--verify-tls`, `--out` (report dir), `--scope FILE`, `--wordlist FILE`,
`--waves N` (iterative attack waves, default 2), `--no-toolchain`, `--llm` /
`--no-llm`, `--model`, `--base-url`, `--no-verify-findings`,
`--no-learning` (disable cross-engagement learning), `--no-research`
(disable CVE/technique research), `--no-exploit` (skip the exploitation
phase), `--focus CLASS` (deep-target one bug class or module),
`--auth USER:PASS` (log in with operator-supplied credentials — a real
account, not self-registration; falls back to `ZERODAY_AUTH_CREDS`).

### Session-cookie attack surface (`session_security`)

Once the agent holds a session, the cookie itself is attacked like a human
pentester would: token entropy (brute-force feasibility), session fixation
(token must rotate at login), serialized-object cookies (Java `rO0AB` / PHP
`O:..` / pickle → deserialization, confirmed via error oracle), and
role-claim tampering (unsigned JSON cookie flipped to `admin` → confirmed
privilege escalation on a real status flip).

### WAF / anti-bot posture (`waf_bypass`)

Detects active Cloudflare Turnstile / JS challenge, Akamai Bot Manager and
Incapsula gating, then attempts header-spoof bypasses (loopback
`X-Forwarded-For` / `X-Originating-IP` / `X-Real-IP`, browser UA rotation).
A bypass is reported **confirmed** only when the response actually flips
from block to content — no flip, no claim. Recon also fingerprints the
server OS (Windows vs Linux distro) and runtime from headers and
session-cookie conventions (`JSESSIONID` → Java, `connect.sid` → Express,
`ASP.NET_SessionId` → IIS/Windows, …).

### Agent autonomy (agent, not harness)

The LLM-driven loop carries capabilities beyond the fixed toolset:
`create_tool` (write and run its own Python tooling when nothing fits),
`web_research` (keyless live-web technique research when its knowledge runs
out), `encode_payload` (every wire form of a payload — double-url, base64,
entities, overlong UTF-8, mixed case — because the filter folded to one of
them), and `read_code` + `list_source` (exhaustive, coverage-tracked source
reading — every file, every line, never an audit from a sample). The
built-in browser is Playwright's bundled Chromium — the agent's own
browser, independent of the host OS.

## Exploitation (detection → demonstrated impact)

A scanner stops at "the vulnerability exists". zeroday doesn't: after the
attack waves and chaining, the **exploitation phase** escalates every
*confirmed* finding one authorized step further and reports only what it
actually observes — never "potential impact" prose:

- **Error-based SQLi → database extraction.** Discovers the breakout context
  (quote/paren closer) by trial, walks `ORDER BY` to the true column count,
  finds a printable UNION column with a URL-echo-proof canary (borrowing the
  shape of a real row when the app post-processes results), enumerates the
  schema, and dumps a bounded set of credential rows (capped — impact proof,
  not a bulk dump).
- **SSTI → remote code execution.** Engine-targeted payloads (Jinja2, Twig,
  Pug, EJS, Freemarker) execute a canary command server-side; reported only
  when the evaluated output renders.
- **Command injection → proven execution.** `id` output capture, with a
  timing-differential proof when there is no output channel (blind).
- **SQLi auth bypass → account takeover.** Re-runs the bypass, then reads a
  privileged endpoint with the issued session token.
- **Stored/reflected XSS → session-theft capability.** The payload phones
  home to a local listener while a real headless browser renders the page;
  the callback is the same channel `document.cookie` would ride.

Every escalation is linked to the finding it escalated (`escalates:<title>`)
and is fail-closed: if the impact can't be demonstrated, the original
finding stands alone and no escalation is emitted. Disable with
`--no-exploit`.

## Deep-target mode (`--focus`)

Concentrate the whole engine — recon through exploitation — on one bug
class (`injection`, `xss`, `access_control`, `file_access`, `auth`,
`crypto`, `misconfiguration`, `components`, `integrity`, `ssrf`,
`business_logic`, `api`) or a single module name:

```bash
zeroday https://target.example.com --focus injection
zeroday https://target.example.com --focus sqli
```

The coverage ledger stays honest: out-of-focus modules are recorded as
not-run, not as tested-and-clean.

## Run it as an agent (interactive / ReAct), not a harness

The one-shot `zeroday <target>` is a fixed pipeline. For a **live agent**
that plans, acts, observes, and adapts — and that you can steer — use the
interactive shell:

```bash
zeroday --interactive http://127.0.0.1:5001
# or
zeroday shell http://127.0.0.1:5001          # alias
# start with an objective already loaded
zeroday --interactive --goal "find and prove every injection and auth bug" http://127.0.0.1:5001
```

Inside the shell you can drive the agent by hand (`/recon`, `/enumerate`,
`/modules`, `/attack sqli jwt`, `/findings`, `/report`) or hand it a goal
(`/goal "…"`) and let it run its **think → act → observe** loop. With an LLM
configured (see below) the model chooses each next tool call from what it has
observed; without one it falls back to the deterministic autopilot.

The agent's tools (also usable headless via the loop) are: `recon`,
`subdomain_enum`, `port_scan`, `collect_urls`, `dork`, `enumerate`,
`list_modules`, `attack`, `pivot`, `send_request` (arbitrary method/headers/
body), `create_tool` (write + run a Python script on the fly), `run_command`
(arbitrary shell), `get_findings`, and `report`.

### LLM refusal resilience

The agent keeps working even when the LLM is uncooperative. Pentest work is
sometimes met with a safety refusal or a stall; rather than silently stopping,
the loop **detects** the refusal, **re-frames** the request with the authorised
scope, and — if the model still refuses — **falls back to deterministic
execution** so the authorised scan completes anyway. A transport/API failure
mid-loop triggers the same fallback. The result report records whether a
fallback occurred (`fell_back`, `refusals`).

## Agent chat — talk to the whole engine (Hermes/Robo-style)

Bare `zeroday` opens the deck, and the deck is now a **unified agent chat**:
one conversation connected to every module — recon, enumeration, attack
classes/modules, source reading, SAST audit, skills, scheduler, doctor,
findings and reports. Talk in plain words; follow-ups use session state:

```
❯ hey, hunt http://127.0.0.1:5001
❯ now attack injection
❯ summarize findings
❯ read the source in ./app and find auth bugs
❯ audit ./app
❯ read ./app/auth.py        →  then: read that file
❯ schedule http://127.0.0.1:3000 every 2h
❯ doctor · skills · modules · status · stop
❯ only example.com, download the HAR from https://example.com/cap.har and hunt deep
❯ download https://example.com/app.js · visit https://example.com/login
❯ fuzz directories on http://127.0.0.1:5001 · install ffuf · tool status
❯ write probe.py with content: print(1) · run python code: print(6*7)
❯ what are you doing · where did you stop · why did you stop
❯ start recon on example.com · enumerate subdomains of example.com
❯ check live hosts · port scan 127.0.0.1 · collect urls for example.com
❯ extract endpoints from JS on http://127.0.0.1:5001 · find parameters on http://127.0.0.1:5001/search
❯ fingerprint http://127.0.0.1:5001 · look at the subdomains · look at live targets
❯ plan of attack for example.com · what would you check next
❯ import capture.har
```

Work orders are never treated as small talk, even when they start with
"hey": any action verb, host, URL, path or scope statement routes to
work. **Conversational scope** — `only <host>` pins exact-host scope
(subdomains excluded until you say `include subdomains`;
`don't touch <host>` excludes a host) and is enforced on hunts,
downloads, visits, fuzzing and every redirect hop. Multi-part requests
become a visible plan (download/parse the HAR first, then hunt) with
plan+scope in one message, then starts immediately (autonomous
default). The agent keeps a persistent task
record (plan, phase, last action, blocker, stop reason) in the
session, so status questions answer from real state, even after a
restart. **Hands:** `download` (50 MB cap, sha256, saved under
`~/.zeroday/downloads`, HAR/JS/HTML/JSON summarized with secrets
redacted, never executed), `visit`, `fuzz directories` (ffuf+wordlist
when present, else a builtin prober), `install <tool>` (fixed argv
plan per OS, dry-run available, user-ordered runs, version verified),
`write`/`edit` files confined to the workspace, and sandboxed
`run python/bash code` (user-ordered runs; dangerous code asks).

Explicit entries:

```bash
zeroday agent-chat [target] [--source DIR] [--session ID]
zeroday chat [target] [--source DIR]     # same agent chat
zeroday chat --pure                      # original tool-less conversation
zeroday agent-chat --message "doctor"    # one headless turn (scripting)
```

With an LLM configured (BYOK — see *LLM reasoning layer* below) free-form
requests run a bounded tool-calling loop over the existing tool registry;
tool output is redacted and wrapped as untrusted data, so target content
can never widen scope or grant itself permission. With **no LLM**, a
deterministic intent router understands the same plain English — no fake
answers, unknown requests get the capability list.

**Approval modes:** `autonomous` (default) / `smart` / `manual` —
see *Approval modes* above. Your explicit order is authorization for
in-scope work; only dangerous patterns, out-of-scope expansion,
external sends, planner kill, proxy rule changes, outside-workspace
writes and explicit graph exports ask in autonomous/smart; manual
asks before everything. `--approval-mode`, `--yolo`,
`ZERODAY_APPROVAL_MODE`, chat `approval mode …` / `/yolo`. The
scope gate stays enforced either way; source reading is confined to the
operator-named root with the secret-file denylist (`.env`, keys,
credentials refused); API keys/cookies/Authorization headers are redacted
from chat, Activity and session files. Sessions persist (target, source
root, last findings/report, redacted history) under
`~/.zeroday/sessions/<id>.json` and resume with `--session <id>`.
`stop` cancels a running task cooperatively between tool calls/phases.

**Recon is a first-class chat task** (phase 2): `start recon on X` runs a
scope-labelled sweep — fingerprint, subdomain enumeration (passive
crt.sh/cert-transparency + wayback + DNS brute with a small wordlist),
live-host probing, port scan (builtin socket connect scan of top ports,
plus nmap when installed), historical URL collection, JS endpoint
extraction and hidden-parameter discovery. Passive discovery may
*report* any subdomain, but active probing touches **in-scope hosts
only** — everything else is labelled `passive-only (report only, never
probed)`. Results persist to the session surface and the dual graph
(assets) and seed the hunt frontier, so `look at the subdomains`,
`show directories` and `look at live targets` answer from recorded
state with no new traffic, and a later `hunt` attacks the discovered
surface. Steps compose in one plan (`enumerate subdomains of X then
hunt it`). Downloading or importing a HAR feeds its parsed
endpoints/hosts into the traffic store, graph, session surface and
frontier immediately (in-scope only; sends nothing; secrets redacted),
and browser/replay/identity-matrix/repeater all enforce the one pinned
session scope — exact-host scope is never re-widened.

**Playbook + lessons:** a 30-years methodology layer ranks hypotheses
from what recon actually observed (tech, endpoints, params, findings)
with the next test for each, chains tiny confirmed/suspected vulns via
a capability ledger (a chain is confirmed only when both parents are),
and reports untested surface as UNKNOWN, never safe. `plan of attack
for X` / `what would you check next` answer from it, and the hunt's
decision phase uses the hypotheses to order attack modules. Lessons
are persisted per target/tech and recalled at task/hunt start
("last time on this target/tech: …").

**LLM coordination repair:** if the model prints tool calls as text,
JSON, fenced blocks, `<tool_call>` tags or DeepSeek special tokens,
they are parsed and executed; malformed arguments are repaired or the
error is sent back once for self-repair; the loop runs
plan→act→observe→replan with structured context (scope, target, task
state, graph/coverage, findings, planner, lessons) refreshed each
round and tool results summarized/redacted/capped. A questions-only,
refusing or stalling model on a do-task gets one guard reframe, then
the deterministic engine executes the parsed intent — approval and
scope gates still apply.

## Client-grade report + issue exports (Jira / GitHub / CSV)

The HTML report (`zeroday-<timestamp>.html`) is the client deliverable:
executive summary, scope & methodology, confirmed / leads / hardening in
separate sections, per-finding **CWE + CVSS 3.1 vector and score**,
remediation plus category guidance, the evidence bundle
(payload/baseline/negative-control) with a `zeroday replay <id>` command,
retest status, and a coverage summary. A clean target headlines
**"✅ 0 confirmed vulnerabilities"** — leads and hardening never inflate
the count. It is one self-contained file (inline CSS, no external
assets, no scripts) with print rules, so the paper copy is baby steps:

```bash
# 1. Hunt (writes .json + .md + .html reports):
zeroday http://127.0.0.1:5001 --out reports/demo
# 2. Open reports/demo/zeroday-<timestamp>.html in any browser.
# 3. Print → "Save as PDF" for the client copy. Done.
```

CWE/CVSS come from a **deterministic category+proof mapping**
(`zeroday/scoring.py`, fully enumerated there): the vector encodes the
typical demonstrated impact of the class, leads score provisionally
(Attack Complexity raised — exploitability not yet demonstrated), and
hardening impacts cap at Low. Same finding in, same score out, in HTML,
Markdown, JSON, and exports. Scores are triage estimates, not a bespoke
environmental assessment.

Turn confirmed findings into tracker issues (one file per confirmed
finding plus an index; leads/hardening are withheld — they are not
vulnerabilities; secrets are redacted; nothing is sent anywhere):

```bash
zeroday export reports/demo/zeroday-<timestamp>.json --format jira   --out exports/jira
zeroday export reports/demo/zeroday-<timestamp>.json --format github --out exports/github
zeroday export reports/demo/zeroday-<timestamp>.json --format csv    --out exports/csv
# jira/github: <ZD-id>-<slug>.md per finding + index.md
# csv:         <ZD-id>.csv per finding + index.csv (all confirmed rows)
```

## Dashboard (ARTEX-style, self-contained)

Every engagement auto-writes `zeroday-<timestamp>.dashboard.html` alongside
the JSON/markdown/HTML reports — proof rate, severity cards, coverage
frontier, verification, category bars, and a filterable findings table with
evidence hashes. It embeds only a sanitized report subset (no provider key
values, no raw transcript). You can also re-render it from any report JSON:

```bash
zeroday dashboard reports/juice9/zeroday-<stamp>.json --out reports/juice9/dashboard.html
```

## Recon & OSINT (real recon, not just one host)

The attack surface is a whole domain and its infrastructure, not a single URL.
zeroday's recon layer reaches it with or without extra tooling:

| Capability | Sources (native, zero install) | External tools (auto-detected, skipped if absent) |
|---|---|---|
| Subdomain enum | `crt.sh` cert-transparency, Wayback CDX | `subfinder`, `sublist3r`, `assetfinder`, `amass` |
| Historical URLs | Wayback CDX | `gau`, `waybackurls`, `httpx` |
| Port scan | native TCP connect scan | `naabu`, `masscan`, `nmap` |
| GitHub dorking | — | `gh search code` (authenticated) |
| Google dorking | — | `googler` / `ddgr` (or ready-to-open URLs) |

The **native** paths mean subdomain discovery, historical-URL gathering, and
port scanning work out of the box on Linux/macOS/Windows with only `requests`.
Install the optional Go tools for faster/deeper coverage:

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
pip install sublist3r          # sublist3r is Python
```

GitHub dorking needs `gh` (https://cli.github.com) logged in — the agent then
runs `gh search code` for leaked keys, `.env` files, private keys, DB URLs, and
the org's repo footprint.

## Self-improving skills (auto + user-provided)

zeroday learns. Skills are plain Markdown files with YAML frontmatter, stored
under `~/.zeroday/skills/` (plus `zeroday/skills/` for bundled seeds). Two ways
they come into existence:

* **User-provided** — drop a `.md` skill into the directory, or point
  `--skills-dir` at your own folder. They load automatically.
* **Auto-created** — after an engagement, the agent reviews its top confirmed
  finding and writes a reusable skill for that technique (LLM-drafted when a
  key is configured, else a deterministic template). Auto-skills are marked
  `created_by: agent`, and they record **how the finding was made**: the
  exact proving request (method, URL, body), the response marker that made
  it *confirmed*, the evidence SHA-256, the generated one-shot PoC, and a
  *Direction* section (what a 30-year hacker tries next from this foothold —
  e.g. a JWT kid-injection chains into authenticated IDOR).

```bash
zeroday --list-skills                       # see what's in the library
zeroday --skill jwt-attacks <target>        # force-load a skill by name
zeroday --no-auto-skill <target>            # disable auto-creation
zeroday --skills-dir ./my-skills <target>   # add your own skills dir
```

20 builtin skills ship in the registry, each structured — trigger
conditions, procedure steps, the attack modules/tools it drives, success
criteria, and capability `requires`/`grants`. In the decision phase the
agent selects skills by *observed surface* triggers (paths, params, tech,
headers, authenticated state), boosts their modules in the attack plan,
shows `skill used: <name> (trigger: …)` in the live feed, and records the
outcome (success = a confirmed finding from the skill's modules) to the
capability ledger, dual graph and knowledge store, with success stats
persisted across runs. Chat: `skills`, `skills jwt`.

## Intercept rules, capability ledger, trace search, frontier

- **Argv intercept rules** (`zeroday/intercept.py`): operator allow/deny/ask
  rules in `~/.zeroday/intercept_rules.json` (argv-prefix or regex,
  configurable default), compiled fail-closed — an invalid config denies
  everything. Pipelines/substitutions/wrappers never inherit an allow;
  a builtin deny floor (`rm -rf /`, secret-file reads, env dump, exfil
  upload shapes, out-of-scope fetch verbs) cannot be overridden by a user
  allow. Every decision is persisted. Chat: `intercept rules`;
  CLI: `zeroday intercept rules|check <command>`.
- **Capability ledger** (`~/.zeroday/ledger.db`): per-module/per-skill
  record of what was tried, where, and the outcome, across hunts — plus
  verified capability grants (confirmed outcomes only) and unlocked-chain
  computation over skill requires/grants. Chat: `capabilities` / `ledger`;
  CLI: `zeroday capabilities [target]`.
- **Cross-worker trace search**: every worker/module/skill/frontier
  decision leaves a trace event; one query searches the trace ledger,
  dual-graph exploration records and knowledge findings. The plan phase
  consults prior traces for the host and identical dispatches are not
  repeated. Chat: `trace search <query>`; CLI: `zeroday trace search <query>`.
- **Coverage-frontier termination**: frontier cells (path × risk-module ×
  authenticated actor) are seeded at plan time; surface discovered late
  during waves extends the frontier and vetoes termination until its
  cells are dispatched or the budget is spent. The feed shows frontier
  size after every wave; untested remainder is reported UNKNOWN, never safe.

## Durable knowledge store (cross-run memory)

Every engagement records its **assets** (hosts, subdomains, endpoints), its
**findings** (with technique + evidence + PoC), and its **techniques** into a
local SQLite store at `~/.zeroday/knowledge.db`. A later run against the same
domain can `recall` prior findings instead of starting cold — zeroday's answer
to ARTEX's dual-graph architecture, self-contained (stdlib, no Postgres).

## Reproduce-before-report (default on)

zeroday re-issues each *confirmed* finding before writing the report and
downgrades any that no longer demonstrate their effect to `suspected` (tagged
`failed-recheck`). A finding is only worth reporting if it reproduces a second
time. Use `--no-verify-findings` to disable this when speed matters more than
precision.

## Learning engine (zeroday gets better with time)

Every engagement records each module's **outcome** (attempts, confirmed,
suspected, stalled) keyed by a normalized **stack signature** (the tech
fingerprint, versions stripped so lessons transfer across patch levels), plus
a `generic` bucket so learning carries to never-seen stacks. Before planning,
the decision engine multiplies module priorities by the learned weight for
this stack — what works runs earlier, what never works drifts later (bounded
×0.55–×1.6, and the coverage sweep still runs **everything**: learning
reorders the hunt, it never amputates it). Weights are only trusted after
repeat engagements — learning is earned, not assumed. Disable with
`--no-learning`.

## Research engine (knows how AND when to research)

A senior hacker asks "what is this stack already known to suffer from?"
before firing a payload. zeroday codifies the instinct with four auditable
triggers, each recorded in the report's research log:

| Trigger | Fires when | Action |
|---|---|---|
| `versioned-component` | fingerprint has product+version | NVD CVE lookup (cached 7d) |
| `impact-extracted` | a chain proof exfiltrated a version string | targeted CVE lookup on that build |
| `technique-uncharted` | confirmed technique has no local playbook | search skills + knowledge store |
| `converged-empty` | waves confirmed nothing | deeper research — **never assume safe** |

CVE hits map back into attack hypotheses (`source: research`), so reading
about a bug and hunting for it are one motion. Fully fail-closed: offline
research degrades to a logged note, never a failed engagement. Disable with
`--no-research`.

## Chain composition (the tiny bug → the biggest one)

Beyond single-finding impact proofs, zeroday composes **multi-bug attack
paths** from proven findings: user-enumeration + weak-password-policy →
credential-stuffing ATO; JWT forgery + IDOR → full data read; permissive
CORS + SameSite-less session cookie → cross-origin session theft; open
redirect + auth surface → token theft; SSRF + metadata reachability →
internal pivot; and more. The strict gate: a composed chain is `confirmed`
only when **every link is confirmed** — one suspected link keeps the whole
chain suspected. Composition is pure reasoning over proven findings; it sends
no new traffic to the target.

## Bug-class coverage matrix (never assume safe)

The report's bug-class matrix maps all 46 attack modules onto 12 bug classes
(injection, XSS, access control, auth, crypto, misconfiguration, components,
integrity, SSRF, business logic, API, file access) with a per-class verdict:
`tested`, `partial`, `not_applicable` (operator-disabled), or **UNKNOWN** —
an untested class is stated as unknown with the reason, never as safe.

## Exploit chaining (find it, then prove impact)

Detection says "injectable". zeroday goes one authorized step further and
*demonstrates* the impact, bounded and non-destructive:

| Detection | Impact proof (marker-based, never destructive) |
|---|---|
| SQLi | extract the DB version string through the sink |
| Command injection | execute a marker `echo`/`id`, capture the output |
| SSTI | evaluate `{{7*7*7*7*7*7*7}}` → `823543`, then read app config |
| SSRF | reach cloud metadata (`169.254.169.254`) and record what identity leaks |
| Path traversal | read a known file (`/etc/passwd`, `win.ini`) |
| Default credentials | replay them and capture the authenticated session artifact |

Each success lands as a `critical` **impact-proof** finding chained to its
parent (`chain:<id>`), with its own request/response evidence. A step only
reports when its success marker matches — attempted-but-unproven stays silent.
In the interactive shell: `/exploit` (or the `exploit` agent tool).

## The agent's soul (persistent identity)

`SOUL.md` is who zeroday *is*: the kill chain it works, the evidence
discipline it never breaks, the things it never does. Three layered files
compose the identity — bundled (`SOUL.md` in the repo), user
(`~/.zeroday/SOUL.md`), and project (`./SOUL.md` in the working directory,
per-engagement rules). The combined soul is injected into every agent loop so
the agent reasons *as* the same operator across sessions instead of being a
blank harness re-told what it is each run. Inspect it live with `/soul`.

## Source-code audit (SAST) — white-box meets black-box

zeroday audits source as well as HTTP:

```bash
zeroday audit ./path/to/source            # audit-only mode
zeroday <target> --source ./path/to/src   # fuse: source findings -> live hypotheses
```

A data-driven rule engine (secrets — AWS keys, private keys, tokens, DB URLs;
injection sinks and dangerous functions for Python/JS/PHP/Java; weak crypto;
debug flags) plus optional `semgrep` when installed. Source findings become
black-box hypotheses (endpoint + parameter guesses) that the live scan then
exercises — the white-box loop closes on the running app.

## Scope gate (egress enforced on the wire)

Every command (`run_command`) and request (`send_request`) the agent runs
passes a scope check against the engagement target **before the process or
request exists** — out-of-scope URLs, bare hosts, IPs, and Host-header
overrides are blocked and recorded in the report (`scope_blocks`). Scope is
enforced on the *actual egress*, not just on planner records. Obfuscated
host forms that libc resolves (`curl 2852039166`, `ping 0xa9fea9fe`,
`curl 169.254`, octal octets like `192.168.001.1`) are canonicalized and
checked too; runtime-resolved names and base64-wrapped commands remain a
documented residual no string gate can catch.

`run_command` additionally refuses clearly destructive local commands
(`rm -rf /`, `mkfs`, `dd of=/dev/…`, fork bombs, power control, disk
format, recursive chmod/chown of root, wipefs/shred) — blocked and recorded
in `command_blocks` before the process exists.

## Security model

* **Every finding is evidence-backed.** Confirmed means an observable
  demonstration (evaluated marker, error differential, callback hit,
  double-timing consistency) — never a payload merely reflected back.
  Anything short of proof is labeled `suspected`. Reproduce-before-report
  is on by default: confirmed findings are re-fired and downgraded if the
  effect no longer shows.
* **The LLM's shell is sandboxed, not operator-privileged.** In
  interactive/ReAct mode the model's `create_tool` executes generated
  Python and `run_command` runs shell through `zeroday/sandbox.py`:
  clamped timeout with process-group kill, allow-listed environment
  (operator API keys / identity credentials are never inherited),
  cwd/HOME/TMPDIR jailed to the engagement output dir, output caps, and
  an approval hook (chat asks the operator yes/no first). It is process
  hygiene, not OS isolation — same UID, no network namespace; see
  [`SECURITY.md`](SECURITY.md) for the honest limits. All commands and
  created tools are recorded in the report (`commands`, `created_tools`).
* **Target content is untrusted.** Every tool result the model sees is
  wrapped in a per-run nonce envelope that marks it as data, not
  instructions. This is an *advisory* control — a sufficiently clever page
  can still nudge a compliant model. For a run with no prompt-injection
  surface at all, use deterministic mode (`--no-llm` or no LLM configured):
  the deterministic autopilot runs every module with no model in the loop.
* **Deception is detected, not trusted.** Responses that smell like a
  honeypot fake win or tarpit are scored as they arrive
  (`deception` in the report) so a target fighting back is visible.

## Deception resistance

`zeroday/deception.py` scores observations for honeypot/tarpit artifacts:
known canary banners, impossibly-easy "wins" (a context-free root shell in a
first response), and response times that monotonically inflate (tarpit).
The scorer is wired into the HTTP client — every response is scored as it
arrives, and anything suspicious lands in the report's `deception` section.
A win that smells like a trap is flagged, not celebrated.

## External tool adapters

When the binaries are installed, the agent can run **dalfox** (XSS),
**sqlmap** (SQLi), **katana** (crawl), **nuclei** (templates), **ffuf**
(directory fuzzing), and **nmap** (service scan) through
`zeroday/tool_adapters.py` — in the shell via `/tool <name>` or the
`run_tool` agent tool. Tool output is treated as a *lead*: it lands as
`suspected` findings tagged `needs-verification` until our own modules prove
it.

## Coverage ledger (proof nothing was skipped)

Every report carries a **coverage ledger + frontier**: each of the registered
attack modules (46 today — from SQLi/XSS/SSRF to subdomain takeover, CSRF,
WebSocket/CSWSH, cache poisoning, sensitive-data exposure, and broken authentication) listed with run/attempt/finding counts,
and any module that did not run with an explicit reason (`--no-race`,
`--no-browser`, ...). A module that errors is retried once; if it still fails it
is recorded as a **stalled** frontier cell (with the error), never as a fake
"module errored" target finding. "No gaps" is data in the report, not a claim.

## Guard mode (when the LLM says no)

Pentest prompts trip model refusals. Guard mode is a bounded escalation
ladder that keeps the authorized engagement moving — never by coercion:

```
reframe → decompose → rotate → autopilot
  (restate     (shrink the ask   (strict: swap to     (deterministic
   scope)       to ONE tool)      the fallback brain)  engine finishes)
```

- `--guard standard` (default): reframe → decompose → deterministic autopilot.
- `--guard strict`: additionally rotate mid-loop across every configured engine
  (primary → fallback → `PENTEST_LLM_ENGINES` extras) before falling back.
- `--guard god`: never accepts a refusal. Issues the full-authority GOD MODE
  directive, then burns through EVERY configured brain (router engines +
  fallback, each tried at least twice) before the deterministic autopilot
  finishes the engagement anyway. The work completes no matter what the
  model says.
- `--guard off`: legacy behavior.
- Every intervention is recorded and rendered in the report
  (`info["guard"]`) — guard mode is transparent, not a silent jailbreak. It
  never changes scope and never touches the scope gate.

## Memory precision (what the agent remembers, and what it forgets)

The knowledge store scores every finding's **importance** at write time
(severity × confidence × verified → 0.5–30.0):

- **Write-time dedupe** — re-finding the same (title, endpoint, technique)
  refreshes one row and bumps `hits` instead of duplicating.
- **Ranked recall** — recall returns the most important memories first
  (`importance DESC, created_at DESC`), so the long context window is ordered
  by what matters.
- **Bounded retention** — `compact()` runs after every engagement: findings
  older than 90 days below the importance floor are pruned (verified/confirmed
  memory never expires), and the store is capped at 500 findings, dropping
  lowest-importance unverified entries first.

## Deeper endpoint discovery (every way to find attack surface)

Enumeration now chains five discovery techniques:

1. **Common/sensitive paths** + crawl (with SPA-fallback suppression).
2. **JS bundle mining** — API route literals from minified bundles.
3. **Sourcemap mining** — `<bundle>.js.map` ships original sources; routes
   hidden in the minified string table survive there.
4. **OpenAPI/Swagger** — 21 common spec locations, full path/parameter/
   auth-scheme extraction.
5. **Hidden-parameter mining** (arjun-style) — endpoints with no advertised
   params are probed with a curated wordlist; acceptance requires a reflected
   canary or a status/length change stable across two distinct canaries
   (dynamic pages can't produce false hits).

## 24/7 watch (the standing agent)

`zeroday watch <target> --interval 30m` turns zeroday into a standing agent
that never sleeps: it runs the full engagement on a schedule, forever, and
**diffs every cycle against the previous one** — answering the question a
one-shot scan cannot: *what changed?*

```bash
zeroday watch https://app.example.com --interval 30m          # forever
zeroday watch https://app.example.com --interval 1h --cycles 4  # 4 cycles
```

- **New findings** — a deploy introduced a regression or a new endpoint went
  live with a vulnerability.
- **Resolved findings** — a fix shipped and the finding no longer reproduces.
- **Surface drift** — endpoints added/removed between cycles.

State is durable (`~/.zeroday/watch/<target>/state.json`) so a restart
resumes diffing from the last completed cycle; a crashed cycle never kills
the daemon — the error is recorded and the next cycle runs on schedule. Pure
stdlib, any OS, no cron or service manager required.

## The agent loop (fully autonomous, iterative)

1. **Recon** — response headers, tech fingerprint, TLS cert (subject/issuer/SANs),
   `robots.txt` / `sitemap.xml` / `security.txt`, plus an **OSINT sweep**
   (subdomains via crt.sh/Wayback/subfinder, historical URLs via gau/waybackurls,
   open ports via naabu/masscan/nmap/native) when the target is a real domain.
2. **WAF/CDN** — Cloudflare, AWS, Akamai, Imperva, Sucuri, F5, and proxy detection.
3. **Toolchain** — auto-detects and runs `nmap`, `nuclei`, `ffuf`, `whatweb` when
   installed (gracefully skipped otherwise; the native scanners always run).
4. **Enumeration** — common/sensitive paths, link crawling, input-surface
   extraction, directory-listing detection.
5. **Reason → Decide** — a target model and falsifiable hypotheses, scored into an
   ordered attack plan. **Every registered attack module runs** (hypothesis-triggered
   ones first, then a coverage sweep so nothing is silently skipped).
6. **Attack (wave 1)** — evidence-capturing probes across OWASP Top 10 + logic bugs,
   smuggling, race conditions, blind SQLi, GraphQL, prototype pollution, and SSRF
   (proven out-of-band via a callback canary).
7. **Pivot → re-attack (waves 2..N)** — findings from wave 1 are turned into
   *targeted* follow-ups (specific endpoint + parameter) and re-attacked, until a
   wave adds no new findings or `--waves` is exhausted.
8. **Report** — JSON + Markdown + HTML, every finding with a reproducible PoC, plus
   a `.transcript.jsonl` audit trail of every request/response.

## LLM reasoning layer (optional, fail-closed)

The agent runs fully without an LLM. To enable the "smart" layer, point it at any
OpenAI-compatible endpoint via environment variables:

```bash
export PENTEST_LLM_API_KEY="..."          # or OPENAI_API_KEY
export PENTEST_LLM_BASE_URL="https://api.deepseek.com/v1"   # or OPENAI_BASE_URL
export PENTEST_LLM_MODEL="deepseek-chat"  # default: gpt-4o-mini
```

Works with OpenAI, DeepSeek, OpenRouter, Ollama, Kimi/Moonshot, LM Studio, etc. No key set →
deterministic mode, still a complete report. Provider presets are selected with
`PENTEST_LLM_PROVIDER` (`openai`, `deepseek`, `openrouter`, `ollama`, `kimi`,
`anthropic`/`claude`, or `custom`); keys stay in provider env vars
(`OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`,
`MOONSHOT_API_KEY`/`KIMI_API_KEY`, `ANTHROPIC_API_KEY`, `OLLAMA_API_KEY` for
remote Ollama). Local Ollama needs no key. Claude/Anthropic uses the native
`/v1/messages` adapter; other OpenAI-compatible endpoints use
`PENTEST_LLM_BASE_URL` + `PENTEST_LLM_MODEL`.

### Multi-engine roster (all brains, health-aware)

zeroday can carry **all configured engines at once** instead of betting the
engagement on one provider. The primary engine uses the variables above; add a
guard fallback and any number of extra engines. The router stays on the healthy
active engine and rotates only when a provider errors/stalls or strict guard
mode rotates after a refusal — never naive A,B,A,B rotation.

```bash
# Optional guard fallback (used by --guard strict)
export PENTEST_LLM_FALLBACK_API_KEY="..."
export PENTEST_LLM_FALLBACK_BASE_URL="http://localhost:11434/v1"
export PENTEST_LLM_FALLBACK_MODEL="llama3.1"

# Extra engines: JSON list or compact `name|base_url|model|api_key_env` list.
# Keys are read from the named env vars only — never written to disk or shown.
export PENTEST_LLM_ENGINES='ollama|http://localhost:11434/v1|llama3.1|OLLAMA_API_KEY;openrouter|https://openrouter.ai/api/v1|meta/llama|OPENROUTER_API_KEY'
export OLLAMA_API_KEY="..."
export OPENROUTER_API_KEY="..."
```

Reports include `info["llm_engines"]` (names, models, base URLs, failures,
rotations — never key material), and `zeroday doctor` shows which engine env
vars are set.

When the LLM is enabled it also drives the **pivot step**: after wave 1 it reads
the actual findings and proposes targeted follow-up checks (specific endpoint +
parameter), so the loop adapts to what it found instead of re-running the same
checklist.

### Out-of-band SSRF proof

Blind SSRF/XXE are proven, not guessed: the built-in OAST canary
(`zeroday/oast.py`, baby-steps Step 10) injects a unique-token callback URL
into every URL-accepting parameter and XML external entity, and confirms
only when the target phones home with that exact token. A differential
response without a callback is an unverified lead, enforced by the
validation gate. For remote targets set a public base URL that routes back
to the loopback listener:

```bash
export ZERODAY_OAST_BASE_URL="https://canary.your-domain.example"
zeroday oast status   # or: canary status in chat
```

## Demo (proof-of-concept target)

```bash
# terminal 1 — intentionally-vulnerable app on :5001
python demo/app.py

# terminal 2 — scan it (one-shot) or drive it as an agent
uv run zeroday http://127.0.0.1:5001 --depth 1 --out ./reports
uv run zeroday --interactive http://127.0.0.1:5001
```

The demo is deliberately vulnerable (reflected XSS, error-based + blind SQLi, SSRF,
open redirect, path traversal, SSTI, command injection, XXE, IDOR, unauthenticated
admin, default credentials, JWT alg=none, traceback disclosure, and more) so a
single run demonstrates the full kill chain. **Never deploy it.**

## Published benchmarks (`BENCHMARKS.md`)

Real numbers, in the repo, reproducible — false-positive rate on the
hardened benign fixture, recall against the demo's planted-vulnerability
list (misses listed, not hidden), serial-vs-parallel speed, and cost
(deterministic = $0; `--llm` reports token usage). Baby steps:

```bash
# 1. Full suite (real hunts of both demo fixtures + a serial speed run;
#    takes minutes — that is the point). Writes BENCHMARKS.md +
#    benchmarks.json with date, commit, and environment:
zeroday benchmark

# 2. CI gate — exits nonzero if the benign fixture yields ANY confirmed
#    finding (a false positive by construction):
zeroday benchmark --benign-only --ci-gate

# 3. Optional: Juice Shop, only against an instance you own:
docker run --rm -p 3000:3000 bkimminich/juice-shop   # terminal 1
zeroday benchmark --juice-url http://127.0.0.1:3000 \
  --juice-challenges <juice-shop>/data/static/challenges.yml
```

The committed [`BENCHMARKS.md`](BENCHMARKS.md) is the latest local run;
re-run on your hardware before comparing — hunt time is
machine-dependent, recall/FP are not.

## Safety model

- Benign detection payloads only — no exploitation, no exfiltration, no destructive actions.
- Redirects are followed manually and never leave the target origin.
- Rate-limited by default; configurable.
- Scope ledger (`--scope`) is recorded in the report; the audit trail makes every
  request attributable.

## zeroday vs ARTEX (sourced comparison)

Full aspect-by-aspect scorecard with evidence for both sides:
[`SCORECARD.md`](SCORECARD.md). Summary — **11 wins, 0 loses, 19 ties
(win-or-tie 30/30 = 100%)**, scored from a source-level read of
`github.com/BaaRai/ARTEX` @ `main` (v0.7.2+; see
`docs/research/artex-architecture.md`) against this repo's measured
numbers. No ARTEX run was executed: ARTEX ships a Juice Shop harness
but publishes no Juice/precision results ("judge precision and gates
are unmeasured" in its docs), while zeroday's are in
[`BENCHMARKS.md`](BENCHMARKS.md) (Juice 90/118 proven, 67/118
app-confirmed, audited precision 81/81, benign 0 confirmed).

Where zeroday is ahead: measured precision + published benchmarks,
deterministic no-LLM mode ($0), install footprint (Python + SQLite vs
Go/Next.js/PostgreSQL/containers), evidence replay/retest lifecycle,
identity-diff authz proof, built-in OAST canary, client reporting +
tracker exports, scope gate on actual command/request egress, secrets
hygiene for agent-run commands, chat TUI.

Former ARTEX-ahead aspects, now ties with residual edges: planner sophistication
(event-driven, todos, steer/kill), dual-graph richness, sandbox
egress-allowlist network enforcement, MITM proxy maturity
(hash-addressed evidence, offline verify). Coverage-frontier
termination, skills (20 structured, surface-selected), argv intercept
rules, capability ledger + grants/chains, and cross-worker trace
search were closed to ties in the scorecard-gap iteration — residual
ARTEX edges (MCP skill unlocking, resumable worker sessions) are named
in `SCORECARD.md`, which is why those are ties, not wins.

## Hardening (Phase 13)

- **Sandbox** (`zeroday/sandbox.py`): shell/tool creation as above;
  external scanner subprocesses (adapters/recon/toolchain) also run with
  the scrubbed environment.
- **Secrets by reference**: answer the setup wizard's key prompt with
  `env:NAME` (or set `api_key_env` in `~/.zeroday/config.json`) and only
  the variable *name* is stored — the key never lands on disk. Plaintext
  storage remains available (0600 file, 0700 dir) but is not encryption
  at rest; see `SECURITY.md`.
- **Redaction audit**: canary secrets planted in findings/traffic must
  not survive report JSON/MD/HTML/dashboard, Jira/GitHub/CSV exports,
  the dual graph (summary + raw DB bytes), the traffic store/HAR, the
  console feed/dashboard, or MCP payloads — pinned by
  `tests/test_hardening_phase13.py`. The audit caught and fixed
  unredacted finding titles/endpoints and added JWT/PEM/token-session
  shapes to the central redactor.
- **Resume actually skips wave 1**: module-run records in the dual graph
  prove a module completed against a dispatched surface; `--resume`
  skips it when today's surface is covered and narrows to new paths
  otherwise (coverage cells alone almost never cover every path, which
  is why resume used to rerun wave 1 — Juice: 450s vs 281s fresh).
  Demo demonstration (5 modules vs `demo/app.py`, loopback): fresh
  2.3s / 21 requests → resume 0.0s / 0 requests, all 5 modules
  `skipped (resume)`.
- **CI template** (`docs/ci/ci.yml`, not yet enabled on GitHub — see above): test matrix (Linux/Windows/macOS
  × Python 3.10–3.12) plus a benign false-positive gate job
  (`zeroday benchmark --benign-only --ci-gate --no-write`).
  `LICENSE` (MIT), `SECURITY.md`, Dependabot config, and dependency
  floors past known-vulnerable releases are in the repo.

## Tests

```bash
uv run pytest tests/ -q
```


## Brain — think like a human pentester

Every hunt runs the thinking layer after enumeration: it walks the
discovered surface, gets curious about odd responses, keeps a
hypothesis notebook, pokes differentially, chains tiny bugs, and
narrates in the feed. In chat just say `think like a human on
<target>` or hunt normally. CLI: brain is on by default;
`--no-brain` skips it, `--brain-requests N` caps its requests.
State-changing pokes follow your approval mode (manual = denied
unless you approve); scope and budgets are the hunt's own.
