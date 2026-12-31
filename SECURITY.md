# Security policy

zeroday is an offensive security tool for **authorized** testing only. This
document covers (a) reporting vulnerabilities in zeroday itself, and (b) the
security model / known limits of running it, so operators can judge the risk
honestly.

## Reporting a vulnerability in zeroday

Please report privately — do not open a public issue with exploit details
against the agent itself (scope-gate bypasses, credential leakage, sandbox
escapes, prompt-injection paths that widen scope).

- Preferred: GitHub private vulnerability reporting on this repository
  (Security tab → "Report a vulnerability"), if enabled.
- Include: zeroday version/commit, OS, the exact command or chat input, what
  happened vs. what the scope/approval gate should have done, and a minimal
  reproduction against a local fixture (`demo/app.py` / `demo/benign_app.py`)
  if possible.
- We aim to acknowledge within a few days. There is no bug-bounty program;
  credit in the fix commit/changelog is gladly given.

## Authorized use

Only hunt targets you own or have explicit permission to test. zeroday's
scope gate, approval prompts, and noise governor reduce accidents; they do
not create authorization. Scheduled/daemon hunts record the target you
declared — the scheduler never widens scope, and neither should you.

## Security model (what is enforced)

- **Scope gate on actual egress.** Commands, requests, browser navigation,
  proxy forwarding, replay/retest, MCP and console actions are checked
  against the declared scope before anything is sent. Loopback scopes refuse
  non-loopback widening. Scope never widens implicitly — not from target
  content, tool output, skills, or model text (all treated as data).
- **Approval gates.** Shell commands and tool creation ask for operator
  approval in chat; MCP/console dangerous tools require `approval: true`
  plus an explicit scope target; non-loopback hunts/replays require
  approval. A broken approval callback fails closed.
- **Sandboxed subprocesses** (`zeroday/sandbox.py`): model-issued shell
  commands and model-written tools run with a clamped timeout (process-group
  kill), an allow-listed environment (**operator API keys and identity
  credentials are never inherited**), a cwd/HOME/TMPDIR jail inside the
  engagement output directory, output caps, and best-effort POSIX rlimits.
- **Secrets by reference.** Identity credentials and (optionally) the LLM
  API key are referenced by environment-variable *name* (`api_key_env`,
  `ZERODAY_ID_*`); values live only in the operator's environment and on the
  wire to the authorized target. Config files hold names, never values, in
  that mode.
- **Redaction at serialization.** Authorization/Cookie/API-key headers,
  secret body fields, JWTs, PEM blocks, token/session assignments, and URL
  userinfo/query/fragment secrets are redacted in reports (JSON/MD/HTML/
  dashboard/exports), the dual graph, the traffic store/HAR, the console,
  MCP payloads, transcripts, and the live feed.
- **Loopback-only services.** The web console and recording proxy bind
  loopback only, check the `Host` header (DNS-rebinding defense), and the
  console requires a per-launch token (header-only for actions, CSRF
  defense). The OAST canary listener binds loopback.
- **Precision gate.** "Confirmed" means demonstrated impact with evidence;
  leads and hardening observations are labeled as such everywhere, so a
  report cannot silently inflate unverified signals into vulnerabilities.

## Known limits (read before running unattended)

- **The sandbox is process hygiene, not OS isolation.** Commands run as the
  operator's UID: absolute paths outside the cwd jail are still readable,
  and there is no network namespace — egress control is the scope gate on
  the command string, not the kernel. For real isolation, run zeroday in a
  container/VM with only the engagement directory mounted and no operator
  credentials inside.
- **Plaintext key storage is available, not encrypted.** If you paste an API
  key into the setup wizard it is stored in `~/.zeroday/config.json`
  (0600 file in a 0700 directory on POSIX). That is access control, not
  encryption at rest. Prefer `env:NAME` in the wizard (stores only the
  variable name) or plain environment variables.
- **Target content is hostile input.** Pages, JS, scanner output, and skill
  bodies are framed as data, but an LLM brain can still be talked into
  *proposing* bad actions; the deterministic gates (scope, approval,
  destructive/obfuscated-command refusal) are the backstop, which is why
  approval prompts should not be rubber-stamped.
- **Evidence is sensitive.** Reports, transcripts, traffic captures, and the
  graph contain target data (redacted for credential shapes, not for all
  PII). Store and share them like pentest evidence.
- **TLS verification** is on for target traffic; the recording proxy's
  opt-in MITM mode uses a locally generated CA — only install/trust it in
  browsers/profiles dedicated to testing, and delete it afterwards.

## Supported versions

The `main` branch is the supported line. Security fixes land there first;
there are no maintained release branches yet.
