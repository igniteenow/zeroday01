# MITM recording proxy: CA install, intercept rules, evidence

The recording proxy is loopback-only and scope-gated: only hosts inside
the declared target scope are forwarded, everything else gets `403`
(recorded, not forwarded). Plain HTTP is captured in full. HTTPS is a
`CONNECT` tunnel (metadata only) unless `--mitm` is given, in which case
a locally generated CA signs per-host certificates so **your own
browser**, after trusting that CA, can be recorded like plain HTTP. The
upstream leg always verifies the real server's certificate (system
trust store, or `--upstream-ca` for a lab PKI) — TLS verification is
never disabled, and a bad upstream cert is a recorded `502`.

Limits, honestly: HTTP/1.1 only (ALPN pinned), no certificate pinning,
no client-cert mTLS, no HTTP/2. MITM needs the system `openssl` binary
to mint the CA; without it `--mitm` refuses to start and tunnel mode
still works.

## 1. Generate and locate the CA

Start the proxy once with `--mitm`; the CA is created on first use:

```bash
zeroday proxy --target https://127.0.0.1:8443 --mitm
# [*] recording proxy on http://127.0.0.1:8080 ...
#     MITM on — trust this CA in your browser: ~/.zeroday/proxy-ca/ca.crt
```

- CA certificate (the file you trust): `~/.zeroday/proxy-ca/ca.crt`
  (override the directory with `--ca-dir` or `ZERODAY_PROXY_CA_DIR`).
- CA private key: `~/.zeroday/proxy-ca/ca.key`, mode `0600`. **Never
  share, copy, or commit it.** Anyone holding it can impersonate any
  site to a browser that trusts the CA. Treat it like a password.
- Per-host leaf certs are minted on demand into the same directory and
  expire after 30 days; the CA itself expires after 365 days.

Trust the CA **only** in a browser/profile you use for testing, and
remove the trust when you are done (section 3). Do not install it into
a profile you use for banking or other sensitive browsing.

## 2. Install the CA

### curl / Python (per-command, no system trust change — preferred)

```bash
curl -x http://127.0.0.1:8080 --cacert ~/.zeroday/proxy-ca/ca.crt https://target.example/
```

```python
import requests
requests.get("https://target.example/",
             proxies={"https": "http://127.0.0.1:8080"},
             verify="~/.zeroday/proxy-ca/ca.crt")
```

### Firefox (own trust store)

Settings → Privacy & Security → Certificates → View Certificates →
Authorities → Import… → select `ca.crt` → tick "Trust this CA to
identify websites". Remove it from the same list afterwards.

### Chrome / Chromium / Edge

These use the OS trust store (below), except on Linux where Chrome
uses the NSS database:

```bash
# Linux NSS (Chrome/Chromium); needs libnss3-tools
certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "zeroday local proxy CA" \
  -i ~/.zeroday/proxy-ca/ca.crt
# remove:
certutil -d sql:$HOME/.pki/nssdb -D -n "zeroday local proxy CA"
```

### macOS (system keychain; affects Chrome/Safari)

```bash
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain ~/.zeroday/proxy-ca/ca.crt
# remove:
sudo security delete-certificate -c "zeroday local proxy CA" \
  /Library/Keychains/System.keychain
```

Or Keychain Access → System → import `ca.crt` → double-click it →
Trust → "Always Trust" for SSL.

### Windows (affects Chrome/Edge)

```powershell
certutil -addstore -user Root $env:USERPROFILE\.zeroday\proxy-ca\ca.crt
# remove:
certutil -delstore -user Root "zeroday local proxy CA"
```

Or `certmgr.msc` → Trusted Root Certification Authorities →
Certificates → Import.

### Linux system store (Debian/Ubuntu; affects curl/wget system-wide)

```bash
sudo cp ~/.zeroday/proxy-ca/ca.crt /usr/local/share/ca-certificates/zeroday-proxy-ca.crt
sudo update-ca-certificates
# remove:
sudo rm /usr/local/share/ca-certificates/zeroday-proxy-ca.crt
sudo update-ca-certificates --fresh
```

### Android / iOS

Install `ca.crt` as a user CA (Android: Settings → Security →
Encryption & credentials → Install a certificate → CA certificate;
iOS: install the profile, then Settings → General → About →
Certificate Trust Settings → enable full trust). Note modern Android
apps ignore user CAs unless the app opts in, and pinning still fails.
Remove the profile/CA after testing.

## 3. Remove trust and rotate

1. Remove the CA from every store above.
2. To rotate (e.g. you suspect the key leaked, or yearly): stop the
   proxy, delete the CA directory, restart with `--mitm` to mint a
   fresh CA, and re-install the new `ca.crt`:

   ```bash
   rm -rf ~/.zeroday/proxy-ca
   ```

   Deleting the directory is also the complete uninstall: no other
   state is kept.

## 4. Live intercept rules

Rules match in-scope traffic and forward / drop / modify / delay it.
They run **after** the scope gate: a rule can never forward
out-of-scope traffic, and rules cannot rewrite the URL or host (no
redirecting a request to another origin). The recorded exchange shows
the request as actually sent and the response as actually delivered,
with `intercept:<rule-ids>` in its note.

JSON file (watched live — edits apply to the next request; a broken
edit keeps the last good set and is reported in proxy status):

```json
{"rules": [
  {"id": "add-header",
   "match": {"host": "*.example.com", "path": "/api/", "method": "POST",
             "headers": {"X-Mode": "^test$"}},
   "modify_request":  {"headers": {"X-Added": "yes"},
                       "remove_headers": ["X-Remove"],
                       "replace": [["hello", "HELLO"]]},
   "modify_response": {"status": 201,
                       "headers": {"X-Resp": "added"},
                       "replace": [["HELLO", "bye"]]},
   "delay_ms": 250},
  {"id": "block-admin", "match": {"path": "/admin/*"},
   "action": "drop", "drop_status": 403, "drop_body": "blocked by rule"},
  {"id": "hard-drop", "match": {"path": "/telemetry"}, "action": "drop"}
]}
```

Semantics:

- **Match**: `host` is a glob (`*.example.com`, or `host:port`),
  `path` is a glob if it contains `*?[` else a prefix, `method` /
  `methods` is a verb or list, `headers` maps a header name to a regex
  searched in its value (empty regex = presence), `scheme` is
  `http`/`https`. All given fields must match.
- **Actions**: `modify` (default when modifications/delay are present),
  `drop`, `forward`. Rules evaluate in list order (lower `priority`
  first): every matching `modify` applies, the first matching `drop`
  drops, a matching `forward` stops evaluation and forwards.
- **Drop**: with `drop_status`, the client gets that synthetic
  response; without it the connection is closed with no response (a
  true drop). Either way nothing reaches the upstream and the drop is
  recorded.
- **Modify**: `headers` set (value `null` removes), `remove_headers`,
  `body` replaces the whole body, `replace` is find/replace pairs,
  `replace_regex` is regex pairs; responses also take `status`.
- **Delay**: `delay_ms` before forwarding, `response_delay_ms` before
  delivering the response; each capped at 30 s.
- Invalid rules (unknown keys, CR/LF in header values, bad regex,
  duplicate ids, oversized delay/status) reject the **whole set**
  atomically — the previous rules stay live.
- Rules apply identically to plain HTTP and MITM-decrypted HTTPS.
  For WebSocket handshakes, drop/delay/request-header rules apply and
  response-header rules apply to the `101`; frame payloads are
  captured, never modified.

Python API (the CLI does not expose rules yet):

```python
from zeroday.proxy import RecordingProxy

proxy = RecordingProxy("https://127.0.0.1:8443", mitm=True,
                       intercept_rules_file="rules.json").start()
proxy.add_intercept_rule({"id": "x", "match": {"path": "/api/"},
                          "modify_response": {"status": 202}})
proxy.remove_intercept_rule("x")
proxy.set_intercept_rules([...])     # atomic replace
proxy.list_intercept_rules()         # current set as dicts
proxy.status()                       # counts, rule ids, last_rule_error
```

## 5. Evidence blobs, verification, retention

Every recorded exchange's redacted canonical form is stored once as an
immutable, hash-addressed blob (`<traffic-db-dir>/blobs/sha256/<ab>/<hash>`,
mode `0444`); identical exchanges deduplicate to one blob, and the DB
row carries `evidence_sha256` plus an optimistic-lock `version`.
Secrets are redacted before anything is hashed or written, so blobs
never contain credentials.

```python
from zeroday.traffic import (TrafficStore, verify_evidence_offline,
                             export_evidence_manifest)

store = TrafficStore()                      # ~/.zeroday/traffic/traffic.db
store.verify_evidence()                     # whole store
store.verify_evidence(3)                    # one exchange

# Offline, read-only (never heals/backfills) — safe on a copied tree:
report = verify_evidence_offline("traffic.db")   # blob_dir=... if moved
assert report["ok"], report   # missing / tampered / mismatched listed

manifest = export_evidence_manifest(store)  # ids + hashes + versions
verify_evidence_offline("traffic.db", manifest=manifest)

# Annotate under optimistic locking (content itself is immutable):
ex = store.get(3)
store.update_exchange(3, expected_version=ex.version, note="reviewed")

# Retention: prune by age and/or count, then delete unreferenced blobs.
store.retention_sweep(max_age_days=30, max_exchanges=5000, dry_run=True)
store.retention_sweep(max_age_days=30, max_exchanges=5000)
```

A tampered blob (bytes no longer hash to their address) or an edited
DB row (canonical form no longer hashes to the recorded hash) fails
verification and is reported by exchange id; re-recording identical
content refuses to overwrite a tampered blob rather than healing it.

## 6. WebSocket capture

WebSocket upgrades over plain HTTP and MITM HTTPS are relayed frame by
frame, untouched, and captured in the traffic store: the handshake is
an exchange with status `101`, and each frame records direction,
opcode (text/binary/continuation/ping/pong/close), fin/masked flags,
payload length, payload `sha256`, and a redacted text preview
(binary payloads are hash-only):

```python
frames = store.websocket_frames(exchange_id)
```

WebSockets inside a non-MITM `CONNECT` tunnel remain metadata-only,
like all tunnelled TLS.
