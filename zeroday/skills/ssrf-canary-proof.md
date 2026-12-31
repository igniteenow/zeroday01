---
name: ssrf-canary-proof
description: Prove blind SSRF with a per-probe OAST canary callback.
version: 1.0.0
author: zeroday
created_by: builtin
category: ssrf
tags:
- ssrf
- oast
- blind
triggers:
- param:^(url|uri|callback|webhook|fetch|proxy|image|avatar|link|target|dest|redirect)$
- path:/fetch|/proxy|/import|/webhook|/preview
modules:
- ssrf
tools:
- oast-canary
success_criteria:
- canary callback arrives carrying the per-probe token
- no callback for the negative-control token
requires: []
grants:
- internal-network-reach
---

# Ssrf canary proof

## When to use

A parameter or endpoint makes the server fetch a URL (import, preview, webhook, avatar-by-URL).

## Procedure

1. Give every URL-accepting parameter its own canary token so callbacks attribute exactly.
2. Probe with the canary URL first; a token-matched callback is the only blind confirmation.
3. Only after callback proof, map internal reach differentially (loopback/link-local markers) — never bulk-scan internal ranges.
4. Try parser differentials (0x7f.1, 2130706433, [::1], redirect-to-internal) only against the canary to learn the filter, then re-prove.

## Pitfalls

- A 200 response or a reflected URL is not SSRF proof.
- Cloud metadata reads are impact escalation after proof, bounded to a marker/version, never credential dumps.

## Verification

Callback log shows the exact token, source, and timestamp for the proving request.
