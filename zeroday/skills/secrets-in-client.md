---
name: secrets-in-client
description: Secrets and debug surface shipped in JS bundles.
version: 1.0.0
author: zeroday
created_by: builtin
category: crypto
tags:
- secrets
- js
- exposure
triggers:
- path:\.js($|\?)|/static/|/assets/
- tech:spa|react|angular|vue|webpack
modules:
- js_secret_scan
- client_secrets
- obscure_files
tools: []
success_criteria:
- a credential-shaped string in a served bundle validates against its service shape
- source maps or .env-style files are publicly served
requires: []
grants:
- credential-material
---

# Secrets in client

## When to use

SPA targets ship JS bundles, source maps, or static config.

## Procedure

1. Scan full bundles (no byte cap) for key/token patterns and internal URLs.
2. Check for source maps, .env, config.json, and backup files at predictable paths; body-diff SPA fallbacks.
3. Classify finds: publishable keys (maps/analytics) are not secrets; server keys are.
4. Never use a found credential beyond a shape/identity check the engagement authorizes; redact in reports.

## Pitfalls

- Test/example keys in docs bundles are false positives.
- A JWT in localStorage is a design note, not a leaked secret.

## Verification

Bundle URL + redacted excerpt + why the key is server-side material.
