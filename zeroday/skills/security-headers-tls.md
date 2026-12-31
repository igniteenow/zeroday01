---
name: security-headers-tls
description: Header/TLS posture as hardening evidence, never inflated.
version: 1.0.0
author: zeroday
created_by: builtin
category: misconfiguration
tags:
- headers
- tls
- hardening
triggers:
- path:^/$
- header:strict-transport-security|content-security-policy
modules:
- security_headers
- tls_config
- cookie_flags
- http_methods
tools:
- testssl
success_criteria:
- missing/weak headers recorded as hardening with exact response headers
- TLS protocol/cipher weaknesses shown by handshake, not banner
requires: []
grants: []
---

# Security headers tls

## When to use

Every engagement — the baseline posture check.

## Procedure

1. Capture response headers on the root and an authenticated page; diff them.
2. Grade CSP by directives (unsafe-inline/eval, wildcard sources), not mere presence.
3. Probe TLS versions/ciphers by handshake; expired/self-signed is a finding, old-but-valid is hardening.
4. Keep every header/TLS item in the hardening bucket unless a concrete exploit pairs with it.

## Pitfalls

- Missing HSTS on a loopback/dev target is not a client finding.
- Header findings never confirm a vulnerability class by themselves.

## Verification

Exact header block / handshake result attached to each item.
