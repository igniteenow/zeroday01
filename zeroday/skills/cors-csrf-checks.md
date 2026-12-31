---
name: cors-csrf-checks
description: CORS reflection and CSRF token validation, proven with origins.
version: 1.0.0
author: zeroday
created_by: builtin
category: access-control
tags:
- cors
- csrf
- origin
triggers:
- path:/api/
- header:access-control-allow-origin
modules:
- cors
- csrf
tools: []
success_criteria:
- arbitrary Origin reflected with credentials allowed
- state-changing request succeeds without/with a forged CSRF token
requires:
- authenticated-session
grants:
- cross-origin-session-theft
---

# Cors csrf checks

## When to use

API endpoints answer cross-origin, or state-changing forms exist.

## Procedure

1. Send Origin: https://evil.example and check ACAO reflection plus Access-Control-Allow-Credentials.
2. Try null origin and subdomain-suffix origins (target.evil.example) for matcher flaws.
3. CSRF: replay a state change with the token removed, then with a token from another session.
4. Confirm impact on a throwaway record; revert the change.

## Pitfalls

- ACAO:* without credentials is usually not exploitable for authenticated data.
- SameSite=Lax may block the CSRF even without a token — test the actual cookie.

## Verification

Response headers + the cross-origin/state-change request pair that proved it.
