---
name: auth-session-hardening
description: Session fixation, cookie flags, and logout invalidation.
version: 1.0.0
author: zeroday
created_by: builtin
category: authentication
tags:
- session
- cookies
- fixation
triggers:
- path:/login|/signin|/auth|/logout
- header:set-cookie
modules:
- session_security
- cookie_flags
- broken_authentication
tools: []
success_criteria:
- session id unchanged across login (fixation) or valid after logout
- session cookie missing HttpOnly/Secure/SameSite is hardening, not confirmed auth
  bypass
requires:
- authenticated-session
grants:
- session-hijack
---

# Auth session hardening

## When to use

The app issues session cookies or bearer tokens at login.

## Procedure

1. Capture the pre-login session id, log in, and compare — rotation on privilege change is required.
2. Log out, then replay the old session/token against a protected endpoint.
3. Check cookie flags and token lifetime; report flag gaps as hardening with the exact Set-Cookie.
4. Test concurrent-session and password-change invalidation when those flows exist.

## Pitfalls

- Missing flags alone never confirm session hijack.
- A token that expires by clock is not logout invalidation — replay immediately.

## Verification

The replayed pre-login/post-logout credential returns protected data, or it does not and the cell is tested-clean.
