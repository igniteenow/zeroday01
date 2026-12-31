---
name: idor-hunting
description: Find horizontal IDOR by enumerating adjacent object ids.
version: 1.0.0
author: zeroday
created_by: builtin
category: access-control
tags:
- idor
- authorization
- access-control
- enumeration
triggers:
- path:/(basket|orders?|cards?|address|users?|profile|wallet|invoices?)/
- auth:authenticated
modules:
- idor
- idor_auth
tools: []
success_criteria:
- authenticated response returns another user's owner id
- unauthenticated baseline does not return the same data
requires:
- authenticated-session
grants:
- cross-user-data
---

# IDOR hunting

## When to use

Numeric per-user resources (`/basket/1`, `/order/2`, `/users/3`) reachable while
authenticated — the classic horizontal-privilege surface.

## Procedure

1. Confirm the collection is **auth-gated**: unauthenticated request must NOT
   return 200 with data (public collections have no horizontal signal).
2. Authenticate (self-register + login) and hold the JWT/cookie.
3. Probe `/{resource}/{1..N}` and extract owner ids from the body — keys like
   `"UserId"`, `"userId"`, `"owner_id"`, `"id"`.
4. Flag when a response returns an owner id that is **not** the session's own
   (recover your own id from the JWT payload `sub`/`data.id` or `/whoami`).

Candidate resources: `basket`, `order`, `card`, `address`, `delivery`,
`message`, `comment`, `invoice`, `wallet`, `user`, `profile`, `payment`,
`feedback`.

## Pitfalls

- A 200 on every id is NOT IDOR if the body always shows *your own* id — you
  need another user's id to prove horizontal access.
- SPA apps alias many routes to one endpoint; dedupe findings by resource, not
  by every distinct numeric path.

## Verification

Show a response that returns another user's owner id while authenticated as a
different user — capture that exact request/response.
