---
name: access-control-matrix
description: 'Identity-matrix authz: anon/userA/userB/admin per endpoint.'
version: 1.0.0
author: zeroday
created_by: builtin
category: access-control
tags:
- bola
- idor
- authz
- matrix
triggers:
- path:/admin|/api/users|/account|/manage|/internal
- auth:authenticated
modules:
- idor_auth
- admin_access
- mass_assignment
tools: []
success_criteria:
- userB reads/modifies userA's object (cross-identity exposure)
- anonymous or low-privilege identity reaches an admin function
requires:
- authenticated-session
grants:
- cross-user-data
- admin-access
---

# Access control matrix

## When to use

Authenticated endpoints expose per-user objects or privileged functions.

## Procedure

1. Build the identity set first: anon, userA, userB, admin (env-ref credentials, never in reports).
2. Replay each candidate endpoint as every identity; diff status + owner fields, not just status.
3. Confirm only on cross-identity data exposure or a privileged state change on a throwaway record.
4. Try mass-assignment on profile update (role/isAdmin fields) and verify the privilege actually changed.

## Pitfalls

- 200 for everyone on public data is not broken access control.
- SPA shell 200s must be body-diffed against the root page.

## Verification

Matrix table shows exactly which identity saw whose data, with the proving request/response pair.
