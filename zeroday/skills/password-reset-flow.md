---
name: password-reset-flow
description: Reset-token entropy, host-header poisoning, and expiry.
version: 1.0.0
author: zeroday
created_by: builtin
category: authentication
tags:
- password-reset
- token
- host-header
triggers:
- path:/forgot|/reset|/recover|/password
modules:
- password_reset
- security_question_reset
- host_header
tools: []
success_criteria:
- reset link host is poisoned via Host/X-Forwarded-Host
- token is predictable, reusable, or valid after use/expiry
requires: []
grants:
- account-takeover
- authenticated-session
---

# Password reset flow

## When to use

A forgot/reset password flow exists.

## Procedure

1. Request resets for a throwaway account; collect token shape/length/entropy across samples.
2. Replay a used token and an expired token; both must fail.
3. Poison Host and X-Forwarded-Host on the reset request and inspect the generated link host (own mailbox only).
4. Check account-enumeration differentials in the reset response.

## Pitfalls

- Resetting another user's password is out of bounds — throwaway accounts only.
- A long token is not proof of entropy; look for timestamp/sequence structure.

## Verification

Poisoned link or token-reuse transcript for the throwaway account.
