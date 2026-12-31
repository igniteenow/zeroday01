---
name: race-condition-proof
description: Race windows on redeem/coupon/balance with bounded parallelism.
version: 1.0.0
author: zeroday
created_by: builtin
category: logic
tags:
- race
- logic
- coupon
triggers:
- path:/coupon|/redeem|/checkout|/transfer|/withdraw|/claim|/vote
modules:
- race_condition
- business_logic
- coupon_minting
tools: []
success_criteria:
- single-use action succeeds more than once under parallel requests
- final balance/count reflects the duplicated effect
requires:
- authenticated-session
grants:
- logic-abuse
---

# Race condition proof

## When to use

A single-use or balance-checked action exists (coupon, credit, vote, withdrawal).

## Procedure

1. Establish the serial baseline: second redemption must fail when sent sequentially.
2. Fire a bounded parallel burst (same session, synchronized start) and count successes.
3. Verify the persisted effect (balance/redemption count), not just 200s.
4. Use throwaway accounts/records; report the burst size and success count.

## Pitfalls

- Parallel 200s with one persisted effect is correct locking, not a race.
- Rate-limit 429s can mask the window — note the governor settings used.

## Verification

Persisted state shows the duplicated effect with the burst transcript.
