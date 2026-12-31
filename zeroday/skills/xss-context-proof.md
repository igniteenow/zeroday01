---
name: xss-context-proof
description: Prove XSS by execution context, not reflection.
version: 1.0.0
author: zeroday
created_by: builtin
category: xss
tags:
- xss
- reflected
- stored
- dom
triggers:
- param:^(q|query|search|name|comment|title|message|input|keyword)$
- path:/search|/comment|/feedback|/profile
modules:
- reflected_xss
- stored_xss
- dom_xss
- api_xss
tools:
- headless-browser
success_criteria:
- payload executes in a real browser (marker/DOM effect observed)
- stored payload fires for a second identity/view
requires: []
grants:
- victim-browser-execution
---

# Xss context proof

## When to use

User input is reflected or stored and rendered — search boxes, comments, profile fields, error pages.

## Procedure

1. Identify the sink context first (HTML body, attribute, JS string, URL) — the breakout differs per context.
2. Use a unique marker payload per context; reflection of the marker alone is a lead, not a finding.
3. Confirm execution in the headless browser (dialog/DOM mutation/callback), with CSP noted.
4. For stored XSS, plant as one identity and trigger as another; clean up the planted record if the app allows.

## Pitfalls

- Encoded reflection (&lt;script&gt;) is safe output, not XSS.
- Self-XSS (only fires in your own session via your own input) is not a confirmed finding.

## Verification

Browser trace shows the marker executing; the exact URL/record reproduces it.
