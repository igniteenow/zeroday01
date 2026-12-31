---
name: open-redirect-proof
description: Open redirect via allowlist bypass differentials.
version: 1.0.0
author: zeroday
created_by: builtin
category: access-control
tags:
- redirect
- phishing
triggers:
- param:^(next|redirect|return|returnurl|url|continue|goto|dest|destination)$
- path:/login|/logout|/redirect
modules:
- open_redirect
- redirect_allowlist
- client_redirect
tools: []
success_criteria:
- Location header (or client navigation) lands on an attacker host
- allowlist bypass variant (//host, /\host, @host) escapes the check
requires: []
grants:
- phishing-redirect
---

# Open redirect proof

## When to use

Login/logout flows accept a return/next/redirect parameter.

## Procedure

1. Baseline with an in-app path; then an absolute attacker URL; compare Location.
2. Walk bypass shapes: protocol-relative, backslash, @-userinfo, whitespace/control-char prefixes, open-redirect chains via in-app paths.
3. Check client-side redirects in JS (location assignment from query params) in the browser.
4. Report the exact bypass that escaped; a blocked absolute URL with a working //host is still a finding.

## Pitfalls

- Redirecting to a subdomain of the target is not automatically open redirect.
- A redirect that requires an already-authenticated admin click lowers severity — say so.

## Verification

curl -i shows Location to the attacker host for the proving parameter value.
