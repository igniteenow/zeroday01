---
name: cache-host-header
description: Web-cache poisoning via unkeyed headers, marker-verified.
version: 1.0.0
author: zeroday
created_by: builtin
category: misconfiguration
tags:
- cache
- host-header
- poisoning
triggers:
- header:x-cache|age|cf-cache-status|via
- path:^/$|/static/
modules:
- cache_poisoning
- host_header
tools: []
success_criteria:
- poisoned marker served to a clean request from cache
- unkeyed header reflected into a cacheable response
requires: []
grants:
- stored-content-injection
---

# Cache host header

## When to use

A CDN/reverse cache sits in front of the app (Age/X-Cache headers).

## Procedure

1. Find a cacheable URL; record cache status headers for hit/miss behavior.
2. Inject a unique marker via X-Forwarded-Host/Host and check reflection.
3. Re-request clean (no poison headers) — the marker must come from cache to confirm.
4. Use a cache-buster parameter variant to avoid poisoning real users; purge/expire note in report.

## Pitfalls

- Reflection without cache storage is host-header injection, not cache poisoning.
- Never poison a production homepage without a buster-scoped URL.

## Verification

Clean request returns the marker with cache-hit headers.
