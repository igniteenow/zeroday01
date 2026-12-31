---
name: api-endpoint-discovery
description: Recover API paths from JS bundles and historical URLs.
version: 1.0.0
author: zeroday
created_by: builtin
category: recon
tags:
- api
- enumeration
- js
- wayback
- spa
triggers:
- path:/api|\.js($|\?)|/graphql
- tech:spa|react|angular|vue
modules:
- hidden_routes
- endpoint_behavior
- graphql
tools:
- wayback-cdx
- gau
success_criteria:
- a discovered path returns a body distinct from the SPA shell
- discovered paths enter the input surface before attack
requires: []
grants:
- api-surface
---

# API endpoint discovery

## When to use

SPA / JSON-API targets where the real attack surface is a REST/GraphQL API
that HTML forms never expose.

## Procedure

1. **JS-bundle extraction** — recover paths from minified bundles: backtick
   templates, `fetch(`/`axios`/`$http` calls, and substring/regex matches on
   `/api/...`-style strings. Do NOT byte-cap the scan — paths live past byte
   400K in large bundles.
2. **Historical URLs** — query the Wayback CDX API (and `gau`/`waybackurls` if
   installed) for every URL the domain ever served; removed features and admin
   endpoints hide here.
3. **Dedup + normalize** — group wildcard SPA routes to their single sink; keep
   the path, not every distinct query.

## Pitfalls

- SPA index fallback returns 200 on *any* path — diff the body against the root
  page; identical means app shell, not a real resource.
- Don't treat status 200 alone as "exposed"; compare bodies.

## Verification

Every discovered path is a candidate input surface — feed them into the
input-surface extractor before attacking.
