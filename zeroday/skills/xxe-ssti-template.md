---
name: xxe-ssti-template
description: XXE and SSTI with canary entities and arithmetic markers.
version: 1.0.0
author: zeroday
created_by: builtin
category: injection
tags:
- xxe
- ssti
- template
triggers:
- param:^(template|name|title|preview|render|xml|data)$
- path:/upload|/import|/render|/preview|/xml
modules:
- xxe
- xxe_upload
- ssti
- ssti_auth
tools:
- oast-canary
success_criteria:
- template arithmetic evaluates ({{7*7}} -> 49) in the response
- external entity triggers a canary callback or reads a marker file
requires: []
grants:
- file-read
- code-execution
---

# Xxe ssti template

## When to use

Input reaches a template engine or an XML parser (uploads, imports, previews, greetings).

## Procedure

1. SSTI: probe with two different arithmetic markers; evaluation of both rules out reflection.
2. Identify the engine from error text before escalating; escalate only to a computed marker.
3. XXE: define an external entity pointing at the canary; callback token is blind proof.
4. File-read entities target a known marker file; content signature confirms.

## Pitfalls

- 49 in the response is proof only if 49 was not in the request and a second marker also evaluates.
- Billion-laughs/DoS entities are never sent.

## Verification

Marker evaluation or canary callback tied to the exact payload.
