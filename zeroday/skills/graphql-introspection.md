---
name: graphql-introspection
description: GraphQL schema recovery and field-level authz checks.
version: 1.0.0
author: zeroday
created_by: builtin
category: api
tags:
- graphql
- introspection
- api
triggers:
- path:/graphql|/api/graphql
- tech:graphql
modules:
- graphql
tools:
- graphql-cop
success_criteria:
- introspection returns the schema (queries/mutations enumerated)
- a sensitive field/mutation answers without the required identity
requires: []
grants:
- api-surface
- cross-user-data
---

# Graphql introspection

## When to use

A GraphQL endpoint exists (often /graphql or under /api).

## Procedure

1. Probe introspection; if disabled, use field-suggestion errors and JS bundle queries to rebuild the schema.
2. Inventory mutations first — state-changing fields are the authz test set.
3. Replay sensitive queries/mutations as anon and as a second user; diff owner data.
4. Check batching/aliasing for rate-limit bypass on login/OTP mutations, bounded counts only.

## Pitfalls

- Introspection enabled is information disclosure, not automatically critical.
- GraphQL errors leaking stack traces are leads until data is shown.

## Verification

Schema excerpt + the exact query that returned another identity's data.
