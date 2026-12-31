---
name: nosql-operator-injection
description: NoSQL operator injection in JSON login/query bodies.
version: 1.0.0
author: zeroday
created_by: builtin
category: injection
tags:
- nosql
- mongodb
- operator
triggers:
- path:/login|/api/auth|/search
- tech:mongo|nosql
modules:
- nosql_injection
- nosql_body
tools: []
success_criteria:
- operator payload ($ne/$gt) authenticates or widens a query result set
- boolean operator pair gives a stable differential
requires: []
grants:
- auth-bypass
- db-read
- authenticated-session
---

# Nosql operator injection

## When to use

JSON APIs pass request bodies into a document store (login, search, filters).

## Procedure

1. Baseline the login/query with wrong credentials and record the failure shape.
2. Swap the password value for an operator object ({"$ne": null}) and compare.
3. Confirm with a second operator ($gt) and a negative control that must fail.
4. For search sinks, widen-then-narrow the result set to prove query control.

## Pitfalls

- A 500 from a type error is not injection.
- Timing differences alone do not confirm NoSQL injection.

## Verification

Authenticated response (token/session) from the operator payload, absent for the negative control.
