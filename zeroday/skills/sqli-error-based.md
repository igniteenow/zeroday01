---
name: sqli-error-based
description: Error/boolean SQLi with differential proof per sink.
version: 1.0.0
author: zeroday
created_by: builtin
category: injection
tags:
- sqli
- error-based
- boolean
triggers:
- param:^(id|q|query|search|name|email|username|filter|sort|category)$
- path:/search|/login|/products?|/users?
modules:
- sqli
- json_sqli
tools:
- sqlmap
success_criteria:
- DB error signature elicited by a syntax-breaking probe
- boolean pair (true/false) gives a stable differential response
requires: []
grants:
- db-read
---

# Sqli error based

## When to use

A parameter plausibly reaches a SQL query — search, login, id lookups, sort/filter.

## Procedure

1. Baseline first: record status/length/body hash for the benign value.
2. Break syntax with a quote-bearing probe (1' ORDER BY 1--) and match DBMS error signatures.
3. Confirm with a boolean pair whose true/false responses differ stably across two runs.
4. Extract only ground truth (DB version, current user) as impact proof; no table dumps.

## Pitfalls

- A generic 500 is not SQLi — require a DBMS signature or a stable boolean differential.
- WAF block pages mimic errors; compare against a known-benign quote in a non-SQL field.

## Verification

Re-issuing the proving pair reproduces the error/differential; the benign baseline does not.
