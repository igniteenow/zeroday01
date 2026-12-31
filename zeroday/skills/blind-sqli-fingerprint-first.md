---
name: blind-sqli-fingerprint-first
description: Fingerprint the DBMS before firing time-based SQLi canaries.
version: 1.0.0
author: zeroday
created_by: builtin
category: injection
tags:
- sqli
- blind
- fingerprint
- false-positive
triggers:
- param:^(q|query|search|id|name|filter)$
- path:/search|/products?|/users?
modules:
- blind_sqli
- sqli
tools: []
success_criteria:
- DBMS fingerprinted from an error signature before any timing canary
- two consistent engine-correct delays (absolute + delta)
requires: []
grants:
- db-read
---

# Blind SQLi — fingerprint first

## When to use

Blind/time-based SQL injection testing. Firing a sleep canary at the wrong
database engine produces phantom criticals.

## Procedure

1. **Fingerprint the DBMS first** by eliciting a syntax-breaking error. A bare
   `'` often does NOT error (it balances in a `LIKE`); use `1' ORDER BY 1--`.
   Match signatures: `SQLITE_ERROR` / `sqlite3.`; `syntax error at or near` /
   `PostgreSQL`; `You have an error in your SQL syntax` / `MySQL`; `Microsoft
   SQL Server` / `Unclosed quotation mark`.
2. Sort sinks by SQL-suggestive path (`search|query|find|product|user|login`)
   before probing.
3. **Fire only canaries matching the engine.** SQLite has no sleep function —
   skip time-based entirely; let error-based SQLi cover it.
4. **Consistent-timing proof, not one spike**: baseline = min of two benign
   timings; payload delay = min of two runs; require slow ≥ sleep seconds AND
   delta ≥ threshold (e.g. 3s / 2s).

## Pitfalls

- Never count a single latency spike as a blind-SQLi finding.
- A canary that is merely reflected in the response is not SQLi.

## Verification

Two consistent, engine-correct timings (absolute slow + delta) for the same
payload, against the fingerprinted DBMS.
