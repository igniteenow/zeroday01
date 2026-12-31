---
name: jwt-attacks
description: Forge and bypass JWTs via alg=none, weak HMAC, and RS256 confusion.
version: 1.0.0
author: zeroday
created_by: builtin
category: authentication
tags:
- jwt
- authentication
- authz
- forge
triggers:
- path:/login|/auth|/token
- header:authorization|set-cookie.*token
- tech:jwt
modules:
- jwt
- cloud_admin_jwt
tools:
- jwt_tool
success_criteria:
- forged token accepted on a protected endpoint (2xx + real data)
- baseline with no/invalid token was non-2xx or empty
requires:
- jwt-token
grants:
- auth-bypass
- admin-access
- authenticated-session
---

# JWT attacks

## When to use

Any endpoint that authenticates with a Bearer JWT or a `token` cookie. High
value when a login/register returns a JWT you can capture and modify.

## Procedure

Try in cost order; stop at the first hit per class but report all that hit.

1. **`alg:none`** — rebuild the token with `"alg":"none"` and an empty signature
   (`header.payload.`). Works only when the verifier accepts unsigned tokens.
2. **Weak HMAC secret** — brute the HMAC with `secret`, `password`, `changeme`,
   `key`, `123456`, and similar; sign a forged `{"role":"admin"}` payload.
3. **RS256 → HS256 algorithm confusion** — when the token is RS256-signed,
   recover the public key (see below) and sign a forged admin token with it
   using HS256. Verifiers that don't pin the algorithm accept it.

Public-key discovery paths: `/encryptionkeys/jwt.pub`, `/jwt.pub`,
`/public.pem`, `/.well-known/jwks.json`, `/.well-known/openid-configuration`.

## Pitfalls

- Oracle discipline: accept a forged token only when status is 2xx AND the
  baseline was non-2xx or the body shows real user data AND the body does NOT
  contain `unauthorized` / `invalid token` / `malicious`.
- Building a PEM from a JWKS: DER-encode the RSA SPKI by hand; pad base64url
  with a *string* `"="`, not `bytes` (bytes raises `TypeError` silently).

## Verification

Replay the forged token against a protected endpoint and confirm the status
change + returned data. Record the exact forged header/payload.
