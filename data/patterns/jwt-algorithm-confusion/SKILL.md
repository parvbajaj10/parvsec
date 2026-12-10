---
name: jwt-algorithm-confusion
description: >-
  Runtime JWT verification bypass on a live target (the blackbox counterpart to
  the js- code pattern): the server honours an attacker-chosen `alg`. alg:none
  accepted (unsigned token treated as valid), RS256->HS256 confusion where the
  RSA public key is used as the HMAC secret so an attacker signs their own token,
  and `kid` header injection (path traversal / SQLi / command in the key
  identifier) that points verification at an attacker-controlled key. The
  differential is a forged/altered token that still verifies.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "blackbox-web-reviewer"
language_agnostic: true
cwe: ["CWE-347"]
applicable_languages: ["*"]
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# JWT algorithm confusion (runtime)

## What This Checks

A service that verifies JWTs but lets the TOKEN dictate how it is verified.
Sub-classes:

1. **`alg: none`.** The verifier accepts a header `{"alg":"none"}` (or `None`,
   `NONE`, `nOnE`) with an empty signature and treats the token as valid. An
   attacker edits the payload (`role`, `sub`, `admin`) and drops the signature.
2. **RS256 -> HS256 confusion.** The service is configured for RS256 (asymmetric)
   but its verify call trusts the token's `alg`. The attacker switches `alg` to
   HS256 and signs the token with the SERVER'S PUBLIC KEY as the HMAC secret. The
   public key is public, so the attacker forges arbitrary valid tokens.
3. **`kid` injection.** The `kid` (key id) header selects the verification key by
   file path, DB lookup, or URL. If unsanitized: path traversal to a predictable
   file (`/dev/null`, a known public file), SQL injection returning an
   attacker-known key, or `jku`/`x5u` pointing at an attacker-hosted JWKS.
4. **Weak/absent claim checks alongside** - no `exp`, no `aud`/`iss` binding - which
   compound any of the above.

## How To Test

```
# Decode the token; edit header/payload; re-encode base64url (no padding).
# a) alg:none  - set header {"alg":"none","typ":"JWT"}, change payload, empty sig:
printf '%s' '{"alg":"none","typ":"JWT"}' | base64 | tr '+/' '-_' | tr -d '='   # header
#   send  <header>.<payload>.   (trailing dot, empty signature)
# b) RS256->HS256 - fetch the RSA public key (JWKS /.well-known, TLS cert, or docs),
#   set alg=HS256, HMAC-sign header.payload using the PEM public key bytes as the key:
#   openssl dgst -sha256 -hmac "$(cat pubkey.pem)" -binary <<<"$header.$payload" | base64url
# c) kid injection - set kid to "../../dev/null" and sign with an empty/known key, or
#   a SQLi payload, or jku: https://attacker/jwks.json ; resend.
# Send each forged token to a protected endpoint; a 200 with attacker claims honoured
# (e.g. admin data) proves the bypass.
```

## The differential that proves it

```
baseline:         server-issued token          -> 200, own identity
alg:none forge:   unsigned, edited payload      -> 200 with edited claims = accepted
RS256->HS256:     HS256 token signed w/ pubkey  -> 200 = algorithm confusion
kid injection:    kid points at attacker key    -> 200 = key selection is attacker-controlled
```
A real finding needs a token the SERVER DID NOT ISSUE (or one you altered) to
verify and grant access. Forge only tokens for accounts you control or elevate to.

## Detection Pattern

```bash
# code review of the verify path: token-dictated algorithm, no allowlist
grep -rniE 'jwt\.(decode|verify)|verifyJwt|parseClaimsJws|JWT\.decode|jsonwebtoken|jose|\
pyjwt|jjwt|nimbus' --include='*.js' --include='*.ts' --include='*.py' \
  --include='*.java' --include='*.kt' --include='*.go' --include='*.rb' .
# missing algorithms allowlist / alg:none allowed / kid used as a lookup key
grep -rniE 'algorithms?\s*[:=]|alg\b|none|verify_signature\s*[:=]\s*False|kid|jku|x5u|\
setAllowedClockSkew|getKeyById' .
```

## Heuristics

- The root cause is always the same: verification trusts the token's own `alg`/`kid`
  instead of a server-pinned algorithm and key. If the server does not pass an
  explicit `algorithms=[...]` allowlist, suspect confusion.
- RS256->HS256 works only when the public key is obtainable AND the verify call
  keys HMAC off it. Both are common (JWKS endpoints are public by design).
- `alg:none` is often re-enabled by a permissive library default or a `decode`
  used where `verify` was meant - check the exact call.
- `kid`/`jku`/`x5u` turn key selection into an injection surface; treat any
  file/DB/URL lookup on those headers as a sink.
- Severity tracks the claims the token gates: forging an admin/sub is critical
  account takeover / privilege escalation.

## False Positive Guidance

- The verifier pins a single algorithm via an explicit allowlist (`algorithms:
  ['RS256']`) and rejects `none`/HS256 tokens - not confusion.
- The signing key is symmetric-only AND never exposed, with `none` rejected - the
  RS256->HS256 vector does not apply.
- `kid` is validated against a fixed allowlist / used only as an opaque map key
  with no file/DB/URL fetch - not injectable.
- A forged token is rejected (401) at the protected endpoint - the manipulation
  did not verify; capture the rejection as evidence of a correct control.

## Remediation Template

Verify with a server-pinned algorithm allowlist (`algorithms=['RS256']` or a
single expected `alg`); never let the token choose. Reject `alg: none` outright.
Keep symmetric (HS*) and asymmetric (RS*/ES*) keys strictly separated so a public
key can never be used as an HMAC secret. Resolve `kid` only through a fixed, local
key set; ignore `jku`/`x5u` or pin them to a trusted host. Enforce `exp`, `aud`,
and `iss` on every verify.

## References

- CWE-347: Improper Verification of Cryptographic Signature
- RFC 8725 (JWT Best Current Practices); Auth0 "Critical vulnerabilities in JSON Web Token libraries"
- PortSwigger JWT attacks (alg confusion, kid injection); OWASP JWT Cheat Sheet
