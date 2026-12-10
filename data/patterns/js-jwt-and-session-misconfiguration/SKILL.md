---
name: js-jwt-and-session-misconfiguration
description: >-
  Detects JWT verification and cookie/session settings that fail open in Node:
  jwt.decode used as if it verified, verify without an algorithms allowlist,
  secrets from a default or empty env var, and cookies missing HttpOnly,
  Secure or SameSite on a session credential.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "typescript-react-reviewer"
cwe: ["CWE-347","CWE-614","CWE-1004"]
applicable_languages: ["javascript","typescript"]
applicable_frameworks: ["express","hono","fastify","next","jsonwebtoken","jose"]
applicable_repos: ["all"]
---

# JWT and session misconfiguration in Node

## What This Checks

### JWT
- `jwt.decode(token)` used to obtain identity - it does **not** verify
- `jwt.verify(token, secret)` with no `algorithms` option (allows `alg`
  confusion, historically `none`)
- secret from `process.env.X || "dev-secret"` or an unchecked empty env var
- no `exp` enforcement, no `aud`/`iss` check, unbounded clock tolerance
- symmetric secret shared with a component that should only validate
- trusting claims like `role`, `tenant`, `isAdmin` from the token without
  re-checking server-side authority

### Cookies / sessions
- session cookie without `httpOnly`, without `secure`, or `sameSite: 'none'`
  without a documented cross-site need
- session identifier not rotated on privilege change or login
- logout that clears the client cookie but leaves the server session valid

## Detection Pattern

```bash
grep -rnE 'jwt\.(decode|verify|sign)\(|jose|createRemoteJWKSet' --include='*.[jt]s' .
grep -rnE 'algorithms\s*:|ignoreExpiration|clockTolerance' --include='*.[jt]s' .
grep -rnE 'setCookie|res\.cookie|cookie\(|Set-Cookie' --include='*.[jt]s' .
grep -rnE 'httpOnly|sameSite|secure\s*:' --include='*.[jt]s' .
grep -rnE 'process\.env\.[A-Z_]*(SECRET|KEY|TOKEN)[A-Z_]*\s*\|\|' --include='*.[jt]s' .
```

## Heuristics

- `decode` vs `verify` is the highest-yield check in this pattern and reads
  almost identically at a glance. Grep for `decode` specifically and check what
  the result is used for.
- A `||` fallback on a secret means production silently runs on a known value
  if the env var is missing. Startup should fail instead.
- Missing `algorithms` matters even with an HMAC secret: a token presenting a
  different `alg` may be validated along an unintended path.
- `httpOnly` absent is only exploitable with an XSS primitive - but on a
  platform that hosts user-authored JS, assume that primitive exists and rate
  accordingly.
- Check the *effective* cookie options: a framework default can be overridden
  per-route, and a proxy can strip `Secure` when terminating TLS.

## False Positive Guidance

- `decode` used purely for non-security purposes (reading `kid` before
  selecting a key, logging an unverified claim) is fine if the value is never
  trusted - confirm it is not.
- Short-lived, non-credential tokens with lower requirements are Low.
- A cookie that is not a session credential (theme, locale) does not need
  `httpOnly`.
- Local-dev-only configuration guarded by an environment check is Low, provided
  the check cannot be satisfied in production.

## Remediation Template

Always `verify` with an explicit `algorithms` allowlist, required `exp`, and
`aud`/`iss` checks. Fail startup when a secret env var is unset rather than
falling back. Set session cookies `httpOnly`, `secure`, `sameSite: 'lax'` (or
`strict`), rotate the identifier on login and privilege change, and invalidate
server-side on logout. Re-derive authority from the server on each request
rather than trusting a role claim.

## References

- CWE-347: Improper Verification of Cryptographic Signature
- RFC 8725: JWT Best Current Practices
- OWASP Session Management Cheat Sheet
