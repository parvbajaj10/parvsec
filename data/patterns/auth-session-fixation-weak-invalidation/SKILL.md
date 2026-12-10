---
name: auth-session-fixation-weak-invalidation
description: >-
  Live authentication/session weaknesses that need no injection to exploit: a
  session identifier not rotated on privilege change (fixation), logout or
  password-change that does not invalidate existing sessions/tokens server-side,
  and access tokens with no usable expiry or revocation. Tested by observing
  identifier lifecycle and by continuing to use a token after it should be dead.
version: "1.0.0"
status: "active"
cwe: ["CWE-384", "CWE-613", "CWE-565"]
reviewer_lane: "blackbox-web-reviewer"
applicable_languages: ["*"]
language_agnostic: true
applicable_frameworks: ["*"]
applicable_repos: ["all"]
provenance: "generic"
---

# Session fixation and weak session/token invalidation

## What This Checks

Three lifecycle defects an attacker exploits without any payload:

1. **Session fixation** - the session identifier is *not* regenerated when the
   trust level changes (anonymous → authenticated, user → step-up/admin). An
   attacker who planted or knows the pre-auth identifier now holds the
   authenticated one.
2. **Weak logout / password-change invalidation** - logout or credential change
   clears the client cookie but the server-side session, refresh token, or JWT
   stays valid. A stolen token survives the very action meant to kill it.
3. **No expiry / no revocation** - a stateless access token with a far-future or
   absent `exp`, and no revocation list, so a single leak is permanent access.

## How To Test

```
# 1. Fixation: capture the session id BEFORE login, authenticate, compare AFTER.
#    Same value across the boundary = fixation.
#    (cookie SESSIONID / Set-Cookie before vs after POST /login)

# 2. Invalidation after logout: grab an authenticated token, hit logout,
#    then REUSE the old token on a protected route:
curl -sS -H "Authorization: Bearer $OLD_TOKEN" \
  https://app.example.com/api/v1/me            # 200 after logout = weak invalidation

# 3. Invalidation after password change: change the password, then reuse a
#    session established BEFORE the change - it should be dead, and often is not.

# 4. Expiry: decode the access token's `exp` (base64 the JWT payload - do NOT
#    print the signature). If exp is absent/very distant and no refresh rotation
#    exists, a leaked token is effectively permanent.
```

Use two of your **own** sessions for this - no other user's data is touched.

## The differential that proves it

```
fixation:      sid BEFORE login == sid AFTER login                       ← finding
weak logout:   GET /me with OLD token AFTER logout → 200 (expected 401)   ← finding
no-revoke:     GET /me with pre-password-change token → 200 (expected 401)← finding
```

Each is a clean expected-vs-actual pair. Redact the token values themselves in
the report - reference them by label, never paste a full session token.

## Heuristics

- Fixation matters most where the identifier is attacker-plantable (URL param,
  subdomain cookie, a login flow that accepts a supplied session id).
- "Logout works" in the UI usually just deletes the client cookie - always test
  the *server-side* death of the token, not the browser state.
- Refresh tokens are the real prize: a logout that kills the access token but
  leaves the refresh token alive is still weak invalidation.
- Absent cookie flags (`HttpOnly`, `Secure`, `SameSite`) compound these - note
  them, but the lifecycle defect is the finding here, not the flags alone.

## False Positive Guidance

- The session id **does** rotate on login/step-up - fixation not present.
- Old tokens return `401` after logout / password change - invalidation working.
- Short-lived access tokens (minutes) with server-side refresh rotation and a
  revocation path - the "no expiry" concern does not apply; confirm the lifetime.
- A token still valid for a few seconds after logout due to cache TTL, with a
  documented short bound, is a minor issue, not full failure - calibrate severity.

## Remediation Template

Regenerate the session identifier on every privilege change. On logout and
credential change, invalidate the server-side session AND all refresh tokens for
that principal (bump a per-user token epoch / maintain a revocation list for
stateless tokens). Keep access-token lifetimes short with rotating refresh
tokens. Set `HttpOnly`, `Secure`, `SameSite` on session cookies.

## Evidence & scope

`evidence_type: http`. Uses only your own accounts; no other user's data is read.
Never paste raw tokens into the report - label them. Respect pack §2/§3.

## References

- CWE-384: Session Fixation
- CWE-613: Insufficient Session Expiration
- OWASP Session Management Cheat Sheet; OWASP ASVS V3 (Session Management)
