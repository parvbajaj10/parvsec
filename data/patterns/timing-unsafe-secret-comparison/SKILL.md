---
name: timing-unsafe-secret-comparison
description: >-
  Detects secrets, tokens, HMAC signatures, API keys or OTPs compared with a
  short-circuiting equality operator instead of a constant-time comparison. A
  timing oracle on a signature check lets an attacker recover it byte by byte
  and forge the value it protects.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "secrets-crypto-reviewer"
cwe: ["CWE-208","CWE-203"]
applicable_languages: ["*"]
language_agnostic: true   # logic defect, not syntax-bound
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# Timing-unsafe secret comparison

## What This Checks

Equality on a security value using an operator that returns early on first
mismatch:

- Python: `==`, `!=`, `in` on tokens/signatures instead of
  `hmac.compare_digest` / `secrets.compare_digest`
- Java/Kotlin: `equals`, `==`, `String.contentEquals` instead of
  `MessageDigest.isEqual`
- JS/TS: `===` instead of `crypto.timingSafeEqual`
- Go: `==` instead of `subtle.ConstantTimeCompare`

Applies to: HMAC/webhook signatures, API keys, bearer tokens, session ids, CSRF
tokens, password-reset tokens, OTPs, and license keys.

## Detection Pattern

```bash
grep -rniE '(signature|hmac|token|secret|api_?key|otp|digest|nonce)\s*(==|!=|===)' .
grep -rniE '\.equals\((.*)(signature|token|secret|hmac|key)' .
# and confirm the safe primitives are actually used where expected
grep -rniE 'compare_digest|timingSafeEqual|MessageDigest\.isEqual|ConstantTimeCompare' .
```

The second grep is as important as the first: find the comparisons that *should*
have been safe and check them.

## Heuristics

- Length-dependent early exit leaks length too. Hash both sides to a fixed
  length before comparing when the secret length is itself sensitive.
- Remote timing attacks are noisy but practical against a signature verified on
  every request, and trivially practical for a co-located attacker.
- Severity follows what the value protects. A forgeable webhook HMAC that drives
  state changes is High; a timing leak on a non-security token is
  informational.
- Check the whole comparison chain: a safe `compare_digest` preceded by an
  unsafe prefix/length check reintroduces the oracle.
- Also flag secrets compared inside a dict/list membership test - `in` is not
  constant time.

## False Positive Guidance

- Comparing non-secret identifiers (usernames, resource ids, enum values) is
  fine - `==` there is not a finding.
- A comparison that happens only after the request is already authenticated and
  rate-limited is lower severity, not zero.
- Frameworks that verify signatures internally (a vendor SDK) are safe; verify
  the SDK is doing it rather than assuming.

## Remediation Template

Use the platform constant-time primitive, and apply it to the full value.
Rate-limit and log verification failures so a byte-by-byte attack is
observable. Where the comparison is on a user-supplied token against a stored
one, store and compare a hash rather than the raw value.

## References

- CWE-208: Observable Timing Discrepancy
- Python `hmac.compare_digest`; Node `crypto.timingSafeEqual`;
  Java `MessageDigest.isEqual`; Go `subtle.ConstantTimeCompare`
