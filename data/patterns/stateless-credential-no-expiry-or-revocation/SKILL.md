---
name: stateless-credential-no-expiry-or-revocation
description: >-
  Detects self-contained credentials - signed client ids, JWTs, signed URLs,
  HMAC cookies - that carry no expiry, or whose expiry is decoded but never
  checked, and for which no revocation path exists short of rotating the
  signing key and invalidating every holder at once.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "secrets-crypto-reviewer"
cwe: ["CWE-613","CWE-672"]
applicable_languages: ["*"]
language_agnostic: true   # logic defect, not syntax-bound
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# Stateless credential with no expiry or revocation path

## What This Checks

A credential verified by signature rather than lookup, where:

- there is no `exp` / `iat`+max-age in the signed payload, **or**
- an issued-at or expiry field is decoded but never compared, **and**
- no revocation list, version counter, or per-subject key is consulted

Because nothing is stored, the credential is valid for the life of the signing
key. The only remediation for one bad credential is rotating the key, which
invalidates every credential simultaneously - usually the exact outage the
stateless design was chosen to avoid.

## Detection Pattern

```bash
# verification without a time check
grep -rniE 'compare_digest|verify|decode\(|jwt\.decode' . -A6 | \
  grep -niE 'exp|expire|max_age|not_after|leeway' || echo "no expiry check near verification"
# fields decoded and dropped
grep -rniE 'created_at|iat|issued|timestamp' . | grep -iE 'decode|payload|claims'
```

For a JWT library, check whether verification is configured to enforce `exp`
(some accept a token with no `exp` as valid by default), and whether `nbf`/`aud`
/`iss` are verified.

## Heuristics

- **Decoded but unused is the tell.** A timestamp parsed into a struct field and
  never compared is the signature of this defect, and it reads as safe to a
  casual reviewer because the field is right there.
- Ask the operational question: *what do we do when one of these leaks?* If the
  only answer is "rotate the key and break everyone", that is the finding.
- Check what the signed payload authorises. A signed identifier carrying a
  `redirect_uri`, a role, a tenant, or a price is far more serious than one
  carrying only a display name.
- Long-lived refresh tokens, signed download URLs, and "magic link" tokens are
  the usual instances.

## False Positive Guidance

- Short-lived credentials with an enforced `exp` are fine; confirm enforcement,
  do not infer it from the field's presence.
- If a revocation list, token version, or per-subject signing key exists and is
  consulted on every verification, this is not a finding.
- Where the design trade-off is explicit and documented, and the signed payload
  carries nothing security-relevant, rate Low - it is a missing lever rather
  than an open door. Say which.

## Remediation Template

Add an `exp` to the signed payload and reject expired credentials at
verification. Add a cheap revocation check that preserves the stateless fast
path - a deny-list of revoked hashes, or a per-subject version counter included
in the signature and compared against a small lookup. Both let you revoke one
credential without a mass outage.

## References

- CWE-613: Insufficient Session Expiration
- CWE-672: Operation on a Resource after Expiration or Release
- RFC 8725: JSON Web Token Best Current Practices
