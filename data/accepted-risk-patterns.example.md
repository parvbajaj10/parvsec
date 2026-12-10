---
artifact: accepted-risk-patterns-example
schema_version: "1.0"
description: >-
  Illustrative example of an accepted-risk pattern entry. This file is NOT
  consumed by the dedup-correlator. Use it only as a template when authoring
  real entries in accepted-risk-patterns.md.
---

# Accepted Risk Patterns - Example (not loaded)

This file is documentation only. The dedup-correlator reads `accepted-risk-patterns.md` exclusively. Do not expect entries here to affect scan results.

## Example Entry

```markdown
### PAT-ACC-001: MD5 Usage in Non-Security Cache Key Generation

- **Vulnerability class**: weak_crypto
- **CWE**: CWE-327
- **Affected scope**: `**/cache/**`, `**/util/HashUtil.*`
- **Accepted because**: MD5 is used only for cache key generation where collision
  resistance is not a security requirement. No passwords or authentication tokens
  are hashed with MD5.
- **Acceptance date**: 2024-06-15
- **Review date**: 2025-06-15
- **Tracker ticket**: VULN-042
- **Conditions**: Only applies to cache key generation. Any use of MD5 for
  authentication, password hashing, or integrity verification is NOT accepted.

Use of MD5 in the caching layer has been reviewed and accepted as a non-security
risk. Engineering is tracking migration to a faster non-cryptographic hash (xxHash)
as a tech-debt item, but this is not a security-blocking concern.
```

## Authoring Guidance

- Every field above is required. Entries missing required fields are ignored.
- Be specific in the `Affected scope` - use glob patterns, not general prose.
- The `Conditions` field is the most important: it scopes when the acceptance applies.
- Always link to the SEC board ticket that recorded the acceptance decision.
- Set `Review date` no more than 12 months from `Acceptance date`.

To promote this example to a real active pattern, copy the code block contents (without the fences) into the `## Active Patterns` section of `accepted-risk-patterns.md`.
