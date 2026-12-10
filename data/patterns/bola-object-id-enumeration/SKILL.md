---
name: bola-object-id-enumeration
description: >-
  Broken Object Level Authorization (BOLA / IDOR). A live API returns or mutates
  an object addressed by an identifier in the path, query, or body, without
  checking that the authenticated caller owns or may access that object. Tested
  by requesting another tenant's object id with your own token and observing the
  object come back. The single highest-yield API bug class.
version: "1.0.0"
status: "active"
cwe: ["CWE-639", "CWE-284", "CWE-566"]
reviewer_lane: "blackbox-api-reviewer"
also_lanes: ["api-authz-reviewer"]
applicable_languages: ["*"]
language_agnostic: true
applicable_frameworks: ["*"]
applicable_repos: ["all"]
provenance: "generic"
---

# BOLA / IDOR - object-id access without ownership check

## What This Checks

Any endpoint that takes an object identifier - `/accounts/{id}`,
`?orderId=`, `{"documentId": ...}` - and returns or mutates that object based on
the id alone, trusting that the client would only ever send its own ids. The
server must independently confirm the authenticated principal is authorized for
*that* object. When it does not, a caller swaps in another user's id and reads
or changes their data.

Test on **every method**, not just GET. `PATCH`, `PUT`, and `DELETE`
authorization is forgotten far more often than read authorization.

## How To Test (requires two same-privilege accounts - pack §4)

The proof is a differential between two accounts of the **same** privilege
level. This is not a privilege-escalation test; it is a horizontal-access test.

```
# 1. As User A, create/observe an object and note its id.
curl -sS -H "Authorization: Bearer $PARVSEC_CRED_USER_A" \
  https://api.example.com/api/v1/accounts/1001            # 200, owner=user_a

# 2. As User A, request User B's object id.
curl -sS -H "Authorization: Bearer $PARVSEC_CRED_USER_A" \
  https://api.example.com/api/v1/accounts/1002            # BOLA if 200 + user_b data
```

Id-shape tactics, in order of preference:
- **Sequential / small integers** - enumerate `id-1`, `id+1`.
- **UUIDs / opaque ids** - you cannot guess them, so *obtain* User B's id
  legitimately from User B's own session, then replay it from User A. "Unguessable
  id" is not an access control; treat an opaque id as no protection at all.
- **Encoded ids** - base64 / hashids often decode to a sequential integer. Decode
  before concluding it is unpredictable.
- **Indirect references** - an id echoed in a list/search response for User A that
  actually belongs to a shared or foreign object.

## The differential that proves it

A finding requires the expected-vs-actual contrast, per the evidence contract:

```
baseline (A→A):       GET /accounts/1001  as USER_A  → 200, owner "user_a"
cross-account (A→B):  GET /accounts/1002  as USER_A  → 200, owner "user_b"   ← BOLA
expected:             GET /accounts/1002  as USER_A  → 403 / 404
```

Take the **minimum proof** - one field confirming it is User B's object - and
**redact** User B's PII (`"owner":"user_b","balance":"REDACTED"`). Do not page
through other users' data; one confirmed cross-read is the finding.

## Heuristics

- A `404` for a foreign id can still be BOLA if the object exists but is hidden;
  compare timing / error body against a truly-nonexistent id.
- Object ids in JWT/cookie claims are still client-supplied - a `sub` or
  `account_id` claim the server trusts without re-checking ownership is BOLA.
- Nested routes hide it: `/users/{me}/orders/{orderId}` may check `me` but not
  that `orderId` belongs to `me`.
- Write BOLA (mutating another user's object) is higher severity than read BOLA.

## False Positive Guidance

- **Deliberately shared objects** (public documents, org-wide resources) are not
  BOLA - confirm the object is meant to be private first.
- **A `403`/`404` that is consistent** for foreign ids is the correct behaviour,
  not a finding.
- **The server re-derives the id from the session** and ignores the client id -
  send a mismatched id and confirm it is ignored, not honoured.

## Remediation Template

Enforce object-level authorization at the data-access layer: every fetch/mutate
scopes the query to the authenticated principal (`WHERE owner_id = :caller`), or
checks an explicit ACL, rather than trusting the id. Do not rely on id
unguessability. Add an automated test that replays User B's ids with User A's
token and asserts `403`.

## Evidence & scope

`evidence_type: http`. Every finding carries the baseline + cross-account
request/response pair and a single-command `reproduction`. Stay within pack §2
scope and §3 PoC depth; at `observe-only`, report the signal without paging
data.

## References

- CWE-639: Authorization Bypass Through User-Controlled Key
- OWASP API Security Top 10 - API1:2023 Broken Object Level Authorization
