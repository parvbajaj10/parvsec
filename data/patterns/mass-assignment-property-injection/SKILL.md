---
name: mass-assignment-property-injection
description: >-
  Broken Object Property Level Authorization (BOPLA / mass assignment). A live
  API binds a request body straight onto an internal object, so a client can set
  properties it should never control - role, isAdmin, balance, verified,
  tenantId, price - by adding them to the JSON. Tested by sending extra fields
  and observing them take effect in the response or on re-read.
version: "1.0.0"
status: "active"
cwe: ["CWE-915", "CWE-639"]
reviewer_lane: "blackbox-api-reviewer"
also_lanes: ["api-authz-reviewer"]
applicable_languages: ["*"]
language_agnostic: true
applicable_frameworks: ["*"]
applicable_repos: ["all"]
provenance: "generic"
---

# Mass assignment / property-level authorization bypass

## What This Checks

An endpoint deserializes the request body into a model and persists it without an
allowlist of client-settable fields. The client adds properties that the UI never
sends - `"role":"admin"`, `"isVerified":true`, `"balance":100000`,
`"tenantId":"other"`, `"price":0` - and the server writes them because the
framework binds every JSON key it recognizes. This is the write-side twin of
excessive data exposure (reading fields you shouldn't); both are BOPLA.

## How To Test

Learn the object's real shape first (from a GET, the schema, or a bundle), then
add privileged fields to a create/update body.

```
# 1. Baseline: what does a normal update accept?
curl -sS -X PATCH -H "Authorization: Bearer $PARVSEC_CRED_USER_A" \
  -H 'Content-Type: application/json' -d '{"displayName":"A"}' \
  https://api.example.com/api/v1/users/me

# 2. Inject a privileged property the client should not control:
curl -sS -X PATCH -H "Authorization: Bearer $PARVSEC_CRED_USER_A" \
  -H 'Content-Type: application/json' \
  -d '{"displayName":"A","role":"admin","emailVerified":true}' \
  https://api.example.com/api/v1/users/me

# 3. Confirm it STUCK - re-read the object (an echo in the write response is
#    suggestive; a persisted change on GET is proof):
curl -sS -H "Authorization: Bearer $PARVSEC_CRED_USER_A" \
  https://api.example.com/api/v1/users/me                  # role now "admin" = finding
```

Field-name sources: enumerate from an admin-side GET, an OpenAPI/GraphQL schema,
JS bundle model definitions, or an object returned with more fields than the
create form sends (the extra fields are candidates).

## The differential that proves it

```
baseline write:  PATCH me {"displayName":"A"}                       → role unchanged
injected write:  PATCH me {"displayName":"A","role":"admin"}        → 200
re-read:         GET me                                             → "role":"admin"   ← proof
expected:        injected field ignored or 400 "unknown field role"
```

The re-read is essential - many APIs echo your input in the write response
without persisting it. Persistence on an independent GET is the finding.

## Heuristics

- Nested objects and arrays are common blind spots: `{"user":{"role":"admin"}}`
  or `{"items":[{"price":0}]}` bind where the top-level object is guarded.
- Boolean/verification flags (`emailVerified`, `kycPassed`, `isActive`) are
  high-value - they often skip an entire out-of-band verification step.
- `tenantId`/`orgId`/`ownerId` injection crosses into BOLA - you re-parent an
  object into another tenant.
- Price/quantity/discount injection overlaps with business-logic tampering.

## False Positive Guidance

- The server returns `400`/`422` for the unknown field, or silently drops it on
  re-read - correct behaviour (allowlist working).
- The field is legitimately client-settable for that role.
- The write response echoes the field but a fresh GET shows it was not persisted
  - not mass assignment (echo-only).

## Remediation Template

Bind request bodies to an explicit input DTO / allowlist of client-settable
fields; never bind straight onto the persistence entity. Set privileged fields
(role, verification flags, balances, tenant) only through server-side logic, from
the authenticated context - never from the request body. Reject unknown fields
(`fail on unknown properties`) so injection is visible in tests.

## Evidence & scope

`evidence_type: http` with baseline, injected write, and the independent re-read.
If proving it would grant your own account real privilege or money, stop at the
minimum proof and, at `observe-only` PoC depth, report the accepted field without
confirming downstream effect. Do not escalate a real account to admin on a
production system beyond what §3 permits.

## References

- CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes
- OWASP API Security Top 10 - API3:2023 Broken Object Property Level Authorization
