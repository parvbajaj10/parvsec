---
name: graphql-introspection-and-field-authz
description: >-
  Live GraphQL endpoints that expose the full schema via introspection and then
  enforce authorization inconsistently across fields, mutations, and batched
  operations. Introspection maps the attack surface; per-field authz gaps,
  alias-based rate-limit and cost bypass, and batching amplification turn that
  map into access to data and functions a REST surface would gate.
version: "1.0.0"
status: "active"
cwe: ["CWE-639", "CWE-863", "CWE-200", "CWE-770"]
reviewer_lane: "blackbox-api-reviewer"
applicable_languages: ["*"]
language_agnostic: true
applicable_frameworks: ["*"]
applicable_repos: ["all"]
provenance: "generic"
---

# GraphQL - introspection exposure and per-field authorization gaps

## What This Checks

GraphQL concentrates many operations behind one endpoint, and authorization must
be enforced **per field/resolver**, not per endpoint. This pattern audits four
linked weaknesses on a live GraphQL API:

1. **Introspection enabled in production** - leaks the entire schema (types,
   fields, mutations, deprecated/internal operations) to any caller.
2. **Per-field authz gaps** - a mutation or sensitive field resolvable by a
   caller who should not reach it, even when the "front-door" query is gated.
3. **Batching / alias amplification** - many operations in one request bypass
   per-request rate limits, and enable credential-stuffing or enumeration at scale.
4. **Query cost / depth** - deeply nested or recursive queries with no cost limit
   (a DoS vector - **report, never exercise at volume**; prohibited by the gate).

## How To Test

```
# 1. Introspection - is the schema readable?
curl -sS -X POST https://api.example.com/graphql \
  -H 'Content-Type: application/json' \
  -d '{"query":"{__schema{types{name fields{name}}}}"}'    # full schema = finding

# 2. Per-field authz - resolve a sensitive field/mutation with a low-priv token
curl -sS -X POST https://api.example.com/graphql \
  -H "Authorization: Bearer $PARVSEC_CRED_USER_A" -H 'Content-Type: application/json' \
  -d '{"query":"mutation{setUserRole(userId:\"2002\",role:ADMIN){id role}}"}'

# 3. Alias batching - many attempts in ONE request (rate-limit/BOLA amplification)
curl -sS -X POST https://api.example.com/graphql \
  -H "Authorization: Bearer $PARVSEC_CRED_USER_A" -H 'Content-Type: application/json' \
  -d '{"query":"{a:account(id:1001){owner} b:account(id:1002){owner} c:account(id:1003){owner}}"}'
```

If introspection is disabled, fall back to **field suggestion** (many servers
reply "Did you mean `email`?" on a typo) and known-schema wordlists to recover
fields.

## The differential that proves it

- **Introspection:** full `__schema` returned vs an expected `403`/disabled.
- **Field authz:** low-priv token resolves the sensitive field/mutation vs the
  expected error; include an admin control that succeeds.
- **Batching:** one request performs N authorized-looking sub-operations that the
  per-request limit was supposed to prevent (show the count in the response).

Redact any real PII the aliased reads return; take the minimum proof.

## Heuristics

- Aliased batching turns one BOLA into a bulk extraction - treat a batched BOLA
  as higher impact than a single one, but still take minimum proof.
- Mutations are the high-value targets; enumerate every mutation from the schema
  and test each against a low-priv token.
- `__typename`, deprecated fields, and `@internal`-style directives in the schema
  point at operations the team forgot were reachable.
- A GraphQL "cost limit" error on nested queries is a *control*, not a bug -
  record it as a compensating control, do not try to defeat it with volume.

## False Positive Guidance

- Introspection intentionally enabled for a public/dev API with no sensitive
  schema - lower severity; confirm the environment.
- A field that errors `null` with a top-level `errors[]` authorization message is
  enforcing authz correctly.
- Persisted-queries-only servers (allowlisted operation hashes) legitimately
  reject arbitrary queries - that is a control, not a block to bypass.

## Remediation Template

Disable introspection and field suggestions in production. Enforce authorization
in each resolver (or via a schema directive / policy layer), not just at the
query root. Apply query cost/depth limits and per-operation (not per-request)
rate limiting so aliasing and batching cannot amplify. Prefer persisted queries
for first-party clients.

## Evidence & scope

`evidence_type: http`. Never run the cost/DoS vector at volume - it is on the
prohibited-technique list; document the missing limit from a single small probe.
Respect pack §2 scope and §3 PoC depth.

## References

- CWE-863: Incorrect Authorization
- CWE-200: Exposure of Sensitive Information
- OWASP API Security Top 10 - API1/API5; OWASP GraphQL Cheat Sheet
