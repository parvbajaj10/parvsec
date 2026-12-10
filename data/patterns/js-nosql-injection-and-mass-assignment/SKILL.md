---
name: js-nosql-injection-and-mass-assignment
description: >-
  Detects request objects passed straight into a database query or model write
  in Node: a body value used as a query operand so an attacker can inject
  $gt/$ne/$where, and req.body spread into a create or update so undeclared
  fields such as role or tenantId persist.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "typescript-react-reviewer"
cwe: ["CWE-943","CWE-915"]
applicable_languages: ["javascript","typescript"]
applicable_frameworks: ["mongodb","mongoose","prisma","express","hono","fastify"]
applicable_repos: ["all"]
---

# NoSQL injection and mass assignment in Node

## What This Checks

### Operator injection
- `Model.find(req.query)` / `findOne({ email: req.body.email, password: req.body.password })`
  where a value can be an **object** rather than a string, e.g.
  `{"password": {"$ne": null}}` or `{"$gt": ""}`
- `$where`, `$function`, `mapReduce`, or `$expr` with interpolated input
- raw query builders taking a user string (`prisma.$queryRawUnsafe`,
  `knex.raw`, `sequelize.literal`)

### Mass assignment
- `Model.create({ ...req.body })`, `Object.assign(doc, req.body)`,
  `findByIdAndUpdate(id, req.body)`
- `prisma.user.update({ data: req.body })`
- any spread of a request payload into a persisted entity

## Detection Pattern

```bash
grep -rnE '\.(find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne)\(\s*(req|ctx|body|query)' --include='*.[jt]s' .
grep -rnE '\$where|\$function|queryRawUnsafe|knex\.raw|sequelize\.literal' --include='*.[jt]s' .
grep -rnE '\.\.\.(req\.body|body|payload|input)|Object\.assign\([a-zA-Z_]+,\s*(req\.)?body' --include='*.[jt]s' .
```

## Heuristics

- The root cause of operator injection is that JSON bodies and bracketed query
  strings yield **objects**, not strings. A `typeof x === 'string'` check at the
  boundary closes the whole class.
- For mass assignment, list the fields the client is *allowed* to set and diff
  against the model's fields. The interesting ones are `role`, `isAdmin`,
  `tenantId`, `ownerId`, `verified`, `credits`, `price`, `createdAt`.
- **Ownership is the field that matters most.** If `ownerId`/`tenantId` can come
  from the body, this is not mass assignment - it is cross-tenant takeover.
  Check that the write derives it from the session.
- A schema that strips unknown keys is a real control; a schema that only
  validates the keys it knows about is not.
- Prisma is typed, which prevents operator injection but **not** mass assignment
  - `data: req.body` still writes whatever matches the model.

## False Positive Guidance

- Values coerced with `String(x)` or validated as a string before the query are
  safe.
- A zod/joi/ajv schema with `.strict()` / `additionalProperties: false` applied
  before the write closes mass assignment - cite it.
- An explicit field pick (`{ name, email }` destructured) is the correct
  pattern, not a finding.
- Admin-only endpoints that legitimately set privileged fields are fine if the
  authorization check is verified.

## Remediation Template

Validate every request body against a strict schema that strips unknown keys,
and coerce query operands to primitives before they reach the driver. Construct
writes from an explicit allowlist of fields, and always derive `ownerId` /
`tenantId` from the authenticated session rather than the payload.

## References

- CWE-943: Improper Neutralization of Special Elements in Data Query Logic
- CWE-915: Improperly Controlled Modification of Dynamically-Determined Attributes
- OWASP: Mass Assignment Cheat Sheet
