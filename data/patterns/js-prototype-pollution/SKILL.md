---
name: js-prototype-pollution
description: >-
  Detects recursive merge, clone, or property assignment driven by attacker-
  controlled keys, letting __proto__, constructor or prototype reach
  Object.prototype. A single polluted property can flip an authorization flag
  on every object in the process, or reach RCE through a downstream template
  or child_process option.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "typescript-react-reviewer"
cwe: ["CWE-1321"]
applicable_languages: ["javascript","typescript"]
applicable_frameworks: ["express","hono","fastify","koa","next","lodash"]
applicable_repos: ["all"]
---

# Prototype pollution

## What This Checks

Any write where the *key* comes from input:

- `obj[userKey] = userValue`, `_.merge`, `_.set`, `_.defaultsDeep`
- `Object.assign(target, JSON.parse(body))` with a nested merge
- hand-rolled `deepMerge`/`extend`/`clone` recursing over `Object.keys(src)`
- query-string parsers that build nested objects (`qs` with deep bracket syntax)
- `JSON.parse` output spread into a config or options object

## Detection Pattern

```bash
grep -rnE '_\.(merge|mergeWith|set|setWith|defaultsDeep|assignIn)\(' --include='*.[jt]s' .
grep -rnE 'function\s+(deep)?(merge|extend|clone)|Object\.assign\(' --include='*.[jt]s' .
grep -rnE '\[\s*(req|ctx|body|params|query|key|prop)[^\]]*\]\s*=' --include='*.[jt]s' .
```

Then check whether the recursion guards against `__proto__`, `constructor`, and
`prototype`.

## Heuristics

- The guard must reject all three keys. Blocking only `__proto__` leaves
  `constructor.prototype` open.
- `Object.create(null)` for the *target* prevents pollution of that object but
  not of `Object.prototype` if the merge recurses into a normal object.
- `JSON.parse` does not itself pollute - the danger is what merges its output.
- Impact is rarely "just a weird property": look for a downstream read of an
  unset property used in a security decision (`if (!user.isAdmin)`,
  `options.shell`, template engine internals). That read is what turns
  pollution into privilege escalation or RCE. Trace to it before rating.
- Express/Hono query parsers differ; check the configured parser's depth
  handling rather than assuming.

## False Positive Guidance

- Assignment with a key from a strict enum or an allowlist is safe.
- A merge over a schema-validated object (zod/joi/ajv with
  `additionalProperties: false`) applied **before** the merge is safe - verify
  the order.
- Modern lodash (≥4.17.21) hardened `merge`/`set` against the classic vectors;
  check the installed version in the lockfile before flagging library calls.
- Build-time-only config merging, unreachable from a request, is Low.

## Remediation Template

Validate the payload against a strict schema with `additionalProperties: false`
before any merge. Reject `__proto__`, `constructor` and `prototype` keys
explicitly. Use `Object.create(null)` for map-like objects, or a real `Map`.
Prefer `structuredClone` over hand-rolled deep clones.

## References

- CWE-1321: Improperly Controlled Modification of Object Prototype Attributes
- OWASP: Prototype Pollution Prevention Cheat Sheet
