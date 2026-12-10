---
name: graphql-resolver-authz-and-abuse
description: >-
  Code-review counterpart to the blackbox GraphQL pattern, for scanning graphene/
  ariadne/strawberry/apollo/graphql-ruby SOURCE. Flags per-field and per-resolver
  authorization gaps (one /graphql endpoint is many authz decisions), object- and
  function-level authz missing in resolvers/mutations, identity trusted from an
  attacker-set field or unverified JWT, introspection/GraphiQL left on, absent
  query depth/complexity limits, and batching/aliasing that turns one request into
  an unmetered brute-force or cost-amplification vector.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "api-authz-reviewer"
language_agnostic: true
cwe: ["CWE-639","CWE-863","CWE-862","CWE-770","CWE-799","CWE-200","CWE-347"]
applicable_languages: ["python","javascript","typescript","ruby","go","java","csharp"]
applicable_frameworks: ["graphene","ariadne","strawberry","apollo","graphql-js","graphql-ruby","hot-chocolate","gqlgen","juniper"]
applicable_repos: ["all"]
---

# GraphQL resolver authorization and abuse (code review)

A GraphQL API is ONE HTTP endpoint that fans out to many resolvers. Each field
and mutation is its own authorization decision, so REST-shaped thinking ("guard
the route") misses most of the surface. Review the schema/resolver source, not
just routes.

## What This Checks

### Per-field / per-resolver authorization (CWE-863, CWE-639)
- A field resolver returns sensitive data gated by an ATTACKER-SETTABLE value:
  `resolve_password` / `resolve_secret` that returns the real value when
  `info.context...identity == 'admin'` where `identity` comes from the request
  body, a header, or an UNVERIFIED JWT (`decode(..., verify_signature=False)`,
  `verify=False`, `algorithms` allowing `none`). CWE-347 for the JWT itself.
- Object-level: `resolve_paste(id)` / `node(id)` / `read_and_burn(id)` that fetch
  by id with NO ownership check against the session principal (BOLA/IDOR).
- Default-visibility flips: a list resolver whose default (`public=False` unset)
  returns private rows.

### Function-level authz on mutations (CWE-862)
- `delete_*`, `edit_*`, `deleteAll*`, admin mutations reachable with no auth
  decorator / no role check. List every `Mutation` field and confirm each has an
  authorization guard; the ones that mutate state and lack it are findings.

### Schema-exposure and posture (CWE-200)
- Introspection enabled in production (`introspection=True`, no
  `NoIntrospection`/validation rule, or a hard-mode filter that only blocks the
  literal `__schema` and misses `__type`/aliased introspection).
- GraphiQL / Playground served, or gated only by a client-settable cookie/header.
- An endpoint/header/route that lets the client DOWNGRADE security mode globally
  (e.g. `X-*-MODE: easy`, `/difficulty/<level>`) is attacker-controlled posture
  (CWE-807) and disables every other control.

### Denial of service (CWE-770)
- No query DEPTH limit and no COMPLEXITY/COST limit on the executor. A homemade
  depth counter that only counts whitespace-delimited `{` (so `{a{b{c}}}` scores
  0) does not count. `sys.setrecursionlimit(huge)` is an amplifier.
- A resolver that does expensive work (sleep, N+1, external fetch) with no cost
  weight.

### Batching / aliasing abuse (CWE-799, CWE-307)
- Batched queries enabled (`batch=True`) and/or field ALIASING with no per-
  operation rate limit lets one HTTP request run `login` (or an OTP/coupon check)
  hundreds of times: brute-force and rate-limit bypass at the code level.

## Detection Pattern

```bash
# resolvers / mutations as the unit of authz
grep -rnE 'def resolve_[A-Za-z0-9_]+|def mutate\(|class .*Mutation|@strawberry|@field_resolver|resolvers\s*=' --include='*.py' --include='*.[jt]s' --include='*.rb' .
# unverified JWT - PyJWT uses options={"verify_signature": False} (colon, quoted key),
# other libs use verify=false / algorithms allowing "none"
grep -rnE "verify_signature['\"]?\s*[:=]\s*False|['\"]verify['\"]?\s*:\s*False|algorithms.*[Nn]one|decode\([^)]*verify" .
# identity/role trusted from a request-controlled place (body, header, context json)
grep -rnE "(context|request|headers|info\.context)[^=]{0,40}identity|identity[^=]{0,40}(context|request)" .
# introspection / graphiql / batching / posture switches
grep -rnE 'introspection|__schema|GraphiQL|graphiql|playground|batch\s*=\s*True|setrecursionlimit' .
# depth / cost limit presence (ABSENCE is the finding)
grep -rnE 'depth|max_depth|complexity|cost|validation_rules|NoIntrospection' .
```

## Heuristics
- The high-value question per field is "who is allowed to read/run this, and where
  is that enforced?" If the answer is a value the client controls, it is broken.
- Enumerate every `Mutation` field; state-changing ones without an auth guard are
  the fastest criticals.
- Introspection-on is only MEDIUM alone, but it is the map that makes the authz
  and injection findings trivially reachable: report it, then use it to justify
  reachability of the others.
- A missing depth/cost limit is a real finding on a public endpoint even without a
  crashing PoC; note the amplifier (recursion limit, sleeping resolver).

## False Positive Guidance
- A resolver whose authz is enforced by a decorator / a checked
  `info.context.user` derived from a VERIFIED session or signature is safe.
- Introspection enabled in a dev-only config that is provably not shipped is not a
  prod finding; confirm the deployment.
- A depth/complexity limit that is actually wired into the executor's validation
  rules neutralises the DoS class; do not flag it.
- Batching with a per-operation rate limiter / cost budget in front is safe.
