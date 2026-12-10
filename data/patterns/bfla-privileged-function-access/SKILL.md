---
name: bfla-privileged-function-access
description: >-
  Broken Function Level Authorization (BFLA). A live API exposes a privileged
  operation (admin action, another role's function, a state transition) that a
  lower-privileged authenticated caller can invoke because authorization is
  enforced only in the UI, only on some HTTP methods, or not at all on the
  route. Tested by calling the privileged function with a low-privilege token.
version: "1.0.0"
status: "active"
cwe: ["CWE-285", "CWE-862", "CWE-863"]
reviewer_lane: "blackbox-api-reviewer"
also_lanes: ["api-authz-reviewer"]
applicable_languages: ["*"]
language_agnostic: true
applicable_frameworks: ["*"]
applicable_repos: ["all"]
provenance: "generic"
---

# BFLA - invoking a function above your privilege

## What This Checks

Where BOLA is about *which object* you may touch, BFLA is about *which function*
you may call. A user with an ordinary role reaches an operation reserved for
admins or another role: `POST /admin/users/{id}/role`, `DELETE
/api/v1/tenants/{id}`, `POST /orders/{id}/refund`, a workflow "approve" step.
The server trusts that only the admin UI would ever call it, so it never
re-checks the caller's role at the endpoint.

## How To Test

You need the privileged route (from `recon-mapper`'s JS/bundle mining or API
docs) and a **low-privilege** token.

```
# Discover the admin function's contract (from a bundle, docs, or an admin session).
# Then call it with a NON-admin token:
curl -sS -X POST -H "Authorization: Bearer $PARVSEC_CRED_USER_A" \
  -H 'Content-Type: application/json' -d '{"role":"admin"}' \
  https://api.example.com/api/v1/admin/users/2002/role     # BFLA if 200/2xx
```

Tactics:
- **Method swap.** The `GET` is authorized but the `POST`/`PATCH`/`DELETE` on the
  same path is not. Enumerate every verb; a `405` means the route exists and you
  used the wrong verb (a hit, not a miss).
- **Role-header / claim tampering.** Remove or downgrade a role claim and see if
  the function still runs; add `X-Role: admin`-style headers if the app reads them.
- **Shadow admin routes.** `/api/v1/admin/*`, `/internal/*`, `/actuator/*`,
  `/debug/*` reachable with a normal token.
- **Guessable siblings.** If `/users/me/settings` works, try
  `/users/{other}/settings` and `/admin/settings`.

## The differential that proves it

```
low-priv caller:   POST /admin/users/2002/role {"role":"admin"} as USER_A → 200 "updated"
expected:          same request                                            → 403
control:           same request as an actual admin                         → 200
```

The control request (an admin succeeding) confirms the function *works* and that
the low-priv `200` is a genuine authorization gap, not a coincidental no-op.

## Heuristics

- A `200` that returns an empty/unchanged object may be a silent no-op, not a
  bypass - verify the side effect actually occurred (re-read the object).
- Functions gated only by a client-side feature flag / hidden UI button are
  classic BFLA - the button's absence is not authorization.
- Batch/bulk and export endpoints are frequently under-protected relative to
  their single-item equivalents.
- BFLA on money movement, role assignment, or tenant deletion is critical.

## False Positive Guidance

- The endpoint returns `403`/`401` for the low-priv token - correct behaviour.
- The action is legitimately allowed for that role (confirm against the app's
  documented role model in pack §13, not an assumption).
- A `200` with a server-side ownership scope that silently restricts the effect
  to the caller's own resources is not full BFLA (may still be reportable).

## Remediation Template

Enforce function-level authorization on the server for every privileged route
and every method, independent of the UI - a role/permission check at the
controller or a deny-by-default policy filter. Do not ship routes whose only
guard is that the UI does not surface them. Add tests that call each privileged
endpoint with each lower role and assert `403`.

## Evidence & scope

`evidence_type: http`, with the low-priv attempt, the expected result, and the
admin control. Respect pack §2 scope, §3 PoC depth, and the prohibited-technique
list - do not perform destructive admin actions (deleting real tenants/users) to
prove BFLA; a non-destructive privileged call, or `observe-only` confirmation, is
the finding.

## References

- CWE-285: Improper Authorization
- OWASP API Security Top 10 - API5:2023 Broken Function Level Authorization
