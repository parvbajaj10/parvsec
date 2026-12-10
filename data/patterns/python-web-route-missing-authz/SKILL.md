---
name: python-web-route-missing-authz
description: >-
  Detects Python web routes that perform sensitive reads or state changes
  without an authentication or authorization dependency, and routes whose
  authz decorator is present but ineffective. Covers FastAPI dependencies,
  Flask before_request, Starlette middleware scoping and Django permission
  classes.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "python-reviewer"
cwe: ["CWE-862","CWE-306"]
applicable_languages: ["python"]
applicable_frameworks: ["fastapi","flask","starlette","django","aiohttp"]
applicable_repos: ["all"]
---

# Web route missing authorization (Python)

## What This Checks

Route handlers reachable without a verified caller, or reachable by a caller
the route never checks ownership for:

- FastAPI/Starlette route with no `Depends(auth...)` and no global dependency
- Flask view with no `@login_required`-equivalent and no `before_request` gate
- Django view without `LoginRequiredMixin` / DRF `permission_classes`
- Middleware that authenticates only a path prefix, while the route sits outside
- A decorator that authenticates the caller but never checks the caller owns the
  object identified in the path

## Detection Pattern

```bash
# enumerate every route, then diff against routes that carry a guard
grep -rnE '@(app|router)\.(get|post|put|patch|delete)\(' --include='*.py' .
grep -rnE 'Depends\(|login_required|permission_classes|IsAuthenticated' --include='*.py' .
grep -rnE 'add_middleware|before_request|@app\.middleware' --include='*.py' .
```

Build the two lists and report the difference. Then, for guarded routes, check
whether the guard establishes *identity only* or also *entitlement*.

## Heuristics

- The high-yield finding is usually not a missing decorator, it is a present
  decorator that proves who you are and never checks what you own.
- Path-prefix middleware is fragile: a route registered at a different prefix,
  or a trailing-slash variant, silently escapes it.
- `/health`, `/metrics`, `/actuator`, `/debug`, `/internal` are frequently
  exempted deliberately and then grow a sensitive handler.
- Check the *effective* dependency: a router-level dependency can be overridden
  or the router mounted without it.
- An admin-only operation guarded by a client-supplied role claim is not
  guarded.

## False Positive Guidance

- Genuinely public endpoints (login, registration, OIDC discovery, static,
  liveness) are expected to be unauthenticated - confirm they expose nothing
  sensitive and move on.
- A global authentication dependency applied at app construction covers routes
  that appear bare; cite it rather than filing per-route findings.
- Internal-only services still need this check, but severity depends on whether
  the network boundary is verified, not asserted.

## Remediation Template

Apply authentication at the router or application level so a new route is
guarded by default, and make the ownership check a required argument of the data
access rather than a separate step a developer can forget. Add a test that
enumerates routes and asserts every one is either in an explicit public
allowlist or carries a guard.

## References

- CWE-862: Missing Authorization; CWE-306: Missing Authentication
- OWASP API Security Top 10: API1 (BOLA), API5 (BFLA)
- FastAPI documentation: dependencies and security
