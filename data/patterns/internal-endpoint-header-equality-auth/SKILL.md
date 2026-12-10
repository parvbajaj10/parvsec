---
name: internal-endpoint-header-equality-auth
description: >-
  Detects internal or admin endpoints whose sole authentication is a
  string-equality check on a single request header (e.g. a custom resolver /
  interceptor / middleware that grants a service or admin identity when
  `X-Internal-Caller == "some-service"`). When the edge gateway's header
  stripping fails, is misconfigured, or the endpoint is reachable inside the
  cluster directly, the header is attacker-controllable and the endpoint has no
  defence-in-depth. Complements `api-gateway-header-strip-audit`, which audits
  the producer side; this audits the consumer side.
version: "1.0.0"
status: "active"
cwe: ["CWE-290", "CWE-345", "CWE-807", "CWE-306"]
reviewer_lane: "api-authz-reviewer"
applicable_languages: ["*"]
language_agnostic: true   # authz reasoning is not syntax-bound
applicable_frameworks: ["*"]
applicable_repos: ["all"]
provenance: "generic"
---

# Internal endpoint - header-equality as sole auth

## What This Checks

A component (custom `HandlerMethodArgumentResolver`, servlet filter,
interceptor, Express/Koa middleware, decorator, etc.) that:

1. Reads a single request header - typically `X-Internal-Caller`,
   `X-Service-Auth`, `X-Forwarded-User`, or similar, AND
2. Grants an identity/role when that header **equals a hard-coded constant**
   (a service name, `"internal"`, an email suffix), with no signature, no HMAC,
   no time-bound nonce, and no cross-checked credential, AND
3. Is the **sole** authentication on state-changing handlers (typically under
   `/internal/**`, `/admin/**`, or an equivalent internal route prefix) - no
   further `@PreAuthorize` / role check / `Authentication` extraction.

The implicit assumption is that the edge gateway strips these headers on
ingress, so within the cluster they are trustworthy. That is defence-in-depth on
a *single* layer: a gateway misconfiguration, a route that skips the auth
plugin, or in-cluster lateral movement turns the endpoint into an
unauthenticated bypass of all user-scope authorization.

## Why it is dangerous

The header weakness alone is a spoofable-identity bug. The real hazard is what
sits behind it: these internal handlers usually skip the protective gates the
user-facing flow enforces (feature flags, withdrawal-blocked checks, ownership
verification, step-up auth). So a forged header does not just impersonate a
service - it reaches a privileged action with *fewer* checks than a normal user
would face. That bypass is the high-severity part; the header is merely why
there is no compensating control.

## Detection Pattern

### Source
A request header value the app trusts for identity, forgeable if the gateway
strip rule fails **or** the endpoint is reachable by another pod / sidecar / node
on the cluster network.

### Sink
An internal/admin handler that performs a mutating action, gated only by the
header-equality check - no independent `@PreAuthorize`, role check, credential
validation, or ownership check.

### What to search for

```bash
# 1. Custom identity resolvers / interceptors / middleware
grep -rniE 'HandlerMethodArgumentResolver|HandlerInterceptor|preHandle|OncePerRequestFilter|middleware|before_request|@app\.before_request' src/

# 2. Header-equality inside them: getHeader(...) compared to a constant
grep -rniE 'getHeader\(|headers\[|req\.headers' src/ -A3 \
  | grep -niE '==|equals|===|strcmp|\.endsWith\('

# 3. Internal / admin route handlers to inventory the sinks
grep -rniE '/api/internal|/internal/|/admin/|RequestMapping.*internal' src/

# 4. For each internal handler, check for a SECOND auth layer (its absence is the finding)
grep -rniE '@PreAuthorize|hasRole|user\.role|requireRole|denyAll|isAuthenticated|verifyToken' src/
```

The finding is an internal mutating handler whose only auth is (2) with no hit in (4).

## Heuristics

1. **Single-line resolver rule.** A resolver/middleware whose body reduces to
   `header == constant` with no signature/HMAC/nonce/API-key cross-check is
   header-equality-only. Candidate.
2. **Sole-auth rule.** If the only auth on a mutating internal handler is that
   header check and the body has no independent authorization, it is a finding.
3. **NetworkPolicy compensating control.** If ingress to the backend port is
   restricted to the gateway (NetworkPolicy / mTLS confirmed), severity drops to
   medium. No such control → high.
4. **Mutation amplifier.** High severity when the handler moves money, mutates
   account/bank details, or changes roles/AML state; medium for read-only
   handlers (information disclosure).

## False Positive Guidance

- **Two-factor handlers** - the handler also validates a credential the gateway
  does *not* control (an API key from a non-stripped header cross-checked against
  a secret store, a signed JWT, mTLS identity). Not a finding.
- **mTLS-only ports** - handler mounted only on a client-cert-required port.
  Not a finding.
- **Non-sensitive GETs** - read-only aggregate/metrics endpoints: lower severity.
- **Test-only paths** - resolver used only under a test profile, not reachable in
  production.

## Remediation Template

1. **Short term:** add a second factor - a signed JWT carrying the service
   identity with an expiry, or an API key from a non-stripped header validated
   against a secret store. The header-equality check may stay as an early reject
   but is no longer the sole control.
2. **Medium term:** move service-to-service auth to mTLS (SPIFFE-style certs);
   the resolver becomes a parser of a validated cert, not a header reader.
3. **Per-endpoint:** for high-risk handlers, add the same protective gates the
   user-facing flow enforces (feature flag, blocked-state, ownership).
4. **Audit trail:** emit a structured log line per resolved call
   (`service_principal`, `endpoint`, `caller_ip`, `request_id`).

## Operational Priority

- `recurring_pattern` - repeat instances of this shape in one codebase are a
  systemic gap, not isolated bugs.
- `live_incident` if the resolver is on a publicly reachable path outside the
  gateway (check ingress config).

## References

- CWE-290: Authentication Bypass by Spoofing
- CWE-807: Reliance on Untrusted Inputs in a Security Decision
- CWE-306: Missing Authentication for Critical Function
