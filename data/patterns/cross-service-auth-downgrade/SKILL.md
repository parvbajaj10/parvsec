---
name: cross-service-auth-downgrade
description: >-
  Detects endpoints that use strong auth for external callers but weak or no auth
  for internal service-to-service calls. A forgeable internal identity header
  bypasses the JWT/OAuth enforcement on the same resource.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "cross-service-reviewer"
cwe: ["CWE-306", "CWE-290"]
applicable_languages: ["*"]
language_agnostic: true
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# Cross-service auth downgrade

## What This Checks

An endpoint (or the same logical resource) that enforces **strong
authentication** (JWT validation, OAuth2 token introspection, session cookie
with CSRF) when reached through the external gateway, but accepts **weak or no
authentication** when reached through an internal service-to-service path.

The typical shape:

1. **External path**: User -> API Gateway (JWT validated) -> Service A handler
   with `@PreAuthorize` / `requireAuth` / middleware check.
2. **Internal path**: Service B -> Service A's `/internal/...` variant of the
   same handler, guarded only by a forgeable header (`X-Internal-Caller`,
   `X-Service-Name`) or by nothing at all.

The two paths reach the same data or the same state-changing operation, but the
internal path skips the protective gates the external path enforces.

## Why It Is Dangerous

An attacker who can reach the internal path (SSRF from a third service,
misconfigured gateway routing, lateral movement inside the cluster, or a
direct-to-pod request bypassing the ingress) gains access equivalent to a valid
JWT holder, without possessing a valid token. If the internal path also skips
per-user authorization (ownership checks, tenant filters), the attacker gets
blanket access to all resources, not just their own.

This is not a theoretical concern. Bug-bounty programs regularly see:
- SSRF chains that reach internal APIs stripped of auth
- Gateway route misconfigurations that expose `/internal/` paths externally
- Kubernetes services reachable from any pod in the namespace by default

## Detection Pattern

### Source (caller side)

A service-to-service outbound call that sets a forgeable identity marker instead
of forwarding or exchanging a cryptographic credential:

```bash
# Header-based identity injection on outbound calls
grep -rniE 'setHeader\(.*X-Internal|addHeader\(.*X-Service|headers\[.x-caller|x-forwarded-user' src/

# Service-to-service calls to internal paths
grep -rniE 'http.*\/internal\/|http.*\/private\/|http.*\/service\/' src/ config/
```

### Sink (callee side)

An endpoint that performs the same operation as an externally-authed endpoint
but skips the JWT/OAuth validation:

```bash
# Internal route handlers
grep -rniE '/internal/|/private/|/service-api/' src/

# Auth skip for internal routes
grep -rniE 'permitAll.*internal|anonymous.*internal|skip.*auth.*internal|isInternal' src/ config/

# Compare with external equivalent
grep -rniE '@PreAuthorize|@Secured|requireAuth|authenticate|verifyToken' src/
```

### Detection triggers

1. **Same resource, two paths.** The external endpoint `/api/v1/accounts/{id}`
   requires a valid JWT. The internal endpoint `/internal/accounts/{id}` serves
   the same data with header-only auth. Finding.

2. **Auth middleware bypass.** A security filter chain exempts `/internal/**`
   paths from authentication:
   ```java
   http.authorizeRequests()
       .antMatchers("/internal/**").permitAll()
       .anyRequest().authenticated();
   ```
   Any state-changing handler behind `/internal/**` is a finding.

3. **Header-equality auth.** The callee checks
   `request.getHeader("X-Internal") == "true"` and sets an admin/service
   identity. No cryptographic verification. Finding.

4. **Token forwarding without re-validation.** Service A extracts `user_id`
   from a validated JWT and forwards it as a plain header to Service B. B uses
   the header for authorization without re-validating the JWT. Finding.

## Evidence Template

For each finding, collect:

| Field | Value |
|:------|:------|
| **External endpoint** | `{method} {path}` with auth mechanism |
| **Internal endpoint** | `{method} {path}` with auth mechanism (or "none") |
| **Caller file:line** | Where the internal call is made |
| **Callee file:line** | Where the internal endpoint is handled |
| **Auth gap** | What the external path checks that the internal path does not |
| **Data/action** | What resource or operation is exposed |
| **Compensating controls** | Network policies, mTLS, gateway rules checked and absent |

## False Positive Guidance

- **mTLS on the internal port.** If the callee's internal port requires a client
  certificate from a trusted CA, and the cert identity is validated per-request,
  the header is supplementary, not the sole auth. Not a finding (note it as a
  compensating control).

- **Token exchange (RFC 8693).** If the caller exchanges the user's JWT for a
  scoped service-to-service token via an authorization server, and the callee
  validates that token, the internal path has equivalent auth strength. Not a
  finding.

- **Read-only, non-sensitive data.** If the internal endpoint serves only
  aggregate metrics or health status with no PII, credentials, or tenant-scoped
  data, severity is informational at most. Consider skipping.

- **Test/dev profile only.** If the auth bypass is behind a Spring profile, env
  flag, or build variant that is not active in production, not a finding. Confirm
  it is truly inactive.

- **NetworkPolicy + no SSRF surface.** If Kubernetes NetworkPolicy restricts
  ingress to the callee's port to only the intended caller pod, AND there is no
  SSRF or request-forwarding surface in any service that could reach it,
  severity drops to medium (defence-in-depth gap, not exploitable today). Still
  file if the operation is high-impact (money movement, role changes).

## Remediation Template

1. **Eliminate the split.** Route internal calls through the same auth layer as
   external calls. If the gateway validates JWTs, internal callers should also
   present a JWT (a service-issued one with constrained scope is fine).

2. **If a split is architecturally required:**
   - Use mTLS for the internal channel with per-service certificates.
   - Validate the caller's certificate identity in the callee's handler.
   - Apply the same per-resource authorization (ownership checks, tenant
     filters) regardless of how the request arrived.

3. **Audit the exemptions.** Review every `.permitAll()`, `@PermitAll`, or
   `security.ignore` entry that covers `/internal/**` paths. Each exempted
   endpoint should have a documented justification and a compensating control.

4. **Add defence-in-depth.** Even with mTLS, add a signed request header (HMAC
   with a rotated shared secret or a short-lived JWT) so that lateral movement
   within the mesh does not automatically grant access.

## Operational Priority

- `recurring_pattern` when multiple internal endpoints share the same auth-skip
  configuration (a single security filter chain rule exempting `/internal/**`).
- `live_incident` when the internal path is reachable from outside the cluster
  (check ingress/gateway configuration).

## References

- CWE-306: Missing Authentication for Critical Function
- CWE-290: Authentication Bypass by Spoofing
- CWE-345: Insufficient Verification of Data Authenticity
- CWE-441: Unintended Proxy or Intermediary (confused deputy)
