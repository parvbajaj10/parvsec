---
name: api-gateway-header-strip-audit
description: >-
  Detects endpoints that authenticate by trusting a client-supplied identity
  header which an edge gateway is expected to strip or re-derive. Where any
  route bypasses that transform - a second gateway, a direct cluster-internal
  path, or a route registered outside the transform's match - the caller can
  forge the header and assume any identity. Covers the header producer (gateway
  config), the consumer (resolver / interceptor / middleware), and the routes
  that reach the consumer without traversing the producer.
version: "1.0.0"
status: "active"
cwe: ["CWE-290", "CWE-807"]
reviewer_lane: "api-authz-reviewer"
applicable_languages: ["*"]
language_agnostic: true   # authz reasoning is not syntax-bound
applicable_frameworks: ["*"]
applicable_repos: ["all"]
provenance: "generic"
---

# API-gateway header-strip audit

## What This Checks

An application decides *who is calling* by reading a custom HTTP header
(`X-Internal-Caller`, `X-Forwarded-User`, `X-Service-Id`, `X-Admin-User`, or
similar). That header is trusted only because an edge gateway is assumed to
**strip it from client traffic and re-inject the real value**. This pattern
audits three things that must all hold for that assumption to be safe:

1. **Producer completeness** - the gateway's strip/clear list contains *every*
   identity header any downstream consumer reads. A header the app trusts but
   the gateway forgets to clear is client-forgeable.
2. **Producer coverage** - the strip transform is applied on *every* inbound
   route, not just most. One route registered without the auth/transform plugin
   leaves all those headers unstripped.
3. **Path integrity** - the backend cannot be reached *around* the gateway
   (cluster-internal service DNS, a raw pod port, a second ingress). If it can,
   the strip list is irrelevant: the attacker sends the header directly.

Any header used for an identity or authorization decision that fails one of
these three is a finding.

## Why it is dangerous

The gateway strip list is a single invisible control that the whole trust model
leans on, and it drifts silently:

- A team adds a new trust header to a resolver but not to the gateway config.
- A new route is added without the auth plugin.
- A NetworkPolicy is missing, so any pod in the namespace can hit the backend
  port directly and supply the header itself.

The consequence is full identity spoofing - the attacker asserts an admin or
internal-service identity and reaches handlers with no further guard.

## Detection Pattern

### Source
An inbound request from any client that can reach the backend, carrying a forged
identity header (e.g. `X-Internal-Caller: <privileged-value>`).

### Sink
A resolver / interceptor / middleware that reads that header and grants the
corresponding identity or role, then a handler that performs a privileged action
with no independent authorization.

### Propagation
1. Attacker finds a route where the strip transform is not applied, **or**
   reaches the backend directly (cluster-internal port, second ingress).
2. Attacker sends the identity header with a privileged value.
3. The consumer trusts it and resolves the privileged principal.
4. The handler executes (admin mutation, cross-tenant read, money movement).

### What to search for

```bash
# 1. Ground truth: the gateway's strip/clear list. The mechanism differs by
#    gateway - search whichever applies to the target:
grep -rniE 'clear_header|request_headers_to_remove|proxy_set_header .* ""|remove_headers' \
  path/to/gateway/            # Kong (lua clear_header), Envoy, nginx, Kong declarative

# 2. Every place the APP reads an X-* header to decide identity/authz
grep -rniE 'getHeader\(|headers\[|req\.headers|request\.headers|X-Internal|X-Forwarded-User|X-Service|X-Admin' \
  --include='*.kt' --include='*.java' --include='*.ts' --include='*.js' --include='*.py' src/ \
  | grep -viE 'content-type|accept|user-agent|x-request-id'

# 3. Custom identity resolvers / middleware to inventory each trust point
grep -rniE 'HandlerMethodArgumentResolver|HandlerInterceptor|preHandle|middleware|before_request' src/

# 4. Routes that may omit the auth/transform plugin (gateway route config)
grep -rniE 'plugins:|routes:|location |server\s*\{' path/to/gateway/
```

The finding is the **set difference**: `{headers read by the app for identity}`
minus `{headers the gateway strips on every route}`. Anything in that difference
is forgeable.

## Heuristics

1. **Strip-list completeness.** For every identity header a consumer reads,
   confirm it is stripped by the gateway on client-facing routes. Missing → finding.
2. **Resolver inventory.** Enumerate every identity resolver / interceptor /
   middleware, extract each header it reads, and check each against the strip list.
3. **Route coverage.** A strip transform applied per-route (not globally) must be
   on *every* client route. One route without it exposes all trust headers.
4. **Cluster-internal exposure.** If the backend port is reachable by arbitrary
   pods (no NetworkPolicy / no mTLS), the gateway strip list is the *only*
   forgery control and its completeness is critical → raise severity.
5. **New-header gate.** Introducing a new identity header without a matching
   strip-list entry is the recurring root cause; flag it in review even before
   an exploit is proven.

## False Positive Guidance

- **Gateway-injected headers** (`X-Request-Id`, `X-Forwarded-For` set by the
  gateway *after* the clear phase) do not need to be in the strip list for trust
  reasons. Do not flag them here (they may still matter for SSRF/log-spoofing).
- **Standard headers** (`Content-Type`, `Accept`, `User-Agent`) carry no trust
  meaning - not a finding.
- **Routes with no client ingress** - reachable only via cluster-internal DNS,
  confirmed `ClusterIP` with no Ingress/VirtualService, AND protected by a
  NetworkPolicy or mTLS - do not require gateway stripping. Confirm the route
  and network config before dismissing.
- **Header cross-checked against a second factor** - if the handler also
  validates a signed token / API key / mTLS-derived identity that the gateway
  does *not* control, the header is not the sole control. Lower severity.

## Remediation Template

1. **Immediate (gateway):** add every identity header to the strip/clear list,
   applied globally rather than per-route, with a comment requiring new headers
   to be added here.
2. **Defence-in-depth (app):** replace pure header trust with a verifiable
   credential - a signed JWT carrying the service identity with an expiry, an
   API key checked against a secret store, or mTLS client-cert identity.
3. **Network:** restrict the backend port so it is reachable only from approved
   callers (NetworkPolicy / service mesh mTLS), so bypassing the gateway is not
   a path to the header sink.
4. **Process:** add a review checklist item - "new `X-*` identity header ⇒ was
   the gateway strip list updated in the same change?"

## Operational Priority

- `recurring_pattern` - repeated instances in one codebase are a systemic gap.
- `live_incident` if any consumer is confirmed reachable on a route or port that
  does not traverse the gateway.

## References

- CWE-290: Authentication Bypass by Spoofing
- CWE-807: Reliance on Untrusted Inputs in a Security Decision
- OWASP API Security Top 10 - API2 (Broken Authentication), API5 (BFLA)
- Kong / Envoy / nginx docs on request-header removal (`clear_header`,
  `request_headers_to_remove`, `proxy_set_header "" `)
