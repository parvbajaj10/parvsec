---
name: disable-resource-annotation-audit
description: >-
  Audits every @DisableResourceAnnotation usage in the backend for two specific
  defects: (1) envs list includes PROD or UAT but omits Environment.PERF,
  leaving mock/test endpoints active in the PERF (production_perf) environment;
  (2) the DisableResourceInterceptor hasSameElements() equality logic silently
  fails to block UAT-disabled endpoints when spring.profiles.active is 'uat'
  alone (omitting 'default'). Also flags /auth/*-mock and /auth/mfa/*-mock
  endpoints as requiring review. Grounded in the recurring failure mode where an
  annotation marks endpoints as review-exempt and the interceptor implementing
  it inverts or short-circuits the check. Invoke when reviewing auth controllers,
  any controller using @DisableResourceAnnotation, or DisableResourceInterceptor.
version: "1.0.0"
status: "active"
cwe: ["CWE-284"]
applicable_languages: ["kotlin"]
applicable_frameworks: ["spring-boot"]
argument-hint: "[controller-file-or-repo-path]"
allowed-tools: Read, Grep, Glob, Bash(ls *)
reviewer_lane: "java-kotlin-reviewer"
provenance: "generic"
---

# DisableResourceAnnotation Audit

## What This Checks

This skill detects two related but distinct defects in the
`@DisableResourceAnnotation` / `DisableResourceInterceptor` system that
together allow mock authentication endpoints to remain active in the
production-adjacent PERF environment.

**Defect 1 - Missing PERF in envs list:** Any endpoint annotated with
`@DisableResourceAnnotation(envs = [Environment.PROD, Environment.UAT])`
is NOT disabled in PERF. The `production_perf` deployment sets
`spring.profiles.active: perf`, which maps to `Environment.PERF`. Since PERF
is not in the denylist, mock login and mock OTP endpoints accepting
`UAT_STATIC_PASSWORD = "Super@123"` and `UAT_STATIC_OTP = "8068"` remain
fully accessible.

**Defect 2 - UAT hasSameElements mismatch:** `Environment.UAT.activeProfiles =
listOf("uat", "default")` but a UAT deployment sets only `active: uat`.
`hasSameElements(["uat"], ["uat","default"])` returns `false`, so endpoints
annotated `envs = [...UAT...]` are NOT disabled in real UAT deployments.

## Background

The `DisableResourceAnnotation` system is a custom the mechanism for blocking
specific endpoints in specific environments and geographies. It uses an equality
check (`hasSameElements`) rather than a containment check, making it sensitive
to exact profile list composition. Test/mock endpoints in `AuthController.kt`
were written assuming this guard was airtight; the PERF omission and UAT logic
bug mean the guard has silent gaps. Neither defect has a prior SEC board ticket.

## Detection Pattern

### Source

HTTP request to `/auth/login-mock` or `/auth/mfa/validate-otp-mock` with the
static password `Super@123` or static OTP `8068`, sent from any client able to
reach the PERF environment.

### Sink

`AuthController.loginMock()` authenticates the user without the real password
check; `AuthController.mfaValidateOtpMock()` completes MFA without the real
OTP. Combined they produce a full authenticated session for any known email
in PERF.

### Code Patterns to Search For

```bash
# 1. All @DisableResourceAnnotation usages - check each for missing PERF
grep -n '@DisableResourceAnnotation' \
  src/main/kotlin/com/example/backend/auth/controllers/AuthController.kt

# 2. Broader: any annotation missing Environment.PERF when it contains PROD or UAT
grep -n 'envs.*PROD\|envs.*UAT' \
  src/main/kotlin/com/example/backend/ -r --include='*.kt' \
  | grep -v 'PERF'
# Each line returned is a candidate finding - inspect whether the endpoint
# is a mock/test/bypass route.

# 3. Find all *-mock endpoints
grep -n 'login-mock\|validate-otp-mock\|login_mock\|register-mock' \
  src/main/kotlin/com/example/backend/ -r --include='*.kt'

# 4. Audit the interceptor logic for hasSameElements usage
grep -n 'hasSameElements\|activeProfiles' \
  src/main/kotlin/com/example/backend/activeTrading/services/DisableResourceInterceptor.kt

# 5. Confirm Environment enum definitions - check PROD, UAT, PERF activeProfiles
grep -A 5 'enum class Environment' \
  src/main/kotlin/com/example/backend/activeTrading/models/Enums.kt
```

### Example - Vulnerable Code (illustrative)

```kotlin
// VULNERABLE: PERF is omitted from envs - endpoint active in production_perf
@DisableResourceAnnotation(
    geographies = [Geography.SG, Geography.HK, Geography.AU],
    envs = [Environment.PROD, Environment.UAT]   // PERF missing
)
@PostMapping(path = ["/login-mock"])
fun loginMock(
    @RequestBody request: LoginMockRequest,
    clientInfo: ClientInfo
): ResponseEntity<LoginResponse> {
    val user = userDetailService.loadUserByUsername(request.email)
    if (user != null && request.password == UAT_STATIC_PASSWORD) {  // "Super@123"
        return performLoginValidation(user, clientInfo, LoginMethod.MANUAL)
    }
    throw InvalidCredentialsException()
}
```

### Example - Vulnerable Interceptor Logic (illustrative)

```kotlin
// VULNERABLE: equality check fails when UAT deploy sets only "uat" profile
// (Environment.UAT.activeProfiles = ["uat", "default"])
disableResourceAnnotation.envs.forEach {
    if (activeProfiles.hasSameElements(it.activeProfiles) && isResourceDisableForGeography) {
        return true
    }
}

// hasSameElements(["uat"], ["uat","default"]) → false
// Result: UAT-disabled endpoints are NOT disabled in real UAT deployments.
```

### Example - Fixed Code

```kotlin
// FIXED Defect 1: add Environment.PERF to envs
@DisableResourceAnnotation(
    geographies = [Geography.SG, Geography.HK, Geography.AU],
    envs = [Environment.PROD, Environment.UAT, Environment.PERF]
)
@PostMapping(path = ["/login-mock"])
fun loginMock(...) { ... }

// FIXED Defect 2: replace hasSameElements with containment check in interceptor
// DisableResourceInterceptor.kt
disableResourceAnnotation.envs.forEach {
    val profilesMatch = it.activeProfiles.isEmpty() && activeProfiles.isEmpty()
        || activeProfiles.containsAll(it.activeProfiles)
    if (profilesMatch && isResourceDisableForGeography) {
        return true
    }
}
```

## Heuristics

- Any endpoint path containing `mock`, `test`, `bypass`, `stub` that is
  annotated with `@DisableResourceAnnotation` must include `Environment.PERF`
  if it includes `Environment.PROD` or `Environment.UAT`.
- The inverse check: if an endpoint has `@DisableResourceAnnotation` that does
  NOT include PROD, it is likely intentionally accessible in production - flag
  for manual confirmation of intent.
- Review `Constants.kt` for `UAT_STATIC_*` constants: their presence confirms
  a hardcoded-credential risk that depends entirely on the annotation guard.

## False Positive Guidance

- **Endpoints that are safe in PERF:** Some `*-mock` paths may be intentionally
  available in PERF for automation testing. If there is a documented test
  requirement, the annotation omission is intentional. Confirm with the owning
  team and verify PERF does not hold real user PII.
- **Non-geography-restricted annotations:** Annotations without a `geographies`
  list or with only non-production geographies (e.g., test/local) are not
  relevant to this check.

## Remediation Template

```kotlin
// Step 1: Add PERF to all @DisableResourceAnnotation envs that contain PROD/UAT
envs = [Environment.PROD, Environment.UAT, Environment.PERF]

// Step 2: Fix DisableResourceInterceptor.shouldDisableHandler():
// Replace hasSameElements with containment + empty-list handling.

// Step 3: Move UAT_STATIC_PASSWORD and UAT_STATIC_OTP out of Constants.kt
// into environment-variable-injected config so they are not visible in source.
```

## References

- CWE-1220: Insufficient Granularity of Access Control
