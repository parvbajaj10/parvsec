---
name: step-up-auth-on-money-movement
description: >-
  Detects Spring controller methods that mutate money-movement state
  (withdraw, transfer, payout, refund, disburse, settle) without the
  the step-up authentication annotation (`@UserVerificationAnnotation`).
  The `UserVerificationServiceInterceptor` enforces OTP verification ONLY
  when that annotation is present on the handler method - without it,
  any authenticated caller with a valid session/token can trigger fund
  movement. Grounded in the wallet-withdraw, FX-withdraw, dividend-payout,
  payout and funds-withdrawal handlers, in
  money-movement handlers. Compares each candidate
  endpoint against its sibling endpoints in the same path-prefix - the
  norm in this codebase is that ANY withdraw/payout/refund handler carries the
  step-up annotation.
version: "1.0.0"
status: "active"
cwe: ["CWE-306", "CWE-862", "CWE-308"]
reviewer_lane: "api-authz-reviewer"
applicable_languages: ["kotlin", "java"]
language_agnostic: true   # authz/business-logic reasoning is not syntax-bound
applicable_frameworks: ["spring-boot", "spring-mvc"]
applicable_repos: ["all"]
provenance: "generic"
---

# Money-movement endpoint - missing step-up authentication

## What This Checks

Spring controller methods that:

1. Match a money-movement route (`/withdraw`, `/transfer`, `/payout`,
   `/refund`, `/withdrawal`, `/disburse`, `/settle`, `/cash-out`), AND
2. Use a mutating HTTP verb (`@PostMapping`, `@PutMapping`, `@PatchMapping`,
   `@DeleteMapping`), AND
3. Lack `@UserVerificationAnnotation` (or the project's equivalent step-up
   annotation), AND
4. Are not internal-only / service-to-service endpoints with a separate
   strong auth (e.g. `@InternalService`, mTLS-only port).

The the norm - confirmed by `UserVerificationServiceInterceptor.kt` - is
that money-movement handlers carry the step-up annotation. Forgetting it
removes OTP from the request path because the interceptor is annotation-gated.

## Background

In `backend` (and other JVM services that ride on the same interceptor
contract), step-up OTP is enforced by a global `HandlerInterceptor` that
reads `handlerMethod.getMethodAnnotation(UserVerificationAnnotation::class.java)`.
If the annotation is absent on the handler, the interceptor short-circuits
without invoking the OTP handler. There is no service-layer fallback in the
withdrawal flow. As a result, any new endpoint that performs fund movement
must carry the annotation explicitly, or it silently bypasses step-up.

This pattern regresses repeatedly in
the backend repo alone:

- `/wallet/withdraw` - `WalletController.kt:42-58` lacks the annotation
- `/api/internal/withdrawal/disburse` - an internal controller that uses only a service-identity annotation (`@InternalService`)
- FX withdrawal - broader cash role bypasses RBAC + no step-up
- Income Max dividend payout - no step-up
- Production HK dividend payout - no step-up

Comparison evidence: `AccountController.kt:790-804` (the sibling
account withdrawal handler) DOES carry `@UserVerificationAnnotation`,
confirming the norm and demonstrating that the missing annotation on the
new handlers is a regression, not an architectural choice.

## Detection Pattern

### Source

An authenticated HTTP request (valid session / Bearer token / `X-Internal-Caller`
resolved by the standard `UserResolver`) to a money-movement endpoint
whose path matches the route patterns below.

### Sink

The handler invokes a service method that triggers fund movement -
typical names: `*Service.withdraw(...)`, `*Service.createWithdrawal*`,
`*Service.transferAT(...)`, `*Service.processPayout(...)`,
`*Service.refund*`, `*Service.disburse*`.

### Code Patterns to Search For

```bash
# 1. Find all money-movement handler paths
grep -rEn '@(Post|Put|Patch|Delete)Mapping' src/main --include='*.kt' --include='*.java' \
  | grep -iE 'withdraw|transfer|payout|refund|disburse|settle|cash-out'

# 2. For each hit, check the method (next ~10 lines) for @UserVerificationAnnotation
grep -rEnB1 -A10 '@(Post|Put|Patch|Delete)Mapping.*/(withdraw|transfer|payout|refund|disburse)' \
  src/main --include='*.kt' \
  | grep -v 'UserVerificationAnnotation' \
  | head -100

# 3. Sibling comparison - find every controller in the same path-prefix that
# DOES carry the annotation. Same prefix + same verb without annotation = candidate.
grep -rEn 'UserVerificationAnnotation' src/main --include='*.kt' | head -20

# 4. Confirm the interceptor is annotation-gated (no other gating exists)
grep -rEn 'UserVerificationServiceInterceptor' src/main --include='*.kt'
grep -rEn 'getMethodAnnotation\(UserVerificationAnnotation' src/main --include='*.kt'

# 5. Service-layer confirmation - withdraw* services typically do NOT
# re-verify OTP. Confirm via:
grep -rEn 'class .*WithdrawalService\|class .*WithdrawalServiceImpl' src/main --include='*.kt' \
  | xargs -I{} grep -El 'otpService\.validate|UserVerification|verifyOtp' {}
# Empty result → service has no OTP fallback. Annotation is the only gate.
```

### Example - Vulnerable Code (from `WalletController.kt:42-58`)

```kotlin
@RateLimiterAnnotation(name = RateLimitKeyName.WITHDRAWAL)
@PostMapping(path = ["/withdraw"])
fun withdraw(
    @Parameter(hidden = true) user: User,
    @Valid @RequestBody request: WalletWithdrawRequestDto
): ResponseEntity<WalletWithdrawResult> {
    val result = walletWithdrawalService.withdraw(user, request)
    // ↑ MISSING: @UserVerificationAnnotation
    //   The interceptor reads getMethodAnnotation(UserVerificationAnnotation)
    //   and returns null → no OTP, no step-up.
    return if (result.existing) {
        ResponseEntity.ok(result)
    } else {
        ResponseEntity.status(HttpStatus.CREATED).body(result)
    }
}
```

### Example - Fixed Code

```kotlin
@RateLimiterAnnotation(name = RateLimitKeyName.WITHDRAWAL)
@UserVerificationAnnotation     // step-up OTP now enforced by the interceptor
@PostMapping(path = ["/withdraw"])
fun withdraw(
    @Parameter(hidden = true) user: User,
    @Valid @RequestBody request: WalletWithdrawRequestDto
): ResponseEntity<WalletWithdrawResult> { /* unchanged */ }
```

### Example - Reference Sibling (from `AccountController.kt:790-804`)

The account withdrawal handler - same money-movement class, on the same
service, mounted in the same way - does carry the annotation. This is the
sibling comparison your finding should cite as evidence of the norm:

```kotlin
@UserVerificationAnnotation
@RateLimiterAnnotation(name = RateLimitKeyName.WITHDRAWAL)
@PostMapping(path = ["/{accountId}/withdraw"])
fun processWithdrawalRequest(...)
```

## Heuristics

1. **Route prefix rule:** A `@PostMapping` (or any mutating verb) whose
   path component contains `withdraw`, `transfer`, `payout`, `refund`,
   `disburse`, `settle`, or `cash-out` is a candidate. The handler MUST
   carry `@UserVerificationAnnotation` unless one of the exclusions below
   applies.

2. **Sibling comparison rule:** Before filing, find at least one sibling
   handler in the SAME repo (same path-prefix or same controller class)
   that DOES carry the annotation. Cite it in the finding's "Verification"
   section. The presence of a sibling proves the norm; absence weakens
   the case.

3. **Interceptor-gating rule:** Confirm the project's interceptor is
   annotation-gated (`getMethodAnnotation(UserVerificationAnnotation::class.java)`).
   If the project uses a different step-up mechanism (e.g. `@StepUp`,
   `@MfaRequired`, a `RequiresStepUp` filter), substitute that name and
   re-run the check.

4. **Service-layer fallback rule:** Read the withdrawal service the
   handler delegates to. If the service performs its own OTP validation
   (rare but possible), severity drops to medium. If the service does NOT
   re-verify (the common case in this codebase), severity is high.

## False Positive Guidance

- **Internal service-to-service endpoints** (a service-identity annotation (`@InternalService`, `@InternalCaller`)) - the resolver is the auth. NOTE: these can still
  be findings under the `internal-endpoint-header-equality-auth` skill if
  the resolver is header-equality-only. But they are NOT findings for
  THIS skill.
- **Read-only handlers** - `@GetMapping` on `/withdraw/status`,
  `/withdraw/list`, `/withdrawal/history` etc. are non-mutating and out of
  scope.
- **OTP-bootstrapping handlers** - `/withdraw/init-otp`, `/withdraw/request-otp`
  ARE legitimately not gated by step-up because they're the step that
  GENERATES the OTP. Verify by reading the handler body - if it returns a
  challenge instead of moving funds, it's safe.
- **Test profiles** - handlers behind `@Profile("test")` or under
  `src/test/**` are out of scope.

## Remediation Template

Add `@UserVerificationAnnotation` directly above the existing
`@PostMapping` (or equivalent verb) on the handler. No service-layer
changes required - the global interceptor picks up the annotation
automatically. Add a regression test that uses reflection to verify the
annotation is present (see backend's
`WalletControllerTest::withdraw endpoint requires user verification annotation`
as the pattern).

## Operational Priority

- `recurring_pattern` - treat repeat instances of this shape in one
  codebase as a systemic gap, not isolated bugs.
- Escalate to `recurring_fix_failure` if prior remediation on the same
  file or handler was marked resolved and the issue is present again.

## References

- CWE-306
- CWE-1390: Weak Authentication
- NIST SP 800-63B re-authentication guidance
