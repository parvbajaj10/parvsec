---
name: vendor-webhook-auth-audit
description: >-
  Detects insecure external vendor webhook endpoints in Kotlin/Spring Boot
  services that sit under a blanket permitAll() URL prefix, covering four
  concrete sub-patterns commonly observed: (A) no authentication
  at all (literal TODO left in committed code, CWE-287), (B) timing-unsafe
  string comparison of shared secrets via Kotlin == / != (CWE-208), (C) request
  payload or headers logged before authentication completes (CWE-532), and
  (D) blanket /api/vendor/external/** permitAll that bypasses the repo-wide
  denyAll() safety net, making each handler solely responsible for DIY auth
  with no fallback (CWE-1220). Invoke this skill whenever reviewing any
  controller mapped under a permitAll()-prefixed path that accepts inbound calls
  from external vendors, banks, or SaaS tooling.
version: "1.0.0"
status: "active"
cwe: ["CWE-287"]
supporting_cwe: ["CWE-208", "CWE-532", "CWE-1220"]
applicable_languages: ["kotlin", "java"]
language_agnostic: true   # authz/business-logic reasoning is not syntax-bound
applicable_frameworks: ["spring-boot", "spring-security"]
applicable_repos: ["all"]
argument-hint: "[controller-file-or-repo-path]"
allowed-tools: Read, Grep, Glob, Bash(ls *), Bash(git *)
reviewer_lane: "api-authz-reviewer"
provenance: "generic"
---

# Vendor Webhook Auth Audit

## What This Checks

This skill detects four related failure modes in Spring Boot controllers that
receive inbound webhooks from external vendors (banks, SaaS platforms, payment
networks) under a `permitAll()` URL prefix:

- **A - No auth at all:** a handler has no call to any validate/authenticate
  helper, sometimes evidenced by a literal TODO left in committed code.
- **B - Timing-unsafe secret comparison:** Kotlin `==` / `!=` on a
  `@Value`-bound secret field short-circuits on the first differing byte,
  leaking the secret byte-by-byte via response-time timing side-channel.
- **C - Log before auth:** the request body or headers are written to the log
  store before authentication is verified, allowing attacker-chosen content
  (and for legitimate traffic, sensitive financial payload data) to be
  persisted in Datadog/ClickHouse without a valid credential check.
- **D - Blanket permitAll prefix:** `/api/vendor/external/**` is exempted from
  the repo-wide `.anyRequest().denyAll()` rule, making every handler in the
  controller a DIY-auth island with no framework-level fallback if the
  developer forgets.

## Background

`SecurityConfiguration.kt` terminates with `.anyRequest().denyAll()`, which
gives the repo a strong deny-by-default posture. The one structural escape
hatch is line 173:

```
.requestMatchers(antMatcher(HttpMethod.POST, "/api/vendor/external/**")).permitAll()
```

This was introduced so that external counterparties (BANK-PARTNER, BankPartner, Datadog,
MarketingVendor) can POST webhook events without a API gateway user identity. Auth is then
DIY inside each handler. Sub-pattern A proves that DIY auth is fragile: the
A partner handler may carry a `// TODO("ADD authorisation for this API")`
comment in committed code, with no gate in place. Sub-patterns B and C show
that the other three handlers implement auth, but with implementation flaws.

## Detection Pattern

### Source

Any HTTP POST to a path matching `/api/vendor/external/**` (or any future
`permitAll()` prefix that is not `/actuator/health` or `/actuator/prometheus`).

### Sink

- **A:** handler method body executes without calling any method whose name
  contains `validate`, `authenticate`, `authorize`, `verify`, or `check`.
- **B:** a `==` or `!=` comparison where one operand resolves to a
  `@Value("${...secret...}")` / `@Value("${...token...}")` /
  `@Value("${...password...}")` / `@Value("${...key...}")` field, or to a
  `@RequestHeader` / `@RequestBody` parameter in a webhook handler, and the
  comparison is not wrapped in `MessageDigest.isEqual(` or
  `Arrays.constantTimeAreEqual(`.
- **C:** a `logger.info`, `logger.debug`, or `logger.warn` call that
  interpolates a `@RequestBody`-bound variable or serializes a DTO, and its
  line number in the method body is less than the line number of the first
  `validate*` / `authenticate*` call.
- **D:** any `permitAll()` rule whose path is not `/actuator/health` and not
  `/actuator/prometheus` - list all such rules as "DIY-auth zones" requiring
  handler-level verification.

### Propagation

1. Attacker (or misconfigured vendor system) sends a POST to a `permitAll`
   path with no credentials or fabricated credentials.
2. Spring Security passes the request through without any identity check.
3. **A:** handler persists attacker-controlled data directly into the events
   route (fake payment confirmations injected into persistence layer).
3. **B:** attacker probes the secret one byte at a time by measuring response
   latency; `String.equals()` short-circuits, producing a measurable timing
   difference per correct byte.
3. **C:** attacker's payload (or legitimate sensitive financial data) is
   written to the log store before credentials are checked; unauthenticated
   log injection, and PII/financial-data exposure for valid traffic.

### Code Patterns to Search For

```bash
# 1. All permitAll() rules - enumerate DIY-auth zones (sub-pattern D)
grep -rn '\.permitAll()' src/ --include='*.kt' --include='*.java'
# Flag every match whose path is not /actuator/health or /actuator/prometheus.

# 2. Controllers mapped under each permitAll prefix - check for missing auth (sub-pattern A)
grep -rn '@RequestMapping.*["\'']/api/vendor/external' src/ --include='*.kt' -l
# For each file, confirm every @PostMapping/@PutMapping method calls at least one of:
grep -n 'validate\|authenticate\|authorize\|verify\|check' <file>
# If a handler has no such call AND no inline credential comparison → sub-pattern A confirmed.

# 3. Timing-unsafe secret comparison (sub-pattern B)
grep -En '(authToken|authHeader|clientSecret|clientId|apiKey|signature|token|secret|password)\s*(==|!=)\s*\w+' \
  --include='*.kt' --include='*.java' -rn src/
# Flag unless the expression is inside a MessageDigest.isEqual( or Arrays.constantTimeAreEqual( call.

# 4. Log-before-auth (sub-pattern C) - within webhook handler methods, find log lines
#    that appear before any validate*/authenticate* call
grep -n 'logger\.\(info\|debug\|warn\)' <controller-file>
grep -n 'validate\|authenticate' <controller-file>
# If the lowest-numbered log line in a handler < lowest-numbered auth call → sub-pattern C.

# 5. Confirm the DataDog handler as the positive exemplar (validate → log order)
grep -n 'validateAuthToken\|logger\.info' \
  src/main/kotlin/com/example/webhook/PartnerWebhookController.kt
```

### Example - Vulnerable Code A: No Auth (illustrative)

```kotlin
// VULNERABLE: literal TODO left in committed code; no auth check of any kind.
// Any internet client that knows (or guesses) the URL can inject fake payment events.
// TODO("ADD authorisation for this API")
@PostMapping(path = ["/bank-partner/payment-recepients"])
@ResponseStatus(HttpStatus.CREATED)
fun partnerPaymentRecipientsWebhook(
    @RequestBody rawPayload: String,
    response: HttpServletResponse
) {
    logger.info { "BankPartner Payment recipients webhook raw response $rawPayload" }
    val event = objectMapper.deserialize<PaymentWebhookResponse>(rawPayload)
    // persists attacker-controlled event directly into the events route
    producerTemplate.sendBody(EVENTS_PERSIST_ROUTE, listOf(event))
}
```

### Example - Vulnerable Code B: Timing-Unsafe Comparison (illustrative)

```kotlin
// VULNERABLE: Kotlin == compiles to String.equals() - byte-by-byte, short-circuits.
// Measurable timing difference per correct byte leaks the secret iteratively.

// Pattern 1 (BankPartnerOperations.kt)
fun authenticateWebhookRequest(clientId: String, clientSecret: String): Boolean =
    clientId == webhookClientSecretId && clientSecret == webhookClientSecretKey

// Pattern 2 (DataDogWebhookService.kt)
fun validateAuthToken(authToken: String) {
    if (authToken != expectedAuthToken)
        throw ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid auth_token")
}

// Pattern 3 (MarketingVendorService.kt)
private fun validateBasicAuth(authHeader: String) {
    val expectedAuthHeader = BASIC_AUTH_HEADER + encodeBase64URL("$username:$password".toByteArray())
    if (authHeader != expectedAuthHeader)
        throw ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid Authorization Header")
}
```

### Example - Vulnerable Code C: Log Before Auth (illustrative)

```kotlin
// VULNERABLE (BANK-PARTNER handler): full CAMT054 bank-notification DTO serialized to
// logs BEFORE handleNotificationWebhookRequest() performs the credential check.
fun bankNotificationWebhook(
    @RequestHeader("clientId") clientSecretId: String,
    @RequestHeader("secret") clientSecretKey: String,
    @RequestBody req: NotificationWebhookRequest
): ResponseEntity<NotificationWebhookResponse> {
    logger.info { "Received BANK-PARTNER notification webhook request - ${objectMapper.serialize(req)}" } // line 87
    return bankPartnerOperations.handleNotificationWebhookRequest(clientSecretId, clientSecretKey, req)  // auth inside here
}

// VULNERABLE (MarketingVendor handler): event body logged before validateBasicAuth() runs inside processMarketingVendorEvents().
fun marketingVendorEventsWebhook(
    @RequestHeader("Authorization") authHeader: String,
    @RequestBody marketingEvents: MarketingVendorEventRequest
) {
    logger.info { "Received MarketingVendor events webhook request - $marketingEvents" } // line 114 - auth not yet checked
    marketingVendorService.processMarketingVendorEvents(authHeader, marketingEvents)            // validateBasicAuth() is in here
}
```

### Example - Fixed Code

```kotlin
// FIXED A: explicit auth before any side-effect
@PostMapping(path = ["/bank-partner/payment-recepients"])
@ResponseStatus(HttpStatus.CREATED)
fun partnerPaymentRecipientsWebhook(
    @RequestHeader("X-BankPartner-Client-Id") clientId: String,
    @RequestHeader("X-BankPartner-Signature") signature: String,
    @RequestBody rawPayload: String
) {
    bankPartnerOperations.authenticateOrThrow(clientId, signature)   // auth FIRST
    logger.info { "BankPartner Payment recipients webhook accepted (auth passed)" }
    val event = objectMapper.deserialize<PaymentWebhookResponse>(rawPayload)
    producerTemplate.sendBody(EVENTS_PERSIST_ROUTE, listOf(event))
}

// FIXED B: constant-time comparison (see Remediation Template)
fun authenticateWebhookRequest(clientId: String, clientSecret: String): Boolean =
    secureEquals(clientId, webhookClientSecretId) and secureEquals(clientSecret, webhookClientSecretKey)
// Note: `and` (Boolean.and) does NOT short-circuit; `&&` would defeat constant-time.

// FIXED C: validate first, then log - without body (DataDog handler is the existing exemplar)
fun marketingVendorEventsWebhook(
    @RequestHeader("Authorization") authHeader: String,
    @RequestBody marketingEvents: MarketingVendorEventRequest
) {
    marketingVendorService.validateAuthOrThrow(authHeader)              // auth FIRST
    logger.info { "Received MarketingVendor webhook (auth passed)" }    // log AFTER, no body
    marketingVendorService.processMarketingVendorEvents(marketingEvents)
}
```

**Positive exemplar (existing correct pattern):** `PartnerWebhookController.kt` lines 136-144 - the DataDog handler calls `dataDogWebhookService.validateAuthToken(authToken)` before logging. All other handlers should follow this order.

## Heuristics

1. **Missing-auth rule:** In every controller class annotated with
   `@RequestMapping` under a `permitAll()` prefix, every `@PostMapping` /
   `@PutMapping` method must contain a call to a method whose name matches
   `validate.*|authenticate.*|authorize.*|verify.*|check.*` OR contain an
   inline constant-time comparison. Absence of both is sub-pattern A.

2. **Timing-unsafe rule:** Any `==` / `!=` where the right- or left-hand side
   is a field annotated `@Value` containing the substring `secret`, `token`,
   `password`, or `key`, and the expression is not inside
   `MessageDigest.isEqual(` or `Arrays.constantTimeAreEqual(`, is sub-pattern B.

3. **Log-before-auth rule:** Within a single `@PostMapping` / `@PutMapping`
   method body, if any `logger.*` line that interpolates a `@RequestBody`
   variable or calls `objectMapper.serialize(` appears at a lower line number
   than the first `validate*` / `authenticate*` call, that is sub-pattern C.

4. **Blanket-prefix rule:** Every `permitAll()` rule whose URL is not
   `/actuator/health` or `/actuator/prometheus` is a DIY-auth zone. Enumerate
   them and confirm handler-level auth for each mapped method.

## False Positive Guidance

- `/actuator/health` and `/actuator/prometheus` under `permitAll()` are
  acceptable if confirmed not exposed via the public API gateway ingress and returning
  no user-sensitive data. Do not flag these.
- Test files (`*Test.kt`, `*/test/**`) - skip entirely.
- Handlers where a vendor library performs cryptographic payload verification
  before any side-effect (e.g., `StripeSignature.verifyHeader(...)`, AWS SNS
  `SignatureVerifier.verifySignature(...)`, PGP decryption that throws on bad
  signature) are NOT sub-pattern A, even if the method name does not match the
  `validate*` grep. Inspect the library call to confirm it throws on failure
  before flagging.
- For sub-pattern B: HMAC-based signature verification (e.g.,
  `HmacUtils.hmacSha256Hex(body, secret)` compared to a header) is still
  timing-unsafe if the final hex-string comparison uses `==`. Flag it. However,
  `HmacUtils.timingSafeEquals(...)` or `Arrays.constantTimeAreEqual(...)` on
  the raw HMAC byte arrays is safe - do not flag.
- `X-Consumer-*` API gateway headers are absent on `/api/vendor/external/**` because
  API gateway's consumer auth is bypassed by `permitAll()`. A handler that relies on
  these headers for vendor identity is always a finding regardless.

## Remediation Template

```kotlin
// CONSTANT-TIME COMPARISON (drop-in replacement for == on secrets)
import java.security.MessageDigest

private fun secureEquals(a: String, b: String): Boolean =
    MessageDigest.isEqual(a.toByteArray(Charsets.UTF_8), b.toByteArray(Charsets.UTF_8))

fun authenticateWebhookRequest(clientId: String, clientSecret: String): Boolean =
    secureEquals(clientId, webhookClientSecretId) and secureEquals(clientSecret, webhookClientSecretKey)
// Use `and` (non-short-circuiting Boolean.and), NOT `&&`.
```

```kotlin
// AUTH-BEFORE-LOG pattern
@PostMapping(path = ["/marketing-vendor/events"])
fun marketingVendorEventsWebhook(
    @RequestHeader("Authorization") authHeader: String,
    @RequestBody marketingEvents: MarketingVendorEventRequest
) {
    marketingVendorService.validateAuthOrThrow(authHeader)          // auth first
    logger.info { "Received MarketingVendor webhook (valid auth)" } // log after, no body
    marketingVendorService.processMarketingVendorEvents(marketingEvents)
}
```

```kotlin
// STRUCTURAL - per-vendor role in SecurityConfiguration (preferred long-term fix)
// Restores deny-by-default; remove the blanket /api/vendor/external/** permitAll.
.requestMatchers(antMatcher(HttpMethod.POST, "/api/vendor/external/bank-partner/**"))
    .hasRole(Permissions.VENDOR_BankPartner_WEBHOOK)
.requestMatchers(antMatcher(HttpMethod.POST, "/api/vendor/external/bank-partner-b/**"))
    .hasRole(Permissions.VENDOR_BANK-PARTNER_WEBHOOK)
.requestMatchers(antMatcher(HttpMethod.POST, "/api/vendor/external/marketing-vendor/**"))
    .hasRole(Permissions.VENDOR_MARKETING_VENDOR_WEBHOOK)
.requestMatchers(antMatcher(HttpMethod.POST, "/api/vendor/external/datadog/**"))
    .hasRole(Permissions.VENDOR_DATADOG_WEBHOOK)
// Each vendor gets a dedicated API gateway consumer minted with the matching role.
```

## References

- CWE-345
- CWE-306
- Vendor webhook signature-verification docs (Stripe, GitHub, Twilio)
