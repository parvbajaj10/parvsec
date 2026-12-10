---
name: spring-controller-no-security-filter-chain
description: >-
  Detects Spring @Controller or @RestController classes that serve HTML
  dashboards, admin tools, or mutation endpoints without any
  SecurityFilterChain, @PreAuthorize annotation, or equivalent programmatic
  auth guard. Specifically targets services where spring-security-web is
  absent from the build, or where no
  SecurityFilterChain bean exists (an unauthenticated dashboard controller
  and TransactionReconciliationController). With no framework-level filter
  chain, every endpoint in the service relies solely on network perimeter
  controls (Cloudflare, VPN, API gateway allow-list) with no app-layer defence-in-depth.
  Grounded in the structural root cause behind
  unauthenticated actuator and debug-endpoint exposure.
  Invoke when reviewing any Spring @Controller that serves HTML views, any
  @RestController under an admin or internal path, or any build.gradle that
  touches spring-security.
version: "1.0.0"
status: "active"
cwe: ["CWE-306"]
applicable_languages: ["kotlin", "java"]
applicable_frameworks: ["spring-boot", "spring-security", "spring-mvc"]
applicable_repos: ["all"]
argument-hint: "[controller-file-or-repo-path]"
allowed-tools: Read, Grep, Glob, Bash(ls *), Bash(git *)
reviewer_lane: "java-kotlin-reviewer"
provenance: "generic"
---

# Spring Controller - No Security Filter Chain

## What This Checks

This skill detects two related but distinct failure states that together leave
Spring @Controller endpoints without any application-layer authentication:

**Pattern A - `spring-security-web` excluded from build:** The Gradle
`build.gradle` explicitly excludes `spring-security-web` from the
`spring-boot-starter-security` dependency. This makes it impossible to
configure a `SecurityFilterChain` bean. No `@PreAuthorize`, CSRF protection,
security headers, or session fixation protection can function. The backend repo
has this defect. It is the structural
root cause of unauthenticated actuator endpoints, exposed management consoles,
and ungated debug controllers.

**Pattern B - SecurityFilterChain absent from a service that has HTML admin
controllers:** The service has `spring-security-web` available but no
`@Configuration @EnableWebSecurity` class with a `SecurityFilterChain` bean.
`@Controller` classes serving dashboards or mutating admin state are exposed to
any caller that can reach the service. For example:
`DashboardController.kt` serves `GET /liquidity` (financial dashboard) and
`POST /liquidity/update-limit` (mutates the payments instant-withdrawal global cap) with
zero Spring Security, no `@PreAuthorize`, and no CSRF token. The sole protection
is a Cloudflare allow-list - network-perimeter-only auth.

Both patterns are instances of the same root cause: application-layer auth
absent, perimeter treated as sufficient.

## Background

the service serves two audiences: (1) bank systems communicating via mTLS on port
8443, and (2) internal operators using an HTML dashboard on the same or a
separate port. The mTLS boundary is strong for bank integrations. However,
`DashboardController.kt` and `TransactionReconciliationController.kt` are
`@Controller`/`@RestController` classes with no Spring Security protection.
`POST /liquidity/update-limit` directly calls
`fmsService.updateInstantWithdrawalGlobalLimit(request)` - a mutation of the
global instant-withdrawal cap for the entire platform - with the only guard
being whether the request came from Cloudflare-proxied traffic with the right IP.
If Cloudflare is misconfigured, bypassed (known techniques exist), or the service
is directly reachable inside the cluster, this endpoint is unauthenticated.

The backend repo has an even more fundamental version: `spring-security-web` was
explicitly excluded in an early commit, so the entire backend HTTP stack has no
security filter. This was identified as the root cause for multiple SEC tickets
but the fix has not been applied.

## Detection Pattern

### Source

HTTP request (GET or POST) to a Spring dashboard or admin controller from any
client that can reach the service port - including internal cluster traffic,
bypassed Cloudflare, or VPN users who are not further authorized.

### Sink

- **Pattern A:** Any `@RequestMapping`-annotated handler method that is reached
  without a Spring Security authentication check, because the filter chain
  cannot be constructed.
- **Pattern B:** A `@Controller` or `@RestController` method that performs
  privileged mutations (financial parameter changes, reconciliation triggers,
  bulk operations) with no `@PreAuthorize`, no `user.isDeveloper()`, and no
  injected principal parameter.

### Code Patterns to Search For

```bash
# === Pattern A - spring-security-web excluded ===

# 1. Check if spring-security-web is excluded from the build
grep -n 'spring-security-web\|spring-security' build.gradle
# If result includes: exclude group: 'org.springframework.security', module: 'spring-security-web'
# → Pattern A confirmed for entire service. All @Controller endpoints are ungated.

# 2. Confirm no SecurityFilterChain exists (should be vacuously true if spring-security-web excluded)
grep -rn 'SecurityFilterChain\|@EnableWebSecurity' src/main/kotlin/ --include='*.kt'
# No results → no filter chain

# === Pattern B - SecurityFilterChain absent despite spring-security-web present ===

# 3. Find all @Controller and @RestController classes
grep -rn '@Controller\b\|@RestController' src/main/kotlin/ --include='*.kt' -l

# 4. For each, check if it has any authentication mechanism
grep -rn '@PreAuthorize\|@Secured\|user\.isDeveloper\|SecurityContextHolder\|HttpSecurity' \
  src/main/kotlin/ --include='*.kt'
# If no hits in a service that has @Controller classes → Pattern B candidate

# 5. Find POST handlers that mutate data without an auth parameter
grep -rn '@PostMapping\|@PutMapping\|@DeleteMapping\|@PatchMapping' \
  src/main/kotlin/ --include='*.kt' -A 5 \
  | grep -v 'user: User\|internal-admin: String\|@PreAuthorize'
# Any mutation handler with no User parameter and no @PreAuthorize is suspicious

# 6. Check management endpoints exposure (same root cause - no filter chain)
grep -n 'management.endpoints.web.exposure.include' \
  src/main/resources/application.yml
```

### Example - Vulnerable Code (illustrative)

```kotlin
// VULNERABLE: @Controller with no Spring Security, no @PreAuthorize, no User param.
// Sole protection is Cloudflare allow-list - no app-layer auth.
@Controller
@RequestMapping("/")
class DashboardController(
    private val fmsService: FmsService
) {
    // GET - no auth check, serves financial dashboard data
    @GetMapping("/liquidity")
    fun liquidityDashboard(model: Model): String {
        val fundDetails = fmsService.getInstantLiquidityFundDetails(null)
        model.addAttribute("fundDetails", fundDetails)
        return "liquidity"
    }

    // POST - mutates global the payments instant-withdrawal cap, no auth, no CSRF token
    @PostMapping("/liquidity/update-limit")
    fun updateGlobalLimit(
        @RequestParam topAmount: String,
        @RequestParam(required = false) accountType: String?,
        redirectAttributes: RedirectAttributes
    ): String {
        val request = InstantWithdrawalLimitUpdateDto(
            topAmount = FmsNumber(topAmount)
        )
        fmsService.updateInstantWithdrawalGlobalLimit(request)  // mutates global cap
        redirectAttributes.addFlashAttribute("success", "Updated")
        return "redirect:/liquidity"
    }
}
```

```gradle
// VULNERABLE: Pattern A - build.gradle (illustrative)
dependencies {
    implementation('org.springframework.boot:spring-boot-starter-security') {
        exclude group: 'org.springframework.security', module: 'spring-security-web'
        // Effect: NO SecurityFilterChain possible. Zero HTTP security filters.
    }
}
```

### Example - Fixed Code

```kotlin
// FIXED Pattern B: Add SecurityFilterChain + @PreAuthorize for mutation endpoints
@Configuration
@EnableWebSecurity
class DashboardSecurityConfig {
    @Bean
    fun dashboardFilterChain(http: HttpSecurity): SecurityFilterChain {
        http
            .securityMatcher("/", "/liquidity/**", "/recon/**",
                             "/api/v1/transaction-reconciliation/**")
            .authorizeHttpRequests {
                // Require authenticated internal operator (e.g., via the internal SSO or OAuth2)
                it.requestMatchers(HttpMethod.POST, "/liquidity/update-limit")
                    .hasRole("SERVICE_OPERATOR")
                it.requestMatchers(HttpMethod.GET, "/liquidity", "/recon")
                    .hasRole("SERVICE_VIEWER")
                it.anyRequest().authenticated()
            }
            .csrf { it.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()) }
            .sessionManagement {
                it.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
            }
        return http.build()
    }
}
```

```gradle
// FIXED Pattern A: Remove the spring-security-web exclusion from build.gradle
dependencies {
    implementation('org.springframework.boot:spring-boot-starter-security')
    // Remove the inner exclude block entirely - spring-security-web is needed
    // for SecurityFilterChain to function.
}
```

## Heuristics

1. **Exclusion rule:** Any `build.gradle` with
   `exclude group: 'org.springframework.security', module: 'spring-security-web'`
   is a critical finding. Every `@Controller` and `@RestController` in that
   service is ungated at the framework level.

2. **FilterChain presence rule:** In any Spring Boot service that has
   `@Controller` classes serving non-trivial content, confirm at least one
   `@Configuration @EnableWebSecurity` class with a `SecurityFilterChain` bean.
   Absence is a finding if the controllers perform mutations or serve sensitive data.

3. **Mutation-without-principal rule:** Any `@PostMapping`, `@PutMapping`,
   `@DeleteMapping`, or `@PatchMapping` method that does not have a `User`
   parameter, a `Principal` parameter, or a `@PreAuthorize` annotation is a
   candidate finding. Escalate if the method calls a service that mutates
   financial state (payments limits, withdrawal operations, reconciliation triggers).

4. **Dashboard path heuristic:** Controller classes named `*Dashboard*`,
   `*Admin*`, `*Internal*`, `*Console*`, `*Debug*`, or `*Recon*` mapped to
   HTML-serving paths (return type is `String` with no `@ResponseBody` or
   `ResponseEntity` wrapper) are high-priority targets for this check.

## False Positive Guidance

- **mTLS-only paths (port 8443):** the service's bank-facing endpoints on port 8443
  use mutual TLS as the authentication mechanism. If a `@RestController` is
  reachable ONLY via the mTLS port (confirmed by Spring port binding and
  Kubernetes Service configuration), the absence of Spring Security is not a
  finding for those endpoints.
- **Service-to-service paths with trusted network controls:** Internal
  microservice controllers that are reachable only via cluster-internal DNS,
  confirmed by NetworkPolicy, with no public ingress, carry lower risk. Still
  flag as medium - cluster compromise scenarios remain relevant.
- **Test/local-dev classes:** `@Controller` classes annotated with
  `@Profile("dev")` or placed under `src/test/` are not findings.
- **Read-only GET endpoints with no user data:** A `@GetMapping` that returns
  only static or aggregated non-PII metrics (e.g., a health dashboard showing
  system counts) is lower severity than a mutation endpoint. Assess the data
  sensitivity of the response before assigning severity.

## Remediation Template

**For Pattern A (spring-security-web excluded):**

Step 1: Remove the `exclude` block from `build.gradle`.

Step 2: Add a minimal `SecurityFilterChain` that at minimum restricts
`/actuator/**` to internal-only access and adds browser security headers:

```kotlin
@Configuration
@EnableWebSecurity
class SecurityConfig {
    @Bean
    fun securityFilterChain(http: HttpSecurity): SecurityFilterChain {
        http
            .csrf { it.disable() }       // API service - no browser forms
            .headers {
                it.frameOptions { fo -> fo.deny() }
                it.contentTypeOptions { }
                it.httpStrictTransportSecurity { hsts ->
                    hsts.includeSubDomains(true).maxAgeInSeconds(31536000)
                }
            }
            .authorizeHttpRequests {
                it.requestMatchers("/actuator/health").permitAll()
                it.requestMatchers("/actuator/**").denyAll()
                it.anyRequest().permitAll()  // existing interceptors remain
            }
        return http.build()
    }
}
```

**For Pattern B (FilterChain absent, HTML dashboard controllers):**

Add a `SecurityFilterChain` scoped to dashboard paths with role-based access
and CSRF enabled (see Fixed Code above). Ensure the operator identity comes
from an authoritative source (OAuth2, mTLS client cert, admin-ui token) rather
than a header claim.

## References

- CWE-306: Missing Authentication for Critical Function
- Spring Security reference: securing endpoints
