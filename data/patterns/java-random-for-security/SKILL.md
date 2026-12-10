---
name: java-random-for-security
description: >-
  Detects java.util.Random (linear-congruential PRNG) used in OTP generation,
  token creation, password generation, session ID generation, or any other
  security-sensitive random number path in Kotlin/Java. java.util.Random uses
  a 48-bit seed that can be recovered from sequential outputs - typically
  2 outputs for full-width long/int values, more for narrow values like
  4-digit OTPs (each output reveals fewer bits, so several consecutive
  observations are needed). Either way, once the seed is recovered every
  subsequent output is predictable. Must be SecureRandom. Grounded in backend
  the OTP/token-generation anti-pattern. Invoke when reviewing any service or
  utility that generates numeric codes, tokens, or passwords - especially in
  auth, OTP, or session packages.
version: "1.0.0"
status: "active"
cwe: ["CWE-338"]
applicable_languages: ["kotlin", "java"]
applicable_frameworks: ["spring-boot"]
argument-hint: "[service-file-or-auth-package-path]"
allowed-tools: Read, Grep, Glob, Bash(ls *)
reviewer_lane: "secrets-crypto-reviewer"
provenance: "generic"
---

# java.util.Random in Security-Sensitive Paths

## What This Checks

This skill detects uses of `java.util.Random` (or `kotlin.random.Random` backed
by `java.util.Random`) in code paths that generate security-critical values:
OTPs, session tokens, password reset tokens, TOTP setup seeds, or any numeric
code used for authentication or authorization. `java.util.Random` is a
linear-congruential generator (LCG) with a 48-bit seed. Sequential outputs
narrow the seed search space; for full-width `nextLong()` / `nextInt()`
values about 2 observations suffice, and for narrow values like 4-digit
OTPs (each output reveals only ~13 bits) several more consecutive
observations are needed before the seed is recoverable. Once the seed is
recovered every subsequent output is predictable. The codebase already
uses `SecureRandom` correctly in `PasswordUtils.kt` - this check finds the
inconsistent usages in `OtpService.kt`.

## Background

`OtpService.generateNewOtp()` in the backend generates 4-digit SMS/email OTPs
using `val random = Random()` (`java.util.Random`). The OTP resend flow permits
multiple requests per session; an attacker who observes 2 consecutive OTPs for
any phone number can reconstruct the LCG seed and predict subsequent OTPs for
that session or adjacent sessions if the same `Random` instance is reused.
`PasswordUtils.kt` (line 7) correctly uses `SecureRandom().asKotlinRandom()` -
the `OtpService` usage is an inconsistency, not a design choice.

## Detection Pattern

### Source

Any code path where `java.util.Random` is instantiated or called to produce a
value that gates authentication or authorization.

### Sink

- `random.nextInt(N)` used to produce an OTP or token value.
- `Random().nextLong()` used to generate a session token.
- `Random().nextBytes()` used to generate a password reset secret.

### Code Patterns to Search For

```bash
# 1. Direct import of java.util.Random in security-sensitive packages
grep -rn 'import java\.util\.Random\|val random = Random()\|var random = Random()' \
  src/main/kotlin/com/example/backend/auth/ \
  src/main/kotlin/com/example/backend/otp/ \
  src/main/kotlin/com/example/backend/ \
  --include='*.kt'

# 2. Random() constructor call without SecureRandom qualification
grep -rn '\bRandom()\b' src/main/kotlin/ --include='*.kt'
# Exclude: kotlin.random.Random which is a different API - check if it
# is backed by SecureRandom (it is NOT by default before Kotlin 1.9)

# 3. Confirm SecureRandom is used in the secure paths as baseline
grep -rn 'SecureRandom\|secureRandom' src/main/kotlin/ --include='*.kt'

# 4. OTP-specific: find all OTP generation methods
grep -rn 'generateNewOtp\|generateOtp\|generateStaticOtp\|newOtp' \
  src/main/kotlin/com/example/backend/ --include='*.kt' -l

# 5. Token generation utilities
grep -rn 'generateToken\|createToken\|resetToken\|verificationToken' \
  src/main/kotlin/com/example/backend/ --include='*.kt' \
  | grep -v 'JWT\|Jwt\|jwtToken'  # JWT tokens are usually signed, not random
```

### Example - Vulnerable Code (illustrative)

```kotlin
// VULNERABLE: java.util.Random - LCG, state reconstructable after ~2 outputs
fun generateNewOtp(userId: Long, otpType: OtpType): Otp {
    val random = Random()                              // java.util.Random
    val otp = Otp()
    otp.otp = (1000 + random.nextInt(9000)).toString() // 4-digit predictable OTP
    otp.userId = userId
    otp.type = otpType
    return otpRepository.save(otp)
}

// Same vulnerability in generateNewStaticOtp() (lines 360-361)
fun generateNewStaticOtp(userId: Long): Otp {
    val random = Random()
    val otp = Otp()
    otp.otp = (1000 + random.nextInt(9000)).toString()  // same weak PRNG
    ...
}
```

### Example - Fixed Code

```kotlin
// FIXED: SecureRandom - cryptographically strong, not predictable
// Inject as a singleton bean to avoid repeated expensive seeding
@Component
class OtpService(
    private val otpRepository: OtpRepository,
    private val secureRandom: SecureRandom = SecureRandom()  // or inject via @Bean
) {
    fun generateNewOtp(userId: Long, otpType: OtpType): Otp {
        val otp = Otp()
        otp.otp = (1000 + secureRandom.nextInt(9000)).toString()
        otp.userId = userId
        otp.type = otpType
        return otpRepository.save(otp)
    }
}

// Even better: use 6 digits to reduce brute-force risk
// otp.otp = (100000 + secureRandom.nextInt(900000)).toString()

// Reference: PasswordUtils.kt line 7 (existing correct usage)
// private val secureRandom = SecureRandom().asKotlinRandom()
```

## Heuristics

- **Security-sensitive package heuristic:** `Random()` in any file under
  `auth/`, `otp/`, `token/`, `password/`, `session/`, `mfa/`, or
  `verification/` packages is a finding.
- **Innocent usages:** `Random()` in test code, simulation utilities, or
  data generation for non-security purposes (e.g., shuffle a display order,
  generate a random account color) is NOT a finding.
- **Kotlin stdlib `random()`:** `list.random()` and `(1..N).random()` in
  Kotlin use `kotlin.random.Random`, which is NOT `SecureRandom` by default.
  If used in security paths, replace with `.random(secureRandom)`.

## False Positive Guidance

- **Test classes:** `Random()` in `*Test.kt`, `*Spec.kt`, or files under
  `src/test/` is not a finding - test randomness does not need to be
  cryptographically secure.
- **Non-security random:** Shuffle operations, random display names, random
  color selection, random delay jitter - all acceptable uses of `Random()`.
- **ThreadLocalRandom:** Same LCG-based weakness as `Random()` for security
  purposes. Flag it in security paths the same way.

## Remediation Template

```kotlin
// Option A: Singleton SecureRandom bean (preferred - avoids repeated seeding)
@Configuration
class CryptoConfig {
    @Bean
    fun secureRandom(): SecureRandom = SecureRandom()
}

// Inject into services:
class OtpService(private val secureRandom: SecureRandom) {
    fun generateOtp(): String =
        (100000 + secureRandom.nextInt(900000)).toString()  // 6-digit
}

// Option B: Companion object (matches PasswordUtils.kt pattern)
companion object {
    private val secureRandom = SecureRandom()
}
```

## References

- CWE-338: Use of Cryptographically Weak PRNG
- CWE-330: Use of Insufficiently Random Values
- JDK SecureRandom documentation
