---
name: predictable-user-identifier-with-role-bypass
description: >-
  Detects the multi-hop account-takeover chain where (1) a user is
  created with a deterministic email/identifier derived from another
  user's input, (2) the new user is marked `emailVerified = true`
  programmatically, and (3) the role assigned to the new user has a
  flow that skips OTP / step-up auth in the password-reset path.
  Grounded in the shared-resource takeover pattern:
  email is `joint-account-${invitor.email}`, role is
  `JOINT_RETAIL_CLIENT`, and `validateResetPasswordOtp` returns early
  for that role. Anyone who controls the predictable address can take
  over the joint account by hitting forgot-password → reset.
version: "1.0.0"
status: "active"
cwe: ["CWE-640", "CWE-1390", "CWE-287"]
reviewer_lane: "api-authz-reviewer"
applicable_languages: ["kotlin", "java", "python", "typescript"]
language_agnostic: true   # authz/business-logic reasoning is not syntax-bound
applicable_frameworks: ["spring-boot", "spring-security", "fastapi", "django"]
applicable_repos: ["all"]
provenance: "generic"
---

# Predictable user identifier + role-bypassing reset flow

## What This Checks

A combination - NOT a single grep - of three components that together
enable account takeover:

1. **Predictable identifier**: a code path that creates a user (or any
   identity-bearing entity) whose primary identifier - email, username,
   handle, externally-addressable property - is derived deterministically
   from another user's input. Examples:
   - `email = "joint-account-${invitorUser.email}"`
   - `email = "service-${customerId}@internal.example.com"`
   - `username = "${parentAccount.username}-shared"`

2. **Programmatic verification**: the same code path sets
   `emailVerified = true` (or the equivalent - `phone_verified`,
   `kyc_complete`, `mfa_enrolled`) without running the actual
   verification flow. Common patterns:
   - `signupFunctionDto.emailVerified = true` set directly
   - `user.copy(emailVerified = true)` in the factory
   - Skipping the email-verification token round-trip the regular
     signup flow uses.

3. **Role-conditional auth skip**: a reset / login / sensitive-action
   flow contains a branch keyed on the new user's role that bypasses
   step-up:
   ```kotlin
   if (user.isJointRetailClient()) {
       logger.info { "Skipping OTP validation for ..." }
       return
   }
   ```
   - `user.role == JOINT_RETAIL_CLIENT` → skip OTP
   - `user.type == SERVICE_USER` → skip MFA
   - `user.isManaged` → skip phone verification

The vulnerability is the CHAIN. Each component alone may be
intentional. The chain is exploitable: any party who controls the
predictable identifier (e.g. registers `joint-account-alice@gmail.com`
on Gmail if Alice's email is `alice@gmail.com`) can request a reset,
receive the token via email, and complete the reset WITHOUT OTP - full
account takeover.

## Background

A representative chain:

- `AccountService.kt:2231-2266` - joint account user creation:
  ```kotlin
  email = "joint-account-${invitorUser.email}",
  emailVerified = true,
  ...
  user.role = UserRole.JOINT_RETAIL_CLIENT
  ```

- `AuthenticationService.kt:237-244` - reset-password OTP bypass for
  the role:
  ```kotlin
  if (user.isJointRetailClient()) {
      logger.info { "Skipping OTP validation for joint account user ${user.id}" }
      return
  }
  ```

- `AuthController.kt:1273-1293` - reset token issued by email; the
  derived email IS the auth factor.

The vendor's proposed patch correctly throws
`ResetPasswordInvalidRequestException` for the role rather than
silently bypassing.

## Detection Pattern

### Source

User registration / account-creation flows where a new account is
created on behalf of another account (joint owners, service accounts,
shared accounts, child accounts, sub-organisations).

### Sink

The reset-password / sensitive-action flow that the new user's role
permits with relaxed auth.

### Code Patterns to Search For

```bash
# 1. Find candidate deterministic identifier patterns
grep -rEn 'email\s*=\s*["\x27].*\$\{|email\s*=\s*["\x27].*%s|email\s*=\s*["\x27]\w+-\$\{' \
  src/main --include='*.kt' --include='*.java' --include='*.py'

grep -rEn 'username\s*=\s*["\x27].*\$\{|email\s*=\s*"[a-z-]+-\$\{' \
  src/main --include='*.kt' --include='*.java'

# 2. Find programmatic verification flags
grep -rEn 'emailVerified\s*=\s*true|email_verified\s*=\s*True|phoneVerified\s*=\s*true|kycComplete\s*=\s*true' \
  src/main --include='*.kt' --include='*.java' --include='*.py'

# 3. Find role-conditional auth skips
grep -rEnB1 -A5 'isJointRetailClient\(\)|isServiceBot\(\)|isServiceAccount\(\)|isSharedAccount\(\)|user\.role\s*==\s*[A-Z_]+' \
  src/main --include='*.kt' \
  | grep -E 'return$|return\s|skip|Skip|bypass|continue'

# 4. Cross-reference: the reset / login / step-up endpoints
grep -rEn 'forgotPassword|forgot_password|reset_password|resetPassword|validateOtp|validateOTP' \
  src/main --include='*.kt' --include='*.java' --include='*.py'

# 5. Check the role enum / user-type list to enumerate every role that
# might be subject to a skip-branch
grep -rEn 'enum class UserRole|enum class User_Type|class .*Role.*Enum' \
  src/main --include='*.kt'
```

### Example - Vulnerable Code (joint-account chain)

```kotlin
// AccountService.kt - creates user with predictable email + verified=true
val signupFunctionDto = SignupFunctionDto(
    email = "joint-account-${invitorUser.email}",   // deterministic
    firstName = "Joint Account",
    lastName = "${invitorUser.lastName}-${inviteeUser.lastName}",
    password = UUID.randomUUID().toString(),
    emailVerified = true,                            // programmatic verification
    ...
)
val (user, _, _) = authenticationService.createJointAccountCustomer(...)
user.role = UserRole.JOINT_RETAIL_CLIENT             // role with OTP-skip flow
userService.save(user)

// AuthenticationService.kt - role-keyed OTP skip
fun validateResetPasswordOtp(user: User, request: ResetPasswordRequestDto) {
    if (user.isJointRetailClient()) {
        logger.info { "Skipping OTP validation for joint account user ${user.id}" }
        return
    }
    ...
}
```

### Example - Fixed Code

```kotlin
// Option A - break the chain at the reset flow: explicitly disallow
// reset for the role (recommended fix)
fun validateResetPasswordOtp(user: User, request: ResetPasswordRequestDto) {
    if (user.isJointRetailClient()) {
        logger.warn { "Reset password is not allowed for joint account user ${user.id}" }
        throw ResetPasswordInvalidRequestException()
    }
    ...
}
```

```kotlin
// Option B - break the chain at the identifier: don't use an
// externally-addressable email for the synthetic account
val signupFunctionDto = SignupFunctionDto(
    email = "joint-${UUID.randomUUID()}@internal.example.com",   // unguessable, internal domain
    emailVerified = false,                                     // require explicit verification
    ...
)
```

```kotlin
// Option C - break the chain at the verification: don't pre-flag
// emailVerified; require the invitee to confirm via a token they receive
// out-of-band
val signupFunctionDto = SignupFunctionDto(
    email = userProvidedEmail,
    emailVerified = false,
    pendingInvitationToken = generateSecureToken(),
    ...
)
```

ANY ONE of these fixes closes the chain. The preferred fix is
Option A - quickest and least invasive - but Option B/C are structurally
stronger.

## Heuristics

1. **Chain-presence rule:** This is a multi-hop finding. Cite all
   three components with file:line. If you can't find all three, you
   may have a related-but-different issue (a predictable identifier
   alone is a hardening note, not a high-severity finding).

2. **Externally-addressable vs internal:** A derived identifier on an
   internal-only domain (`@internal.example.com`) is much harder to
   exploit. Confirm the email TLD / username space the synthetic
   account uses.

3. **Email-deliverability rule:** For email-based ATO, the derived
   address must be deliverable from a real mail provider. If the
   invitor email is `alice@gmail.com`, then `joint-account-alice@gmail.com`
   is registerable by anyone (Gmail allows arbitrary prefixes with
   `+`-separators only - but `joint-account-alice` is a separate
   account name that may or may not be available). Note the
   attacker-cost for the exploit.

4. **Role-coverage rule:** Once you find one skip-branch, enumerate
   the role enum and search for other branches keyed on different
   roles. The skip is rarely just one - `SERVICE_USER`, `EXAMPLE_BOT`,
   `SHARED_ACCOUNT`, `MANAGED_USER` often appear together.

5. **`logger.info { "Skipping ..." }` is a tell:** When the skip
   branch has a log line acknowledging the skip ("Skipping OTP for X"),
   the author was aware of the skip. Audit whether the policy decision
   is documented and reviewed.

## False Positive Guidance

- **Internal-only identifier domains** - synthetic emails on
  `@internal.example.com` (or any non-routable domain) cannot be
  registered externally, so the email-takeover vector is closed. The
  pattern is still worth a hardening note (defence-in-depth, especially
  if internal mail is ever routable) but is not high severity.
- **Identifier derived from a guaranteed-unique value** (UUID, ULID,
  KSUID) is not predictable from another user's perspective. Not a
  finding.
- **Role-skip branches that throw or upgrade auth requirement**
  (`if (role == SERVICE) require_mfa_extra_step()`) are not findings.
  Read the body of the if-branch.
- **`emailVerified = true` set after a real verification round-trip**
  (the code path goes verify-token → set flag → save) is not a
  finding. The chain requires the flag to be set without a verification
  round-trip.

## Remediation Template

1. **Quickest fix**: Throw on the role-keyed branch
   in the reset/login/step-up flow:
   ```kotlin
   if (user.isJointRetailClient()) {
       throw ResetPasswordInvalidRequestException()
   }
   ```

2. **Structural fix**: Either use an unguessable identifier (UUID-based
   internal-only email) OR don't pre-set `emailVerified` - require the
   invitee to confirm via an out-of-band token.

3. **Defence-in-depth**: For every role enum value that bypasses any
   auth step, add a unit/integration test that PROVES the bypass cannot
   reach a sensitive operation. The test acts as a regression gate
   when someone adds a new role.

4. **Audit**: Enumerate every existing account whose email is a
   derivation of another user's email; force-rotate their passwords;
   require fresh verification on next login.

## Operational Priority

- `live_incident` if there's any indication the chain has been
  exploited (unexpected joint-account logins, password resets without
  matching OTP audit entries).
- Otherwise `recurring_pattern` - joint-account, service-account, and
  shared-account flows are recurring sources of this chain in high-sensitivity.

## References

- CWE-340: Generation of Predictable Numbers or Identifiers
- CWE-639: Authorization Bypass Through User-Controlled Key
