---
name: totp-secret-encryption
description: >-
  Detects credential-class JPA entity columns (TotpCredential, BankAccountCredential,
  ApiKeyCredential, and sibling entities) that store sensitive secrets in plaintext
  String fields without an @Convert(converter = ...) annotation backed by
  EncryptionDecryptionService. A missing @Convert on a TOTP secret column means
  database read access (backup, analytics role, SQL injection) exposes the shared
  secret for every user's MFA authenticator. A long-lived issue class in MFA implementations,
  because migrating stored secrets is disruptive. Invoke when
  reviewing any JPA @Entity class in the auth, secrets, or credentials packages.
version: "1.0.0"
status: "active"
cwe: ["CWE-312"]
applicable_languages: ["kotlin", "java"]
applicable_frameworks: ["spring-boot", "jpa", "hibernate"]
argument-hint: "[entity-file-or-credentials-package-path]"
allowed-tools: Read, Grep, Glob, Bash(ls *)
reviewer_lane: "secrets-crypto-reviewer"
provenance: "generic"
---

# TOTP Secret Encryption

## What This Checks

This skill detects JPA entity fields that store MFA secrets, bank credentials,
or external API keys as plaintext `String` columns without a JPA
`@Convert(converter = ...)` annotation that applies `EncryptionDecryptionService`.
The `EncryptionDecryptionService` (AES-256 via `Encryptors.stronger()`) exists
in the codebase and is used for some credential types, but not uniformly applied
across all entities. `TotpCredential.secret` is the highest-risk gap: a database
read exposes the TOTP shared secret for every user's MFA authenticator, allowing
silent MFA bypass for the entire user base.

## Background

Plaintext storage of TOTP secrets is a commonly long-deferred issue
with status `Dependent`, blocked by another team or work item.
The field
remains unencrypted. The `EncryptionDecryptionService` is confirmed present and
used for `BankAccountCredential` (some fields), but the pattern has not been
applied to `TotpCredential`. The same gap may exist for `ApiKeyCredential` and
any other credential entity added since the service was introduced.

## Detection Pattern

### Source

Database read access - from a SQL injection, a compromised analytics/read
replica role, a database backup, or a direct DB dump.

### Sink

`totp_credentials.secret` column containing plaintext TOTP shared secrets;
similar columns on other credential entities.

### Code Patterns to Search For

```bash
# 1. Find all @Entity classes in credential / auth / secrets packages
grep -rn '@Entity' src/main/kotlin/com/example/backend/auth/ \
  src/main/kotlin/com/example/backend/secrets/ \
  src/main/kotlin/com/example/backend/credentials/ \
  --include='*.kt' -l

# 2. For each entity file found, check for plaintext String fields with NO @Convert
grep -n 'var secret\|var token\|var key\|var credential\|var password' <entity-file>
# Then check if those fields have @Convert immediately above them:
grep -B 1 'var secret\|var token\|var apiKey' <entity-file> | grep -c '@Convert'
# If count < field count → missing encryption.

# 3. Directly check TotpCredential.kt
grep -n '@Convert\|var secret\|@Column' \
  src/main/kotlin/com/example/backend/auth/models/TotpCredential.kt

# 4. Find all usages of EncryptionDecryptionService to understand which entities
#    already have encryption applied
grep -rn 'EncryptionDecryptionService\|@Convert' \
  src/main/kotlin/com/example/backend/ --include='*.kt' -l

# 5. Cross-check: entities with "Credential" in name that DON'T use @Convert
grep -rn 'class.*Credential\|class.*ApiKey\|class.*Secret' \
  src/main/kotlin/com/example/backend/ --include='*.kt' \
  | grep -v 'Service\|Repository\|Controller\|Test'
```

### Example - Vulnerable Code (illustrative)

```kotlin
// VULNERABLE: TOTP secret stored as plaintext VARCHAR
@Entity
@Table(name = "totp_credentials")
class TotpCredential {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    var id: Long = 0

    @Column(name = "user_id")
    var userId: Long = 0

    // NO @Convert - written to DB as plaintext
    lateinit var secret: String           // TOTP shared secret in plaintext

    @Column(name = "created_at")
    var createdAt: LocalDateTime = LocalDateTime.now()
}
```

### Example - Fixed Code

```kotlin
// FIXED: Apply @Convert with the existing EncryptionDecryptionService converter
@Entity
@Table(name = "totp_credentials")
class TotpCredential {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    var id: Long = 0

    @Column(name = "user_id")
    var userId: Long = 0

    // Encrypted at rest using AES-256 via EncryptionDecryptionService
    @Convert(converter = CredentialEncryptionConverter::class)
    lateinit var secret: String

    @Column(name = "created_at")
    var createdAt: LocalDateTime = LocalDateTime.now()
}

// CredentialEncryptionConverter.kt (implement AttributeConverter)
//
// Storage shape note: EncryptionDecryptionService.encrypt() returns an
// EncryptedValueSaltPair (ciphertext + per-record salt). The converter must
// serialize BOTH on the way to the column and parse them back on the way
// out. The simplest stable encoding is "<base64(salt)>:<base64(ciphertext)>".
// Add a Flyway migration to widen the existing column to fit the encoded
// length and convert any legacy plaintext values during deploy.
@Converter
class CredentialEncryptionConverter(
    private val encryptionService: EncryptionDecryptionService
) : AttributeConverter<String, String> {
    override fun convertToDatabaseColumn(attribute: String): String {
        val pair = encryptionService.encrypt(attribute)
        return "${Base64.getEncoder().encodeToString(pair.salt)}" +
            ":${Base64.getEncoder().encodeToString(pair.ciphertext)}"
    }

    override fun convertToEntityAttribute(dbData: String): String {
        val (saltB64, cipherB64) = dbData.split(":", limit = 2)
        val salt = Base64.getDecoder().decode(saltB64)
        val ciphertext = Base64.getDecoder().decode(cipherB64)
        return encryptionService.decrypt(EncryptedValueSaltPair(ciphertext, salt))
    }
}
```

## Heuristics

- **Credential naming convention:** Any `@Entity` class whose name contains
  `Credential`, `Secret`, `ApiKey`, `Token`, or `Password` is in scope for
  this check. Every `String` field that holds a secret value (not a display
  label or reference ID) must have `@Convert`.
- **EncryptionDecryptionService null key check:** Also verify
  `EncryptionDecryptionService` has a `@PostConstruct` guard that throws if
  `DB_CREDENTIALS_ENCRYPTION_KEY` is null/empty/`"null"` at startup (see Encrypting with a known-null key is nearly as bad as no encryption.

## False Positive Guidance

- **Hashed values:** Fields storing bcrypt/argon2 password hashes are not
  a finding here - hashes are already non-reversible and do not require
  symmetric encryption. Look for `encode(` or `BCrypt` usage to confirm.
- **Reference IDs / non-secret strings:** Fields named `secret` that store
  public identifiers (e.g., Oauth `client_secret` that is intentionally
  public) are not in scope. Confirm the field holds a value whose exposure
  would enable impersonation or auth bypass.
- **Already encrypted entities:** If `@Convert(converter = ...)` or
  `@Column(columnDefinition = "encrypted")` is already present, it is not
  a finding. Verify the converter class actually delegates to
  `EncryptionDecryptionService`.

## Remediation Template

1. Implement a `@Converter`-annotated `AttributeConverter<String, String>`
   that delegates to `EncryptionDecryptionService.encrypt()` /
   `EncryptionDecryptionService.decrypt()`.
2. Apply `@Convert(converter = CredentialEncryptionConverter::class)` to
   every plaintext secret field on credential entities.
3. Write a Flyway migration that re-encrypts existing plaintext rows using
   the same `EncryptionDecryptionService` encryption key.
4. Add `@PostConstruct` validation in `EncryptionDecryptionService` to throw
   if the AES key is null, empty, or the literal string `"null"`.

## References

- CWE-256: Plaintext Storage of a Password
- CWE-522: Insufficiently Protected Credentials
- RFC 6238
