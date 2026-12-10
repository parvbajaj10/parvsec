---
name: tls-hostname-verification-audit
description: >-
  Detects TLS hostname verification disabled in production Helm gotmpl overlays
  (skip-hostname-verification: true) and the corresponding NoopHostnameVerifier.INSTANCE
  usages in Kotlin HTTP client code. Specifically targets MyInfo/SingPass
  integrations and any other third-party HTTPS connection whose cert is expected
  to be CA-signed. A frequently-regressing setting, because disabling
  verification is a common "fix" for a self-signed cert in a lower
  environment and then leaks into production. Invoke when reviewing any Helm values file that
  contains ssl or tls config, or any Kotlin file that extends BaseHttpService or
  creates a RestTemplate.
version: "1.0.0"
status: "active"
cwe: ["CWE-297"]
applicable_languages: ["kotlin", "java"]
language_agnostic: true   # authz/business-logic reasoning is not syntax-bound
applicable_frameworks: ["spring-boot"]
applicable_config: ["helm", "gotmpl"]
argument-hint: "[helm-values-dir-or-service-path]"
allowed-tools: Read, Grep, Glob, Bash(ls *)
reviewer_lane: "secrets-crypto-reviewer"
provenance: "generic"
---

# TLS Hostname Verification Audit

## What This Checks

This skill detects two linked patterns that together disable TLS hostname
verification for outbound HTTPS connections in production:

1. `skip-hostname-verification: true` present in a production Helm overlay
   (`values/production/**/*.yaml.gotmpl` or `values/app_env/production*/**/*.yaml.gotmpl`).
2. `NoopHostnameVerifier.INSTANCE` or `TrustSelfSignedStrategy()` present in
   Kotlin HTTP client setup code that is reachable from a production-profile
   code path.

When both are present, the backend accepts any TLS certificate (including
attacker-controlled ones) for the configured service, enabling MITM interception
of sensitive data in transit. For the MyInfo/SingPass integration this means
interception of government-sourced KYC PII (NRIC, address, income, nationality)
for end users. This class of issue is frequently resolved
in February 2025 but did not cover the MyInfo-specific Helm flags, confirming
the pattern has recurred.

## Background

`BaseHttpService.createRestTemplate()` conditionally installs
`NoopHostnameVerifier.INSTANCE` and `TrustSelfSignedStrategy()` when the
property `SKIP_HOSTNAME_VERIFICATION` is `true`. This flag is useful for local
development against self-signed certs or sandbox environments, but it was
propagated into production Helm overlays for the MyInfo v3 and v5 integrations.
The application-level default also sets `skip-hostname-verification: true`,
meaning any integration that does not explicitly override the flag in its
production config inherits the insecure setting.

## Detection Pattern

### Source

Outbound HTTPS request from a Spring service to a third-party API (e.g.,
MyInfo/SingPass token endpoint, person API).

### Sink

`BaseHttpService.createRestTemplate()` installs `NoopHostnameVerifier.INSTANCE`,
accepting any certificate presented by the remote endpoint.

### Code Patterns to Search For

```bash
# 1. skip-hostname-verification in any production Helm overlay
grep -rn 'skip-hostname-verification' \
  values/production/ values/app_env/production*/

# 2. NoopHostnameVerifier usage in Kotlin source
grep -rn 'NoopHostnameVerifier\|TrustSelfSignedStrategy\|NoopHostnameVerifier\.INSTANCE' \
  src/main/kotlin/ --include='*.kt'

# 3. Application defaults - check if base config sets skip to true
grep -n 'skip-hostname-verification' src/main/resources/application.yml

# 4. Find all services that extend BaseHttpService (they inherit the flag)
grep -rn 'BaseHttpService\|extends BaseHttpService\|: BaseHttpService' \
  src/main/kotlin/ --include='*.kt' -l

# 5. Confirm which services override the flag in their config
grep -rn 'myinfo.*ssl\|singpass.*ssl\|ssl.*skip' \
  values/production/ values/app_env/production*/
```

### Example - Vulnerable Helm Config (illustrative)

```yaml
# values/production/backend.yaml.gotmpl  (VULNERABLE)
configYaml:
  backend:
    myinfo:
      v3:
        ssl:
          skip-hostname-verification: true    # disables cert validation in PROD
      v5:
        ssl:
          skip-hostname-verification: true    # same for v5 API
```

### Example - Vulnerable Kotlin Code (from BaseHttpService.kt)

```kotlin
// VULNERABLE: When skipHostnameVerification is true, all cert checks are removed
fun createRestTemplate(skipHostnameVerification: Boolean): RestTemplate {
    return if (skipHostnameVerification) {
        val sslContext = SSLContextBuilder()
            .loadTrustMaterial(TrustSelfSignedStrategy())   // trusts any cert
            .build()
        val connectionFactory = SSLConnectionSocketFactory(
            sslContext,
            NoopHostnameVerifier.INSTANCE                   // no hostname check
        )
        // ...build RestTemplate with this factory
    } else {
        RestTemplate()   // safe default
    }
}
```

### Example - Fixed Helm Config

```yaml
# values/production/backend.yaml.gotmpl  (FIXED)
configYaml:
  backend:
    myinfo:
      v3:
        ssl:
          skip-hostname-verification: false   # enforce hostname validation in PROD
      v5:
        ssl:
          skip-hostname-verification: false
```

## Heuristics

- **Production overlay rule:** Any `values/production/**/*.yaml.gotmpl` or
  `values/app_env/production*/**/*.yaml.gotmpl` file containing
  `skip-hostname-verification: true` is a finding, regardless of the service.
  The only acceptable production value is `false` or the key being absent
  (if the application default is false).
- **Non-production environments:** `skip-hostname-verification: true` in
  `values/uat/`, `values/dev/`, or `values/local/` overlays is expected and
  not a finding.
- **Application.yml default:** If `application.yml` sets
  `skip-hostname-verification: true` as a base default, any production service
  that does not override it inherits the insecure setting. Flag the base default
  as needing explicit production override documentation.

## False Positive Guidance

- **Sandbox/stub integrations:** If a production Helm overlay points
  `skip-hostname-verification: true` at a known sandbox URL (e.g.,
  `api.myinfo.gov.sg/v3/...sandbox`), this is lower risk but still a finding -
  the sandbox cert should be CA-signed or the integration should not be active
  in the production overlay at all.
- **Internal cluster services:** TLS verification bypass for connections to
  internal Kubernetes services (cluster-local DNS names) is not applicable here
  - those connections typically use self-signed certs legitimately. Flag only
  for external/third-party HTTPS targets.

## Remediation Template

```yaml
# In every production Helm overlay:
# 1. Set skip-hostname-verification: false explicitly for each integration.
# 2. Change the application.yml base default to false so any override-omission
#    is safe by default:
backend:
  myinfo:
    v3:
      ssl:
        skip-hostname-verification: false
    v5:
      ssl:
        skip-hostname-verification: false
```

```kotlin
// In BaseHttpService or wherever RestTemplate is built:
// Remove or guard the NoopHostnameVerifier code path so it cannot be
// reached in production profile - add @Profile("!prod") or a startup
// assertion that throws if skipHostnameVerification=true in prod.
```

## References

- CWE-297: Improper Validation of Certificate with Host Mismatch
- RFC 6125
