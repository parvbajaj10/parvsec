---
artifact: cwe-taxonomy
schema_version: "1.0"
description: CWE mapping for your organization's tech stack - maps vulnerability classes to CWEs, applicable languages, and severity defaults.
---

# CWE Taxonomy for the target organization Stack

## Injection

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-78 | OS Command Injection | Python, Node.js | Critical |
| CWE-89 | SQL Injection | Java, Kotlin, Python | High-Critical |
| CWE-90 | LDAP Injection | Java, Kotlin | High |
| CWE-91 | XML Injection | Java, Kotlin | Medium |
| CWE-917 | Expression Language Injection (SpEL/OGNL) | Java, Kotlin | Critical |
| CWE-1336 | Server-Side Template Injection | Python | Critical |
| CWE-94 | Code Injection | Python, Node.js | Critical |

## Broken Authentication

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-287 | Improper Authentication | All | High-Critical |
| CWE-384 | Session Fixation | All | Medium |
| CWE-613 | Insufficient Session Expiration | All | Medium |
| CWE-640 | Weak Password Recovery | All | Medium |
| CWE-287 / CWE-1275 | OAuth / OIDC flow abuse (redirect_uri bypass, missing/replayable state, missing PKCE, implicit flow, code reuse, scope escalation) | All (blackbox web) | High-Critical |
| CWE-347 | SAML / JWT signature not verified (runtime: alg confusion, alg:none, kid injection, XML signature wrapping, comment-truncation, IdP replay) | All (blackbox web) | High-Critical |

## Broken Access Control

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-639 | IDOR / Insecure Direct Object Reference | All | High |
| CWE-285 | Improper Authorization | All | High |
| CWE-862 | Missing Authorization | All | High |
| CWE-863 | Incorrect Authorization | All | High |
| CWE-269 | Improper Privilege Management | All | High |
| CWE-250 | Execution with Unnecessary Privileges | Terraform | Medium |

## Cross-Site Scripting

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-79 | Cross-Site Scripting (XSS) | TypeScript, React | Medium-High |

## Security Misconfiguration

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-284 | Improper Access Control (IaC) | Terraform | Medium-High |
| CWE-1188 | Insecure Default Configuration | All | Medium |
| CWE-614 | Sensitive Cookie Without Secure Flag | All | Low-Medium |
| CWE-1004 | Sensitive Cookie Without HttpOnly | All | Low-Medium |

## Sensitive Data Exposure

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-200 | Information Exposure | All | Medium |
| CWE-311 | Missing Encryption of Sensitive Data | Terraform | Medium-High |
| CWE-312 | Cleartext Storage of Sensitive Information | All | Medium |
| CWE-532 | Insertion of Sensitive Information into Log File | All | Medium |
| CWE-798 | Hardcoded Credentials | All | High-Critical |
| CWE-922 | Insecure Storage of Sensitive Information | TypeScript, React | Medium |

## Cryptographic Failures

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-327 | Use of Broken Cryptographic Algorithm | All | Medium-High |
| CWE-330 | Use of Insufficiently Random Values | All | Medium |
| CWE-320 | Key Management Errors | All | Medium |

## SSRF and Request Forgery

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-918 | Server-Side Request Forgery | Java, Kotlin, Python | High |
| CWE-346 | Origin Validation Error (postMessage) | TypeScript, React | Medium |

## HTTP Protocol and Caching Abuse

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-444 | Inconsistent Interpretation of HTTP Requests (HTTP request smuggling / desync: CL.TE, TE.CL, TE.TE, H2.CL/H2.TE) | All (blackbox web) | High-Critical |
| CWE-524 / CWE-444 | Web cache poisoning (unkeyed input reflected into a cached response) and cache deception (path-confusion caches an authenticated per-user page) | All (blackbox web) | Medium-High |

## Deserialization

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-502 | Deserialization of Untrusted Data | Java, Kotlin, Python | High-Critical |

## File Handling

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-22 | Path Traversal | All | High |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | All | Medium-High |

## Business Logic

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-841 | Improper Enforcement of Behavioral Workflow | All | Medium-High |
| CWE-472 | External Control of Assumed-Immutable Web Parameter | All | Medium |
| CWE-294 | Authentication Bypass by Capture-Replay | All | Medium |
| CWE-799 | Improper Control of Interaction Frequency | All | Medium |
| CWE-602 | Client-Side Enforcement of Server-Side Security | TypeScript, React | Medium |

## Supply Chain

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-1395 | Dependency on Vulnerable Third-Party Component | All | Varies |
| CWE-1357 | Reliance on Insufficiently Trustworthy Component | All | Medium |
| CWE-506 | Embedded Malicious Code | All | Critical |
| CWE-353 | Missing Support for Integrity Check | All | Low-Medium |
| CWE-1357 / CWE-427-adjacent | Dependency confusion / substitution (internal package name resolvable from a public registry, missing scope/registry pinning, higher public version shadows internal) | All (dependency) | High-Critical |

## IaC / Infrastructure

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-778 | Insufficient Logging | Terraform | Low-Medium |
| CWE-1008 | Weak Network Segmentation | Terraform | Medium |
| CWE-912 | Hidden Functionality | All | Medium |

## Mass Assignment

| CWE | Name | Languages | Default Severity |
|:----|:-----|:----------|:-----------------|
| CWE-915 | Improperly Controlled Modification of Dynamically-Determined Object Attributes | Java, Kotlin | Medium |
| CWE-1321 | Prototype Pollution (Improperly Controlled Modification of Object Prototype Attributes) - includes the client-side blackbox variant | JavaScript, TypeScript, React | Medium-High |
| CWE-20 | Improper Input Validation | All | Medium |
