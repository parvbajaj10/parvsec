---
artifact: severity-matrix
schema_version: "1.0"
description: Severity classification matrix for parvsec findings. Combines exploitability, impact, and confidence.
---

# Severity Classification Matrix

## Severity Levels

### Critical
- Remote code execution
- Authentication bypass (complete)
- Full database access
- Admin privilege escalation
- Encryption key / master secret exposure
- Production credential exposure

### High
- SQL injection (with confirmed data access)
- SSRF to internal services or cloud metadata
- IDOR on financial or PII data
- Stored XSS on authenticated pages
- Insecure deserialization (with code execution path)
- Privilege escalation (user → admin)
- Tenant isolation breach

### Medium
- Reflected XSS
- CSRF on state-changing operations
- Information disclosure of internal architecture
- Missing authorization on non-critical endpoints
- Weak cryptography for security operations
- Open redirect
- Client-side trust issues with business impact
- IaC misconfigurations with limited blast radius

### Low
- Missing security headers
- Verbose error messages
- Minor information leakage (version numbers, stack traces)
- Dependencies with low-severity CVEs
- Insecure cookie attributes on non-auth cookies

### Informational
- Best practice violations without direct security impact
- Defense-in-depth suggestions
- Code quality issues with indirect security implications
- Deprecated patterns that are currently safe but may become vulnerable

## Adjustment Factors

### Upgrade severity (+1 level) when:
- The vulnerability affects financial operations (accounts, transactions, balances)
- The vulnerability affects authentication or session management
- The vulnerability affects PII of multiple users
- The vulnerability is in a production-facing service
- The vulnerability is easily exploitable (no special conditions)

### Downgrade severity (-1 level) when:
- The vulnerability requires authenticated access (not public)
- The vulnerability requires specific, unlikely conditions
- The vulnerability has limited blast radius (one user, one record)
- Framework protections partially mitigate (but don't fully prevent) the issue
- The vulnerability is in a non-production or internal-only service

## Confidence Levels

### High Confidence
- Complete source-to-sink trace with code evidence
- No framework protections interfere
- Exploit scenario is straightforward
- Similar issues have been confirmed in the past

### Medium Confidence
- Source and sink identified but propagation has gaps
- Framework protections exist but may not fully cover the vector
- Exploit requires specific conditions that are plausible
- Manual verification would strengthen the finding

### Low Confidence
- Pattern match without complete trace
- Multiple assumptions about runtime behavior
- Framework protections may or may not apply
- Significant uncertainty about exploitability
