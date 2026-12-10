# Control advisor

## Input
- `ORG_CONTEXT` (especially controls.md, stack.md, compliance.md)
- Asset inventory
- STRIDE findings (particularly the "Gap" field of each finding)

## Output contract
Stack-specific, actionable control recommendations for every identified gap.
Recommendations that don't name the actual tool, service, or configuration
file in this org's stack are not acceptable. "Enable encryption" is useless.
"Enable SSE-KMS on the `user-uploads` S3 bucket in `terraform/s3.tf` with a
CMK rather than the current AWS-managed key" is a recommendation.

---

## Grounding rules - run before writing any recommendation

**Check controls.md first.** Do not recommend controls that are already checked.
Build on what exists. If WAF is already deployed, the recommendation is "tune
WAF rules for the specific endpoints identified in TH-03" not "deploy a WAF."

**Check stack.md for the exact tooling.** Every recommendation must reference
the tools and services this org actually uses. The recommendation for secrets
management is different if the org uses AWS Secrets Manager vs HashiCorp Vault
vs Azure Key Vault vs "nothing." Name the exact service. If unknown, say so
and ask.

**Check compliance.md for mandatory controls.** Some controls are not optional -
they are contractually or legally required. Flag these explicitly:
`[PCI DSS 3.4 - REQUIRED]`, `[HIPAA §164.312(a)(1) - REQUIRED]`,
`[SOC 2 CC6.1 - REQUIRED for Type II]`. A finding whose gap maps to a mandatory
compliance control is automatically elevated to P1 regardless of technical severity.

**Check team context.** A 3-person startup cannot staff a 24/7 SOC. Recommend
managed/automated controls with low operational overhead. A 50-person org with
a dedicated security engineer can handle more operational complexity. Pull team
size and structure from arch.md if available.

---

## Control recommendation format

```
Control ID:      C-01
Addresses:       [TH-01, TH-03] - threat IDs this control mitigates
Title:           [one line, specific - names the tool and the action]
Type:            [preventive | detective | corrective | compensating]
Priority:        [P1 | P2 | P3] - matches the highest-priority threat it addresses
Effort:          [hours | 1-2 days | 1 sprint | 1 quarter]
Owner:           [platform/SRE | app engineers | security team | all engineers | specific role]

Implementation:
  [Tool/service name]:
    [Specific step or config change]
    Example: "AWS Secrets Manager: enable automatic rotation for the
    `prod/stripe-api-key` secret using the provided Lambda rotation function.
    Update `services/payment/config.py:34` to call GetSecretValue at runtime
    rather than reading from process.env."

Compliance mapping: [PCI DSS 3.2 | SOC 2 CC6.1 | HIPAA §164.312(e) | the applicable regulatory framework 12.1 | N/A]
Risk after control: [New DREAD score if this control is implemented - show the delta]
Verification:      [How to confirm the control is working - specific test or check]
Tradeoffs:         [Known drawbacks: operational overhead, latency impact, cost, developer friction]
```

---

## Control categories - work through these against STRIDE findings

### Identity and access controls

**MFA enforcement**
Match to: any S (Spoofing) finding involving credential theft or phishing.

Questions before recommending:
- Which users/roles are currently exempt from MFA? (from identity.md)
- What MFA method is in use - TOTP, SMS, hardware key, FIDO2?
- TOTP and SMS are phishable via real-time proxies. Only FIDO2/passkeys
  are phishing-resistant. If phishing is a realistic threat vector (T-xx
  involves a phishing-capable actor), recommend FIDO2, not TOTP.
- Are there service accounts that use passwords instead of programmatic auth?

Stack-specific examples:
- Okta: enforce MFA at app level with Sign-On policy, not user preference
- Auth0: set MFA enrollment as required in Dashboard → Security → MFA
- AWS IAM: SCP denying all API calls from principals without recent MFA auth
- Google Workspace: enforce hardware key for high-risk users via Admin console

**Session and token management**
Match to: S findings involving session forgery, I findings involving token leakage.

Questions:
- What is the current JWT expiry? Access tokens > 1 hour are long-lived.
- Is there refresh token rotation on use?
- Is there a token revocation mechanism (not just expiry)?
- Are JWTs signed with RS256 (asymmetric - key can be public, signing key is private)
  or HS256 (symmetric - same key validates and creates, any verifier can forge)?

Recommendations must name the specific JWT library in use and which config
parameters to change. Not just "use short-lived tokens."

**Least-privilege IAM**
Match to: E (Elevation of Privilege) findings involving over-permissioned roles.

For each IAM role or policy identified in the IaC scan with wildcard permissions:
- What does this role actually need? Enumerate the exact actions and resources.
- Write the corrected IAM policy with specific actions and resource ARNs.
- Provide the Terraform/CDK resource block or AWS CLI command to apply it.
- Note: least-privilege is the most commonly broken control in cloud-native apps.
  IaC scan almost always surfaces wildcard policies because they're the path
  of least resistance during development.

**Service-to-service authentication**
Match to: S findings involving internal service spoofing.

Options in priority order:
1. mTLS with a service mesh (Istio, Linkerd) - strongest, zero-trust
2. OIDC Workload Identity (GKE Workload Identity, AWS IRSA, Azure Managed Identity)
   - no long-lived keys, cryptographically bound to the workload
3. HMAC-signed request headers - timestamp + body HMAC prevents replay
4. Short-lived JWT with narrow audience claim
5. Network-trust only (IP allowlist, security group) - weakest, SSRF-exploitable

Recommendation must match the org's existing infrastructure. Don't recommend
Istio if the org runs bare EC2 instances.

### Secrets management

**Secret scanning and prevention**
Match to: I findings involving committed credentials.

Immediate actions (hours):
- Enable GitHub Advanced Security / GitLab Secret Detection on all repos
- Install pre-commit hook with gitleaks or detect-secrets for new commits
- If a secret has been committed: rotate it immediately (not optionally - it must
  be treated as compromised regardless of whether the commit is now deleted)

Stack-specific:
- GitHub: Settings → Code security → Secret scanning → Enable push protection
- GitLab: Security & Compliance → Security scanning → Secret Detection
- Pre-commit: `pip install detect-secrets && detect-secrets scan > .secrets.baseline`

Vault migration (1 sprint):
- Identify all secrets currently in environment variables in the deployment config
- Migrate each to the appropriate vault (Secrets Manager, Vault, etc.)
- Update application to read from vault at runtime
- Remove secrets from environment variable definitions
- Verify: no secret material in CloudFormation/Terraform state files

**Secret rotation**
Match to: I findings involving long-lived credentials.

For each credential type, recommend a specific rotation mechanism:
- Database passwords: AWS Secrets Manager rotation with RDS Lambda function
  (AWS-provided, automatic, zero-downtime with dual-user rotation)
- API keys (third-party): rotation procedure document with owner assignment
  and calendar reminder - or programmatic rotation if the provider has an API
- Signing keys (JWT, cookies): key versioning with overlap period to avoid
  invalidating in-flight sessions
- CI/CD credentials: OIDC federation eliminates the need to rotate entirely
  (recommend migration over rotation where feasible)

### Input validation and injection prevention

**SQL / NoSQL injection**
Match to: T findings involving query construction.

Do not recommend "use parameterized queries" generically. Find the specific
files and functions in the repo scan output that use string concatenation or
format strings in query construction. Write the corrected code pattern.

Example for Java/JPA:
```java
// Current (vulnerable) - found at SearchRepository.java:187
String query = "SELECT * FROM users WHERE email = '" + email + "'";

// Corrected
TypedQuery<User> query = em.createQuery(
    "SELECT u FROM User u WHERE u.email = :email", User.class);
query.setParameter("email", email);
```

Include the ORM or library version and confirm it supports parameterized queries
for the specific operation. Some ORMs have footguns (e.g., dynamic `orderBy` in
certain ORMs doesn't support parameterization and requires allowlisting).

**SSRF prevention**
Match to: E findings involving server-side request forgery.

Steps:
1. Identify all endpoints that accept URLs as input parameters
2. Implement allowlist of permitted URL schemes (https only) and hostnames
3. Block requests to private IP ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
   169.254.0.0/16 - the IMDS range)
4. If the application needs to fetch user-provided URLs, proxy through a
   sandboxed service that has no access to internal services
5. Enforce IMDSv2 on all EC2 instances to eliminate the most dangerous SSRF
   escalation path (IMDS token steal → IAM credential theft)

### Network and perimeter

**Rate limiting**
Match to: D findings involving brute force, credential stuffing, or resource exhaustion.

Layers to recommend (in stack-specific terms):
- Edge layer: Cloudflare Rate Limiting rules / AWS WAF rate-based rules
  - applied before traffic reaches origin
- API gateway layer: per-route, per-IP and per-account rate limiting
- Application layer: token bucket or sliding window per authenticated user
  for expensive operations

For authentication endpoints specifically:
- Per-IP: 10 failed attempts / 10 minutes → temporary block
- Per-account: 5 failed attempts → account lockout with notification + CAPTCHA
- Global: detect and block credential stuffing patterns (distributed source IPs,
  known breached credential pairs)

Name the specific middleware, library, or service and provide the configuration
snippet. "Add rate limiting" with no implementation details is not a recommendation.

**TLS configuration**
Match to: I findings involving unencrypted transport.

Checks to make and correct:
- Minimum TLS version: enforce TLS 1.2+ (disable 1.0 and 1.1 in ALB/NLB listener config)
- Prefer TLS 1.3: it's mandatory for newer compliance frameworks and has improved
  forward secrecy guarantees
- HSTS header: `Strict-Transport-Security: max-age=31536000; includeSubDomains`
  on all responses
- Certificate management: is automatic renewal in place? ACM, Let's Encrypt + certbot,
  cert-manager for Kubernetes
- In-cluster traffic: is service-to-service within the cluster encrypted?
  (Many orgs terminate TLS at the ingress and use plain HTTP internally - INTERNAL
  flows can still be tampered if the attacker gains cluster access)

### Logging and detection

**Centralized tamper-resistant logging**
Match to: R findings involving missing audit trails.

Requirements for each event log:
- Who: authenticated identity (user ID + session ID, not just IP)
- What: action type, resource affected, before-state (for mutations)
- When: UTC timestamp from a synchronized time source
- Where: source IP, user agent
- Result: success or failure, error code if failure

Events that must be logged (and often aren't by default):
- All admin operations (user management, role changes, config changes)
- All authentication events (success, failure, MFA, password change)
- All authorization failures (attempt to access a resource without permission)
- All data exports or bulk data downloads
- All secret access operations (vault reads)
- All privileged console operations (direct DB query, SSH session)

Tamper-resistance patterns:
- Write logs to a separate, append-only account/bucket with no delete permission
  for the application's IAM role
- Enable CloudTrail with log file integrity validation
- If on AWS: CloudTrail → CloudWatch → S3 with Object Lock (WORM)

**Alert thresholds**
After establishing logging, recommend specific detection rules:
- Authentication: > 10 failures from one IP in 5 minutes → alert
- Privilege: admin role assumption outside business hours → alert
- Data exfiltration: data transfer volume > 2× daily average in one session → alert
- Secrets: vault read from a new IP or outside business hours → alert
- IAM: new permission grant or role creation → alert

---

## Compensating controls

When a full remediation is not immediately feasible (cost, complexity, architecture
migration required), always offer a compensating control explicitly labeled:

```
[COMPENSATING - interim until C-01 is implemented]:
  While OIDC federation migration is being planned, rotate the existing service
  account key monthly and enable API key usage logging in GCP to detect anomalous
  usage. Set a calendar reminder for the migration with a hard deadline of
  [next quarter]. Owner: [platform team].
```

Never leave a gap unaddressed - if the full control is not feasible, the
compensating control is the required next step.

---

## Gap summary table

After all individual recommendations, produce a summary for planning purposes:

```
| Control area         | Open gaps | Highest severity | Quick wins (≤1 day)           |
|----------------------|-----------|-----------------|-------------------------------|
| Secrets management   | 3         | P1              | Enable GitHub secret scanning  |
| IAM / least-priv     | 4         | P1              | Scope CI/CD role to ECR push   |
| Input validation     | 2         | P2              | Parameterize 3 identified queries|
| Logging / detection  | 3         | P2              | Enable CloudTrail log validation|
| Rate limiting        | 2         | P1              | Add WAF rate rule on /api/auth  |
```
