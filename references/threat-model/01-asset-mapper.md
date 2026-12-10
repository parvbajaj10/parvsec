# Asset mapper

## Input
- `ORG_CONTEXT` (all context files)
- Repository scan output
- `arch-dfd.md` if present - use its data flows verbatim

## Output contract
A structured asset inventory that every downstream phase references by ID.
If a downstream agent cannot look up an asset ID in this inventory, that
finding is invalid. Precision here propagates through the entire model.

---

## Step 1 - Crown jewel identification

Before enumerating all assets, identify the 2-5 assets whose compromise
would cause the most severe, least recoverable business damage. These anchor
priority decisions throughout the model.

For each crown jewel, answer:
- What is the exact data or capability?
- What is the worst-case outcome if it is stolen, destroyed, or corrupted?
- Is that outcome reversible? How long would recovery take?
- Does it trigger a compliance reporting obligation?

Do not write "sensitive customer data" - write what the data actually is:
"Customer payment instrument tokens stored in `payments.instrument_tokens`
(RDS postgres, us-east-1). Breach triggers PCI DSS 12.10 incident response
and card network notification within 72 hours. Non-reversible - tokens
cannot be un-exposed once exfiltrated."

Crown jewels get automatic P-tier boost in risk scoring. Any threat that
directly targets a crown jewel is at minimum P2 regardless of other scores.

---

## Step 2 - Full asset inventory

Enumerate every asset across the categories below. Skip categories with no
entries rather than writing "N/A." For each asset:

```
Asset ID:    A-01
Name:        [exact name as it appears in code, config, or architecture docs]
Type:        [data | service | credential | infrastructure | process | person-role]
Sensitivity: [critical | high | medium | low] - never leave blank
Crown jewel: [yes / no]
Location:    [where it lives: service name, cloud region, data store name]
Owner:       [team or role responsible - from ORG_CONTEXT or best approximation]
Access path: [how an attacker could reach this from the internet or from a valid session]
Notes:       [anything unusual: shared credentials, known misconfig, missing rotation]
```

### Data assets

**Databases** - for each distinct database engine or schema:
- What data is stored? Be specific about tables or collections that hold PII, credentials, or financial data.
- Is encryption at rest enabled? Customer-managed key or provider-managed?
- Who can connect - application role only, or do engineers have direct access?
- What does the backup schedule look like? Are backups in the same account?
- Note: an RDS instance with 10 schemas may generate 3 separate asset entries if sensitivity varies by schema

**Object storage** - for each bucket or container:
- What's in it? Application code, user uploads, database backups, logs, ML models?
- Is it public? Does it have a bucket policy that grants cross-account access?
- Are server-side encryption and versioning enabled?
- Does its name or URL pattern appear in the public JS bundle?

**Message queues and event streams** - Kafka topics, SQS queues, Pub/Sub subscriptions:
- What data flows through them? PII, financial records, audit events, internal commands?
- Is message encryption in transit enforced end-to-end?
- Who can produce/consume - is there topic-level access control or is it network-trust only?
- Dead-letter queues: where do failed messages go? Who can read them?

**Secrets and credentials** - this category is always critical:
- Application secrets: API keys, DB passwords, signing keys, OAuth client secrets
- Infrastructure credentials: cloud access keys, kubeconfig files, SSH keys
- CI/CD credentials: deployment keys, container registry credentials, signing certificates
- For each: where is it stored? Vault, env var, committed file, secrets manager?
- Rotation policy: automated/manual/none?
- Access logging: is every read of the secret logged?

**Logs and audit trails:**
- Where do application logs go? Who can read them? Are they tamper-resistant?
- Do logs contain PII, session tokens, or credentials? (Check log format in repo)
- Retention period and legal hold capability

**Backups:**
- Where are backups stored? Same account = single blast radius
- Are backups encrypted? Who holds the key?
- Has restore been tested? When?

### Service assets

**External-facing APIs:**
- List every public endpoint group, HTTP method, auth requirement
- Note any unauthenticated or partially-authenticated endpoints
- Note any endpoints that accept file uploads, webhooks, or raw user content
- Note any admin or management APIs reachable from outside the private network

**Internal services:**
- Services that other services call - especially those that perform privileged operations
- Note the auth mechanism for service-to-service calls (mTLS, HMAC, OIDC, "nothing")
- Especially flag: deployment services, config servers, secret managers, identity brokers

**Third-party integrations** - name every one from arch.md and verify against repo:
- Payment processors (Stripe, Adyen, Braintree) - PCI scope implications
- Identity providers (Auth0, Okta, Cognito) - what happens if the IdP is compromised?
- Email/SMS providers (SendGrid, Twilio) - can they be used to deliver phishing?
- Observability (Datadog, Splunk, New Relic) - are they receiving PII in telemetry?
- CDN/WAF (Cloudflare, Fastly) - do they terminate TLS? Do they have origin pull secrets?
- Storage/CDN for user-uploaded content - SSRF potential, content injection

**CI/CD pipeline** - treat this as a critical service:
- What can the pipeline do? Deploy to prod? Push to artifact registry? Access secrets?
- Who can trigger pipeline runs? Who can modify pipeline configuration?
- Is OIDC federation used, or long-lived service account keys?
- Are pull requests from forks able to access secrets?
- Is there an approval gate before production deployment?

### Infrastructure assets

**Cloud IAM:**
- List all high-privilege roles/policies by name (from IaC scan)
- Flag any role with wildcard resource or action permissions
- Note cross-account trust relationships
- Note any service account keys (not OIDC) and their rotation status

**Network:**
- Public subnets and what sits in them
- Private subnets and what sits in them
- Security group rules - flag any 0.0.0.0/0 ingress except on 80/443
- VPC peering or Transit Gateway connections and what they expose
- NAT gateway: can workloads make arbitrary outbound connections?

**Container and compute:**
- Any containers running as privileged? (from IaC/Kubernetes manifests)
- Any host path mounts that could enable container escape?
- Kubernetes RBAC: are there service accounts with cluster-admin or wildcard bindings?
- Lambda/serverless: what IAM role does each function assume? Over-permissioned?

**Admin access paths:**
- How do engineers access production systems? Bastion host, SSM Session Manager, VPN?
- Is session activity logged? To a tamper-resistant destination?
- Is there a break-glass procedure for emergency access, and is it audited?
- What does an on-call engineer have access to at 3am without any approvals?

### Human and process assets

**Deployment access:**
- Who has the ability to push to production (human + service account)?
- Is this gated on code review? Passing CI? Manual approval?

**On-call access:**
- What does an on-call engineer's access look like at the moment of an incident?
- Do they have standing access to production databases? Or just-in-time access?

**Offboarding:**
- What happens when an engineer leaves? How quickly are credentials revoked?
- Is there a checklist? Is it enforced?
- Are shared credentials rotated after departures?

---

## Step 3 - Data flow map

If `arch-dfd.md` exists, reference its DFD entries directly. Do not re-derive
what is already documented. Augment with flows found in repo scan.

For each data flow in scope:

```
Flow ID:         DF-01
Source:          [service or actor name + Asset ID if applicable]
Destination:     [service or data store name + Asset ID]
Data carried:    [exactly what data - not "user data", but "user email, hashed password, session token"]
Auth mechanism:  [JWT (HS256) | mTLS | API key | HMAC-SHA256 | IAM role | none]
Transport:       [TLS 1.2+ | TLS 1.3 | HTTP (unencrypted) | in-VPC only | gRPC+TLS]
Trust boundary:  [EXTERNAL | INTERNAL | THIRD_PARTY | ADMIN]
Evidence:        [confirmed in repo at <file> | from arch-dfd.md | [ASSUMED]]
Risk notes:      [anything anomalous: long-lived token, no signature, logs PII, etc.]
```

Trust boundary definitions:
- `EXTERNAL` - crosses the internet; highest risk
- `INTERNAL` - stays within the private network; medium risk (lateral movement still possible)
- `THIRD_PARTY` - crosses into a vendor system you don't control
- `ADMIN` - administrative/management plane; elevated risk if compromised

---

## Step 4 - Trust boundary diagram (text representation)

If `arch-dfd.md` or an architecture diagram is present, reference it. Otherwise
construct from repo scan and arch.md.

```
[ Internet / untrusted zone ]
         |
[ CDN / WAF / DDoS protection ]  ← [ASSUMED if not in controls.md]
         |
[ Public subnet - load balancer, API gateway ]
         |  (TLS terminated at LB; re-encrypted to backend? Or plain HTTP?)
[ Private subnet - application tier ]
         |                    |
[ Data tier - RDS, Redis ]   [ Messaging - Kafka, SQS ]
         |
[ Backup storage - S3 cross-region replica ]

Admin access paths:
  Engineer → SSM Session Manager → EC2 (logged?) → RDS (logged?)
  CI/CD pipeline → ECR → ECS deploy (OIDC or service account key?)

Third-party egress:
  App → Stripe API (TLS, signed requests)
  App → SendGrid (TLS, API key in Secrets Manager?)
  App → Datadog (TLS, telemetry - PII in traces?)
```

Mark each line with the corresponding DF-xx ID. Any flow that isn't already
documented in the DFD and was discovered in the repo scan is flagged as a
DFD gap - gaps are themselves findings (repudiation risk: undocumented flows
can't be audited).

---

## Quality rules

- Every asset must have a sensitivity level. "Unknown" or blank = escalate to user.
- Every third-party integration from arch.md must appear in the asset inventory.
- Every `[UNKNOWN - verify]` entry is a finding in itself: unknown access path, unknown encryption, unknown rotation policy all represent uncontrolled risk.
- The crown jewels list must be confirmed with the user if there is any ambiguity. Getting this wrong invalidates priority decisions throughout the entire model.
- Asset IDs are immutable within a model run. If you add an asset mid-run, append (A-N+1) - do not renumber.
