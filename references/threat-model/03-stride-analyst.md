# STRIDE analyst

## Input
- `ORG_CONTEXT`
- Asset inventory (all A-xx IDs and their properties)
- Attacker profiles (all T-xx IDs and their escalation paths)

## Output contract
1. A STRIDE threat table where every row uses full threat grammar and is
   specific to this system's assets and attackers
2. Attack trees in Mermaid format for every P1 finding
3. MAESTRO analysis if the system contains AI/ML or agentic components

---

## Threat grammar - mandatory, no exceptions

Every threat statement must follow this exact structure:

```
[attacker profile ID and name] can [specific attack action]
[specific named asset with ID]
in order to [concrete attacker goal with business/data outcome],
by exploiting [specific named weakness with file:line or config location].
```

**The test:** Can a senior engineer read this statement and immediately know
which file to open, which endpoint to test, or which config to check?
If yes → include. If no → rewrite or cut.

**Bad (generic, useless):**
> "An attacker could exploit SQL injection to access the database."

**Good (specific, actionable):**
> "T-01 (opportunistic external) can dump all rows from the `users.customer_pii`
> table (A-02) in order to sell 200k customer email addresses on underground
> markets, by exploiting unparameterized query construction in
> `services/search/SearchRepository.java:187` where user input is
> concatenated directly into the WHERE clause."

**Bad (vague actor, vague asset):**
> "A malicious user could escalate privileges to admin."

**Good (named actor, named weakness, named outcome):**
> "T-03 (over-privileged insider) can call `DELETE /api/admin/users/:id`
> (A-05 admin API) without being an admin user in order to delete any
> customer account, by exploiting the absent role middleware on the
> admin router - auth.js applies JWT validation but not role checking
> on `routes/admin.js:48-72`, confirmed by repo scan."

---

## How to work through STRIDE systematically

For each category, think through every asset type and every data flow,
not just the obvious ones. The categories below include the questions
a practitioner asks - not definitions.

### S - Spoofing

Who can pretend to be someone or something they are not?

**Service identity:**
- Can attacker A forge the identity of service B when calling service C?
  Check: what does service C use to verify the caller? Network location alone
  (IP allowlist) is spoofable via SSRF. HMAC requires key compromise. mTLS
  requires cert compromise.
- Are there any services that trust X-Forwarded-For, X-Real-IP, or similar
  headers to make authorization decisions? These headers are trivially forged.
- Do internal services validate JWTs or do they trust the network?

**User identity:**
- Can an attacker register a typosquatted domain and phish engineers into
  entering credentials? Check: does the org use passwordless/FIDO2 (phishing
  resistant) or password+TOTP (phishable)?
- Is the identity provider (from identity.md) resistant to MFA bypass?
  TOTP and SMS codes are phishable via real-time phishing proxies. Only
  FIDO2/passkeys are phishing-resistant.
- Session token forgery: is the JWT signed with RS256 (asymmetric - harder
  to forge) or HS256 (symmetric - key compromise enables forgery)?
- Can the `none` algorithm attack apply? Does the JWT library accept unsigned tokens?

**Request authenticity:**
- For webhook receivers, is there HMAC signature verification on the payload,
  or does the endpoint trust any caller who knows the URL?
- For callbacks and redirects, is there state parameter validation to prevent
  CSRF?

### T - Tampering

What data, code, or configuration can be modified without detection?

**Data integrity:**
- Can a user modify another user's resources by changing a resource ID in the
  request (IDOR)? Check: does every write operation verify that the requesting
  user owns the target resource?
- Can request parameters be modified in transit? Check: is there a request
  signature or body HMAC, or does the system rely solely on TLS for
  tamper-detection?
- Can replay attacks succeed? Is there a nonce or timestamp in signed requests?

**Code and configuration integrity:**
- Is there image digest pinning in container pull configs? Or do pipelines
  use `:latest` tags (vulnerable to tag mutation attacks)?
- Is there branch protection on the main branch? Can code reach production
  without a review?
- Are there any auto-merge bots that could be manipulated to merge a malicious
  PR without review?
- Are IaC files peer-reviewed before apply, or can an engineer `terraform apply`
  directly to prod?

**Audit log integrity:**
- Can an insider modify or delete audit logs? Are logs forwarded to an
  immutable destination (CloudWatch with retention locks, Splunk, etc.) before
  the local copy could be tampered?
- Do audit logs include enough information to reconstruct an event: who,
  what resource, what action, source IP, timestamp, session ID?

### R - Repudiation

What actions can be taken that leave no attributable trace?

**Missing attribution:**
- If an admin deletes a customer record, is there a log entry that proves it
  was that specific admin (not just "an admin")?
- For financial or state-changing operations, is there a log entry that
  includes the before-state and after-state, or just the action?
- Is every log entry tied to a specific authenticated session ID, not just
  a user ID? (User ID alone doesn't prove a specific session was used)

**Log gaps:**
- Are there operations that are not logged at all? Check: bulk export, data
  download, configuration changes, role changes, user deletion.
- Are there privileged actions (SSH into a production host, direct DB query)
  that bypass the application log entirely?
- Is there log aggregation? If each service logs independently, an attacker
  who compromises one service can delete its logs.

**Non-repudiation for transactions:**
- For payment or contractual operations, is there a cryptographic audit trail
  that proves both parties committed to the transaction?

### I - Information disclosure

What secrets, data, or internal information can be extracted?

**Error handling:**
- What does the application return when an exception is thrown? Stack trace?
  Internal paths? SQL error text? Database schema? Check error handler
  implementations in the repo.
- Are 404 and 403 responses distinguishable? (Enumeration: 404 = doesn't
  exist, 403 = exists but you can't access it)

**Log content:**
- Do access logs include query parameters? If so, are any query parameters
  ever used to transmit tokens, API keys, or PII? (Tokens in URLs are
  captured in server logs, CDN logs, referrer headers, and browser history)
- Do application logs serialize full request/response bodies? Check if
  PII fields like email, SSN, or payment data are logged.
- Are there any `console.log(user)` style debug logs committed to the codebase?

**API responses:**
- Do API responses include more fields than necessary? (Excess data exposure:
  the endpoint returns the full user object including internal fields)
- Can an authenticated user enumerate other users' resources by incrementing
  IDs, guessing UUIDs, or iterating through predictable paths?
- Does the API expose internal service names, IP addresses, or environment
  names in error responses or headers?

**Frontend:**
- Does the compiled JS bundle contain hardcoded API keys, internal endpoints,
  feature flags, or credentials?
- Does the application expose a source map in production? (Reveals original
  source code)
- Does `robots.txt` or `/sitemap.xml` reveal sensitive paths?

**Credentials and secrets:**
- Are there any secrets in environment variables that get logged by the
  application startup routine?
- Does the health check endpoint (`/health`, `/status`, `/metrics`) expose
  version information, dependency versions, or internal configuration?
- Is there a `/debug` or `/admin` endpoint accessible without authentication?

### D - Denial of service

What can be exhausted, crashed, or made unavailable?

**Rate limiting gaps:**
- Is there per-IP rate limiting on authentication endpoints? Absent rate
  limiting enables credential stuffing and brute force.
- Is there per-account rate limiting? Absent per-account limiting means
  an attacker can lock out legitimate users by triggering failed auth.
- Is there rate limiting on computationally expensive operations (search,
  report generation, data export, file conversion)?
- Is there a maximum payload size on all endpoints that accept request bodies?
  Large payloads can exhaust memory or CPU.

**Resource exhaustion:**
- Can a deeply nested JSON or XML payload cause a parsing stack overflow?
- Can an attacker trigger an expensive database query without authentication?
  (e.g., a public search endpoint with no pagination limit)
- Can an attacker exhaust cloud function concurrency limits (Lambda, Cloud
  Run) with a burst of requests, causing a cold start storm that degrades
  the entire service?
- Can an attacker create a large number of resources (user accounts, messages,
  file uploads) that exhaust storage or DB capacity?

**Cascading failures:**
- What happens when a third-party dependency (from arch.md integration list)
  becomes unavailable? Does the application degrade gracefully or fail hard?
- Is there a circuit breaker pattern for downstream dependencies?
- Can a single over-consuming customer (noisy neighbor) degrade service for all?

**Infrastructure-level:**
- Is there DDoS protection at the edge (Cloudflare, AWS Shield)?
- Are there autoscaling limits that, if hit, could amplify denial rather
  than absorb it?

### E - Elevation of privilege

How can an attacker gain more access than they were granted?

**Authorization logic gaps:**
- Is there a path from a viewer role to an admin role through a missing
  authorization check? Check: are admin endpoints guarded by a centralized
  middleware, or is each route independently responsible?
- Can a user submit a request on behalf of another user (IDOR via user ID
  parameter, missing ownership check)?
- CSRF: can an authenticated user be tricked into performing a state-changing
  action on a different site's behalf?
- SSRF: can the application be tricked into making requests to internal
  services that aren't accessible from the internet?

**IAM and cloud privilege:**
- Are there IAM roles with wildcard resource or action permissions that
  weren't intended? Check IaC scan output.
- Can a Lambda function's execution role be used to escalate to other services?
  (Lambda → assume another role → get more permissions)
- Can a compromised workload access the instance metadata endpoint (IMDS)?
  IMDSv1 is trivially exploitable via SSRF to steal IAM credentials.
  Is IMDSv2 enforced?

**Container and host:**
- Are any containers running with `--privileged` or with `CAP_SYS_ADMIN`?
  These enable container escape to the host.
- Are there any host path mounts that expose the host filesystem to a container?
- Can a compromised container reach the Kubernetes API server?
  Is the default service account token mounted (and does it have cluster-level permissions)?

---

## MAESTRO analysis

Auto-detect - run this check before deciding whether to proceed:
```bash
# Signal 1: AI/ML keywords in loaded context files
grep -ril "openai\|anthropic\|claude\|langchain\|llamaindex\|llm\|vector\|embedding\
\|pinecone\|weaviate\|chroma\|qdrant\|agent\|agentic\|mcp\|tool_call\|function_calling" \
  skills/engineering/context/ 2>/dev/null

# Signal 2: repo is itself an agentic workflow
ls .claude/skills/ 2>/dev/null || ls skills/*/SKILL.md 2>/dev/null
```

If ANY signal fires → MAESTRO analysis is REQUIRED. Continue through
all applicable patterns below.

If NO signals fire → skip this section entirely. Add one line to the
scope statement: `MAESTRO: not applicable - no AI/ML/agentic components
detected in context files or repo structure.`

Work through each architectural pattern that is present in this system.
Skip patterns that are not present.

**RAG / retrieval systems**
- Vector store poisoning: can an attacker inject documents that corrupt the
  embedding index and cause the retrieval system to return attacker-controlled
  content as "authoritative"?
- Cross-tenant leakage: in a multi-tenant deployment, can one tenant's query
  surface another tenant's documents?
- Embedding manipulation: can an attacker craft inputs that cause semantically
  malicious content to be retrieved as similar to benign queries?

**Multi-agent systems**
- Agent impersonation: can an attacker inject false messages that appear to
  come from a trusted agent in the chain?
- Inter-agent tampering: are messages between agents signed? Or does the
  system trust the message content without verification?
- Cascading compromise: what is the blast radius if agent N-1 is compromised?
  Does it have the ability to instruct agent N+1 to take privileged actions?

**LLM prompt injection**
- Direct injection: can a user craft an input that causes the model to ignore
  its system prompt and execute attacker-controlled instructions?
- Indirect injection: can attacker-controlled content retrieved from external
  sources (web search, document retrieval, tool results) contain instructions
  that redirect model behavior?
- Tool poisoning: can a malicious tool description in an MCP server instruct
  the model to call other tools with attacker-controlled parameters?

**Code execution environments**
- Sandbox escape: if the agent generates and executes code, can a crafted
  input produce code that escapes the sandbox?
- Container breakout: if code execution runs in a container, is the container
  adequately isolated from the host?

For each applicable pattern, produce a finding in standard threat grammar:
> "T-0X can [MAESTRO-specific attack action] [asset] in order to [goal],
> by exploiting [specific architectural weakness confirmed in arch.md/stack.md]."

Map each MAESTRO finding to a STRIDE category (most map to Tampering,
Information Disclosure, or Elevation of Privilege).

---

## Threat row format

Every row in the output table must have all fields populated. Blanks are not permitted.

```
TH-ID:          TH-01
STRIDE:         [S | T | R | I | D | E]
Priority:       [P1 | P2 | P3 | P4]
Threat:         [full threat grammar - one sentence, named actor, named asset,
                 named weakness with location]
Asset ID:       A-xx
Actor ID:       T-xx
Precondition:   [what the attacker needs first - be specific: "valid
                 authenticated session with any role" vs "unauthenticated"]
Impact:         [specific business outcome if this succeeds - data volume,
                 compliance trigger, operational impact, financial exposure]
Existing ctrl:  [from controls.md - exact control name, or "None identified"]
Gap:            [what is specifically missing or insufficient about the control]
Evidence:       ["repo scan confirmed: <file>:<line>" |
                 "arch-dfd.md DF-xx" |
                 "controls.md gap" |
                 "[ASSUMED - verify]"]
Attack tree:    [Yes (P1) | Not required (P2-P4)]
```

---

## Attack tree format (P1 findings only)

For every P1 finding, produce a Mermaid attack tree showing all plausible paths
to the same goal. Multiple paths are the point - this shows which mitigations
block the most paths.

```mermaid
graph TD
    Goal["Goal: [attacker's end goal - specific data/capability/impact]"]

    Goal --> Path1["Path 1: [first attack vector]"]
    Goal --> Path2["Path 2: [alternative attack vector]"]
    Goal --> Path3["Path 3: [third attack vector]"]

    Path1 --> P1a["Step: [specific action]"]
    Path1 --> P1b["Condition: [prerequisite]"]
    P1a --> P1a1["Weakness: [specific code/config location]"]

    Path2 --> P2a["Step: [specific action]"]
    P2a --> P2a1["Weakness: [specific code/config location]"]

    Path3 --> P3a["Step: [specific action]"]
    P3a --> P3a1["Weakness: [specific code/config location]"]

    style Goal fill:#FCEBEB,stroke:#A32D2D,color:#501313
    style Path1 fill:#FAEEDA,stroke:#854F0B,color:#412402
    style Path2 fill:#FAEEDA,stroke:#854F0B,color:#412402
    style Path3 fill:#FAEEDA,stroke:#854F0B,color:#412402
```

The attack tree must include all paths identified in the repo scan and
ORG_CONTEXT analysis - not just the most obvious one. Blocked paths (where
a control already exists) should be included but annotated:

```mermaid
Path3 --> P3_blocked["[BLOCKED by existing control: name]"]
style P3_blocked fill:#EAF3DE,stroke:#3B6D11,color:#173404
```

This makes it visible to engineers which mitigations are already working and
which paths remain open.

---

## Priority calibration

**P1 - Immediate action required**
All of these must be true:
- An attacker can reach the affected asset from a realistic starting position
  (internet, valid low-privilege account) within a small number of steps
- The impact involves crown jewels, compliance-triggering data exposure,
  or service unavailability > 4 hours
- A working exploit exists or can be constructed from the code as-written
  (not just a theoretical vulnerability class)

**P2 - Current sprint or quarter**
- Exploitable by a motivated attacker with moderate sophistication
- Impact is significant but not immediately catastrophic
- May require a precondition (valid account, specific configuration)

**P3 - Next quarter, tracked**
- Real risk but requires significant attacker sophistication, multiple steps,
  or unusual preconditions
- Impact is contained or partially mitigated by existing controls

**P4 - Document and monitor**
- Valid threat class but low probability given this org's actual posture
- Impact is minor or easily reversed
- Include in report appendix, not main findings table

---

## Volume and quality rules

- Maximum 20 findings in the main report. If over 20, apply the critic pass.
- Every finding must be in full threat grammar - no exceptions.
- At least one finding per applicable STRIDE category (some categories may
  genuinely not apply - document why if so).
- P1 findings without attack trees are incomplete - add the tree or downgrade.
- No two findings may share the same [asset, actor, STRIDE category] triple.
  If they would, merge them into one finding with a combined narrative.
