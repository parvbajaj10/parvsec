# Risk scorer

## Input
- `ORG_CONTEXT` (especially compliance.md, data-classification.md, incidents.md)
- Asset inventory (crown jewels, sensitivity levels)
- Attacker profiles (likelihood ratings)
- STRIDE findings (all TH-xx rows)
- Control recommendations (C-xx, with effort and risk delta)

## Output contract
1. Full risk register with DREAD scores, org-context adjustments, and owner assignments
2. Top-10 prioritized summary table
3. Gherkin security test cases for top 5 risks (minimum 2 scenarios each)
4. Risk acceptance records for any risks not being remediated
5. Residual risk register (scores after controls applied)
6. Re-run trigger list specific to this org

---

## DREAD scoring model

DREAD gives engineering teams five independently debatable dimensions, which
makes risk review conversations more productive than a single opaque score.
Score each dimension 1-3. Total range is 5-15.

### Dimension definitions with calibration anchors

**D - Damage potential (1-3)**
What is the worst-case business impact if this vulnerability is exploited?
- 1 (Low): Internal-only data exposed. No customer impact. Fully reversible within hours.
  *Example: internal service emits version info in error responses*
- 2 (Medium): Significant data exposure or service disruption. Customer-visible impact.
  Recoverable but damaging. *Example: bulk export of non-sensitive customer IDs*
- 3 (High): Crown jewel data exfiltrated. Compliance-triggering breach. >4hr service
  outage. Financial fraud enablement. Non-reversible.
  *Example: full dump of `payments.instrument_tokens` table (PCI)*

**R - Reproducibility (1-3)**
How reliably can an attacker trigger this vulnerability?
- 1 (Low): Requires precise timing, specific race conditions, or environmental factors.
  May not work on first or second attempt.
- 2 (Medium): Reliably triggerable with some setup or reconnaissance.
  Works consistently once the precondition is met.
- 3 (High): Trivially reproducible. Automated tools can exploit it at scale.
  Works on first attempt from any position.

**E - Exploitability (1-3)**
What level of skill and resources does the attacker need?
- 1 (Low): Requires expert knowledge, custom tooling, or physical access.
  Limits realistic attacker population.
- 2 (Medium): Requires moderate skill and targeted effort. Skilled attacker
  can construct the exploit without existing tooling.
- 3 (High): Script kiddie level. Public exploit available, automated scanner
  detects it, or no skill required (credential stuffing, SQLi via parameter).

**A - Affected users (1-3)**
What is the blast radius if exploited?
- 1 (Low): Affects only internal systems or a single user's data. No customer impact.
- 2 (Medium): Affects a subset of customers, a specific product feature, or
  a bounded set of records.
- 3 (High): Affects all customers, core business operations, or all data of a
  given type.

**D - Discoverability (1-3)**
How likely is an attacker to find this vulnerability?
- 1 (Low): Requires insider knowledge, source code access, or extensive
  manual testing to discover.
- 2 (Medium): Discoverable through targeted reconnaissance or source review.
  Not immediately obvious from the public surface.
- 3 (High): Obvious from public API responses, error messages, documentation,
  or common scanning tools. Likely already known to opportunistic actors.

### Org-context adjustment rules

Apply these after computing the base DREAD score. Document each adjustment.

| Condition | Adjustment | Evidence required |
|---|---|---|
| Affected asset is a crown jewel | +2 | Asset ID shows `Crown jewel: yes` |
| Compliance-triggering breach would result | +1 | Named in compliance.md |
| Related incident has occurred before | +2 | Named in incidents.md |
| No detection capability for this attack | +1 | Controls.md shows no logging/alerting |
| Existing compensating control reduces impact | -1 | Named control in controls.md |
| Strong full control already in place | -2 | Named control in controls.md |

Maximum adjusted score: 15. Minimum: 5. Document every adjustment.

### Score → tier mapping

| Adjusted score | Tier | SLA |
|---|---|---|
| 13-15 | Critical | Immediate - escalate now, not next sprint |
| 9-12 | High | Current sprint or within 2 weeks |
| 5-8 | Medium | Current quarter |
| 1-4 | Low | Annual review; monitor; not sprint-blocking |

---

## Risk register entry format

```
Risk ID:         R-01
Threat(s):       TH-01 [- include title for readability]
Title:           [plain English, one line - no jargon]

DREAD scoring:
  Damage:         [1-3] - [one-sentence rationale citing specific asset + impact]
  Reproducibility:[1-3] - [one-sentence rationale]
  Exploitability: [1-3] - [one-sentence rationale citing attacker profile]
  Affected:       [1-3] - [one-sentence rationale citing user count or data volume]
  Discoverability:[1-3] - [one-sentence rationale]
  Base score:     [sum]

Org adjustments:
  [+2 crown jewel: A-03 is a crown jewel per data-classification.md]
  [-1 compensating control: C-04 rate limiting partially mitigates D=3]
  Adjusted score: [base + adjustments]

Tier:            [Critical | High | Medium | Low]

Recommended controls: C-01, C-04
Residual score after controls:
  [Re-score with controls applied - show which dimensions change and why]
  [e.g., "Exploitability drops from 3→1 after C-01 (parameterized queries).
  Discoverability drops from 3→2 after C-04 (error sanitization).
  New DREAD: D=3 R=2 E=1 A=3 D=2 → adjusted score: 11 → High"]

Owner:           [team or role - specific, not "security team" unless they exist]
Target date:     [realistic date tied to sprint/quarter, not "ASAP"]
Status:          [Open | In progress | Mitigated | Accepted]
```

---

## Top-10 risk summary table

```markdown
| Rank | Risk ID | Title (≤8 words)                    | Base | Adj  | Tier     | Owner            | Controls | Status |
|------|---------|-------------------------------------|------|------|----------|------------------|----------|--------|
| 1    | R-03    | Stripe key in CI env var             | 12   | 15   | Critical | Platform team    | C-02,C-05| Open   |
| 2    | R-01    | No rate limit on /api/auth/login     | 11   | 13   | Critical | App engineers    | C-07     | Open   |
| 3    | R-07    | Privileged Lambda execution role     | 10   | 12   | High     | Platform/SRE     | C-09     | Open   |
...
```

The table should be consumable in 30 seconds by an engineering manager.
Titles must be specific enough that the engineer knows which system is affected.

---

## Gherkin security test cases

Generate for the top 5 risks. Each risk requires minimum 2 scenarios.
Tests should be runnable - a QA or security engineer should be able to
execute them without additional context.

**Scenario types to cover per risk:**
1. Happy path (control blocks attack) - verifies the defensive control works
2. Failure path (control absent) - documents what success looks like for the attacker
3. Edge case - common bypass pattern for this class of vulnerability

**Format:**

```gherkin
# Risk: R-01 - No rate limit on /api/auth/login
# Threat: TH-01 - credential stuffing
# Generated: [date]

Feature: Authentication endpoint brute force protection
  As a security engineer validating the auth service
  I want to confirm rate limiting blocks credential stuffing attacks
  So that T-01 (opportunistic external) cannot enumerate valid credentials

  Background:
    Given the auth service is deployed at https://api.[system].[env]
    And the endpoint POST /api/auth/login accepts JSON with email and password
    And a valid test account exists with email test@example.com

  Scenario: Rate limiting blocks high-volume login attempts from single IP
    Given I have a list of 100 email/password combinations
    When I send POST /api/auth/login requests at a rate of 20 per second
    Then the API should return 429 Too Many Requests after 10 failed attempts
    And the response should include a Retry-After header
    And subsequent requests from the same IP should be blocked for at least 60 seconds
    And a security alert should be generated in the monitoring system

  Scenario: Valid credentials succeed before rate limit is reached
    Given I have the correct credentials for test@example.com
    When I send POST /api/auth/login with valid credentials as the 3rd attempt
    Then the API should return 200 OK with a valid session token
    And the request should not be rate-limited

  Scenario: Rate limit resets after the lockout window
    Given I have triggered the rate limit by sending 10 failed attempts
    And 65 seconds have elapsed since the last failed attempt
    When I send POST /api/auth/login with valid credentials
    Then the API should return 200 OK
    And the rate limit counter should have reset

  Scenario: Rate limit absent - attack succeeds (failure path)
    Given rate limiting middleware is disabled on the auth endpoint
    When I send 1000 POST /api/auth/login requests using a credential list
    Then valid credentials should be identified within the list
    And no 429 responses should be returned
    And no security alert should be generated
    [Note: This scenario documents the current vulnerable state. When C-07
    is implemented, this test should fail - that failure confirms the control works.]
```

**Important rules for Gherkin generation:**
- Background block must include the actual URL pattern from the repo scan
- "When" steps must use the exact HTTP method, path, and parameter names
  found in the codebase - not generic descriptions
- "Then" assertions must be testable - specific status codes, response headers,
  log entries, or monitoring alerts
- Include the failure-path scenario for every risk - this is what makes the
  test valuable for regression. When the control is implemented, the failure-path
  test should fail (confirming the attack no longer works)
- Tag each feature with `@security` and `@risk-id:[R-xx]` for CI/CD filtering

---

## Risk acceptance records

For any risk the team explicitly decides not to remediate within the target window:

```
Risk acceptance record
─────────────────────
Risk ID:              R-07
Title:                [risk title]
Accepted by:          [name and role - not just "management"]
Date:                 [YYYY-MM-DD]
Rationale:            [specific business reason - not "low priority"]
                      [e.g., "Lambda execution role migration requires
                      multi-team coordination. Scheduled for Q3 platform
                      migration project, ticket ENG-4821."]
Compensating control: [what reduces risk in the interim - must be named]
Review date:          [specific date - must be within 6 months]
Approval chain:       [CISO / VP Eng / CTO - whoever owns the risk]
```

"We didn't get to it" is not an acceptance. An acceptance requires:
a named owner, a specific rationale, a named compensating control, and a
mandatory review date. Unreviewed acceptances become violations.

---

## Residual risk register

After the full remediation plan is defined, produce a second table showing
scores after all recommended controls are implemented. This is the target
security posture, not the current posture.

```
| Risk ID | Current tier | Residual tier | Controls required | Delta |
|---------|-------------|---------------|-------------------|-------|
| R-01    | Critical    | Medium        | C-07              | -4 pts|
| R-03    | Critical    | Low           | C-02, C-05        | -8 pts|
```

This table is used by the CISO and engineering management to evaluate whether
the remediation plan is sufficient. If the residual tier is still Critical or
High after all controls are applied, a compensating control or scope change
is required.

---

## Re-run triggers

List specific events that must trigger a re-run of this threat model.
Generic time-based triggers ("every 6 months") are fallbacks, not primary triggers.

**Always applicable - these must appear regardless of org:**
- New external-facing endpoint or authentication method shipped
- New third-party integration added (new entry in arch.md)
- Security incident, however minor - even a near-miss
- Dependency CVE rated Critical or High in a production dependency
- New engineer with production access during first 30 days (insider risk calibration)

**From compliance.md (include applicable ones only):**
- Annual re-run required 60 days before SOC 2 audit window opens
- Any change to PCI DSS cardholder data environment scope
- HIPAA breach event (re-run on full environment within 30 days of incident closure)
- the applicable regulatory framework annual security assessment cycle

**From incidents.md (include if applicable):**
- If any past incident was caused by a specific threat class, re-run any time
  that class of change is made (e.g., past SQLi incident → re-run on any ORM
  or query layer change)

**From arch.md (include applicable ones):**
- Cloud provider or region change
- Significant architecture change (monolith split, new data tier, new message bus)
- Acquisition or merger (new system integration)
- Key engineer departure who held production access or security knowledge

**Time-based fallback (only if no event triggers have fired):**
- Re-run at least every 12 months regardless of changes

At the end of each re-run, compare the new risk register to the previous one.
Regressions (a risk score increasing between runs without a new finding) should
be flagged and investigated - it may indicate a previously recorded control was
removed or disabled.
