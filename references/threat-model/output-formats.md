# Output formats reference

## threat-model.md - narrative report structure

Use `assets/report-template.md` as the shell. Fill in each section in order.

Mandatory sections:
1. Executive summary (3-5 sentences, non-technical, business risk focus)
2. Scope and assumptions (list every `[ASSUMED]` entry from the run)
3. Asset inventory (A-01 through A-N, sensitivity tier, owner)
4. Threat actor profiles (T-01 through T-N)
5. Threat findings - STRIDE table (see format below)
6. Attack trees for all P1 threats (Mermaid block format)
7. Risk register - top 10 prioritized findings with DREAD scores
8. Control recommendations by priority tier
9. Gherkin test cases for top 5 risks
10. Excluded findings appendix (findings that failed false-positive gates)
11. Re-run triggers

---

## STRIDE table row format

Every row must include all fields. Blank fields are not permitted.

```
| ID    | STRIDE | Priority | Threat statement | Asset | Actor | Precondition | Impact | Existing control | Gap | Evidence |
|-------|--------|----------|-----------------|-------|-------|-------------|--------|-----------------|-----|---------|
| TH-01 | I      | P1       | T-02 can exfiltrate customer emails from A-03 RDS `users` table in order to sell PII, by exploiting the missing authorization check on GET /api/admin/export (routes/admin.js:87) | A-03 | T-02 | Valid authenticated session (any role) | 200k customer emails exposed; GDPR breach notification required | JWT validation on route | No role check - any authenticated user can call /admin/export | Repo scan: no middleware on admin.js:87 |
```

**Threat grammar reminder** (must match for every row):
`[actor] can [action] [asset] in order to [goal], by exploiting [weakness with location]`

---

## threat-model.tc.json - Threat Composer format

AWS Threat Composer JSON schema. Each threat becomes one entry:

```json
{
  "schema_version": "1.0",
  "metadata": {
    "title": "Threat model - [system name]",
    "author": "threat-model skill",
    "created": "[ISO date]"
  },
  "threats": [
    {
      "id": "TH-01",
      "numericId": 1,
      "statement": "[full threat grammar statement]",
      "priority": "High",
      "stride": ["Information Disclosure"],
      "assumptions": ["[ASSUMED: …]"],
      "mitigations": ["C-01: [mitigation title]"],
      "tags": ["[asset-id]", "[actor-id]"],
      "comments": "Evidence: [source]"
    }
  ],
  "mitigations": [
    {
      "id": "C-01",
      "title": "[specific control title]",
      "description": "[stack-specific implementation]",
      "status": "Not implemented"
    }
  ],
  "assumptions": [
    {
      "id": "ASM-01",
      "content": "[ASSUMED statement]"
    }
  ]
}
```

---

## findings.sarif - SARIF 2.1 format for GitHub Code Scanning

Each P1 and P2 finding becomes a SARIF result. P3/P4 are omitted to reduce noise
in the Code Scanning interface.

```json
{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "threat-model-skill",
          "version": "3.0",
          "rules": [
            {
              "id": "TH-01",
              "name": "InformationDisclosure",
              "shortDescription": { "text": "[one-line threat title]" },
              "fullDescription": { "text": "[full threat grammar statement]" },
              "defaultConfiguration": { "level": "error" },
              "properties": { "tags": ["security", "stride/information-disclosure"] }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "TH-01",
          "level": "error",
          "message": { "text": "[full threat grammar statement]" },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "[file path from repo scan, if known]" },
                "region": { "startLine": [line number if known] }
              }
            }
          ],
          "properties": {
            "priority": "P1",
            "dread_score": 14,
            "asset": "A-03",
            "actor": "T-02",
            "evidence": "repo scan"
          }
        }
      ]
    }
  ]
}
```

**Note on false positives in SARIF**: only include findings that passed all 3 gates.
P3 and P4 findings must not appear in SARIF output - they will generate Code Scanning
alerts that desensitize the team to real issues.

---

## risk-register.md - prioritized backlog table

```markdown
# Risk register - [system name] - [date]

| Rank | ID | Title | DREAD | Tier | Owner | Controls | Residual tier | Status |
|------|-----|------|-------|------|-------|---------|--------------|--------|
| 1 | R-01 | [title] | 15 | Critical | Platform | C-01, C-03 | High | Open |
...

## Risk acceptance log
| Risk ID | Accepted by | Date | Rationale | Compensating control | Review date |
|---------|------------|------|-----------|---------------------|-------------|
```

---

## tests.feature - Gherkin security test cases

Generate for top 5 risks only. Each risk gets 2 scenarios minimum:
one for the happy path (control works) and one for the failure path (control missing).

```gherkin
# Generated by threat-model skill - [date]
# Risk: R-01 - [title]
# Threat: TH-01

Feature: [Risk title]
  Background:
    Given the system is deployed in [environment from arch.md]
    And [relevant precondition from threat finding]

  Scenario: [control name] blocks the attack
    Given [attacker starting position]
    When [attack action]
    Then the system should [expected defensive response]
    And [audit event that should be logged]
    And [what should NOT happen]

  Scenario: attack succeeds when control is absent
    Given [control is disabled or misconfigured]
    When [same attack action]
    Then [what the attacker gains]
    And the incident is [detected / not detected]
```

Gherkin scenarios are executable tests - write them so a security engineer
can hand them to QA and have them run without further clarification.
