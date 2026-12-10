---
skill_id: "GEN-{NNN}"
name: "reviewing-our-{specific-pattern-slug}"
version: "1.0.0"
generated_at: "{ISO date}"
source_pattern_ids: ["{PAT-NNN}"]
source_tickets: ["{SEC-NNN}"]
vulnerability_class: "{class}"
cwe: "CWE-{id}"
applicable_languages: ["{lang}"]
applicable_frameworks: ["{framework}"]
confidence: "{high|medium}"
status: "draft"
---

# {Skill Title}

## What This Checks

{One paragraph: what specific pattern this skill detects and why it's a problem in this codebase. Be concrete - name the anti-pattern, the framework, and the typical code location.}

## Background

{Why this pattern exists in our codebase - legacy code, framework misuse, common developer mistake, missing linting rule, etc.}

## Detection Pattern

### Source
{Where attacker input enters for this specific pattern in our codebase}

### Sink
{Where the dangerous operation occurs for this specific pattern in our codebase}

### Propagation
{How input typically flows from source to sink in our codebase - name the typical classes/functions involved}

### Code Pattern to Search For

```
{Grep-compatible regex patterns specific to this anti-pattern in our codebase}
```

### Example - Vulnerable Code

```{lang}
// Anonymized from actual finding (SEC-{NNN})
{code showing the vulnerable pattern as it appears in our codebase}
```

### Example - Fixed Code

```{lang}
// Correct pattern
{code showing how to fix the vulnerability}
```

## False Positive Guidance

{What looks like this pattern but is actually safe in our codebase. Help reviewers avoid false positives.}

- **Safe pattern 1**: {description}
- **Safe pattern 2**: {description}

## Remediation Template

{Standard fix for this pattern in our codebase. Should be copy-paste-adaptable for engineers.}

## Test Fixture

{Minimal test case demonstrating the vulnerability and the fix. If not applicable, explain why.}

```{lang}
// Test: {what this tests}
{test code}
```

## Metadata

- **Generated from**: {number} historical occurrences across {repos}
- **Confidence**: {high|medium} - based on {reasoning}
- **Last validated**: {date}
- **Approved by**: {pending human review}
