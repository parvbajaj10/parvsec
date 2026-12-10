---
finding_id: "{PREFIX}-{NNN}"   # PREFIX = reviewer code: JKR, TSR, PYR, TFR, AZR, SCR, DPR. Never FIND-* (that is reserved for the final report).
title: "{Specific, descriptive title}"
vulnerability_class: "{OWASP class or specific type}"
cwe: "CWE-{id}"
severity: "{critical|high|medium|low|informational}"
confidence: "{high|medium|low}"
reviewer: "{agent name that produced this finding}"
scan_date: "{ISO date}"
# Evidence anchors - REQUIRED. verify-evidence.py will quarantine any finding
# whose snippet is not a literal substring of the file's line at the claimed
# line number. Snippets are capped at 200 chars to force precision.
source_file: "{path relative to repo root}"
source_line: {integer line number}
source_snippet: "{a literal substring of the source line - max 200 chars - used for grep verification}"
sink_file: "{path relative to repo root}"
sink_line: {integer line number}
sink_snippet: "{a literal substring of the sink line - max 200 chars - used for grep verification}"
# REQUIRED for severity high/critical - the judge will downgrade to medium
# without it. Numbered, observable path from input to sink with file:line
# evidence at each step.
exploit_chain: |
  1. {Concrete observable condition - file:line evidence}
  2. {Next step - file:line evidence}
  3. {Sink reached / impact realised - file:line evidence}
# OPTIONAL but RECOMMENDED for high/critical: confidence in the BUSINESS-IMPACT
# claim (separate from `confidence`, which scores technical-existence).
business_impact_confidence: "{high|medium|low}"
# OPTIONAL - regression signals. Populate when the finding describes a
# bug INTRODUCED in the current scan's diff (PR scan) or in a recent commit
# (full-repo scan with git-history evidence). When set, the report-generator
# surfaces this in a dedicated "Regressions introduced" section above the
# severity tables - the "Introduced:"
# line. Leave unset for pre-existing tech-debt findings.
introduced_in_commit: "{full SHA, e.g. 03d7f30..., or omit if pre-existing}"
regression_signal:
  type: "{control-removed | new-attack-surface | scope-expansion | annotation-dropped | rbac-removed | none}"
  # control-removed: a previously hard-coded enforcement was deleted or replaced
  # new-attack-surface: a new endpoint / consumer / job was added that lacks the standard auth/validation
  # scope-expansion: an existing endpoint now accepts a broader role / wider input
  # annotation-dropped: a security annotation (@PreAuthorize, @UserVerificationAnnotation) was removed
  # rbac-removed: an explicit role check was deleted or replaced with a no-op
  evidence: "{file:line of the removed/added control, or git-diff hunk reference}"
---

# {PREFIX}-{NNN}: {Title}

## Source

- **Type**: {HTTP parameter / request body / file upload / message queue / ...}
- **Location**: `{source_file}:{source_line}`
- **Input**: `{parameter name, field name, or data path}`
- **Attacker control**: {How an attacker provides this input}

## Sink

- **Type**: {SQL query / command execution / file operation / DOM manipulation / ...}
- **Location**: `{sink_file}:{sink_line}`
- **Operation**: `{method name or operation}`
- **Security impact**: {What happens when malicious input reaches this sink}

## Propagation

Trace from source to sink:

1. `{file1}:{line}` - input received via `{method/parameter}`
2. `{file2}:{line}` - passed to `{method}` without sanitization
3. `{file3}:{line}` - reaches sink `{method/operation}`

## Existing Protections

{What protections currently exist in the code path}

- **Framework protection**: {Does the framework protect against this? Why is it insufficient?}
- **Input validation**: {Is there validation? Why doesn't it prevent the attack?}
- **Sanitization**: {Is there sanitization? Why is it bypassable?}

## Verification

- **Protections checked** (from the reviewer's MANDATORY VERIFICATION GATE): {list each item ruled out, with file:line}
- **Why each is insufficient**: {explanation}
- **Reachability**: {how a remote/unauthenticated/low-privilege caller reaches this code}

## Exploit Scenario

{Step-by-step attack scenario that an engineer could reproduce}

1. Attacker sends `{request}` to `{endpoint}`
2. The input `{value}` is processed by `{method}`
3. The unsanitized input reaches `{sink}`
4. Result: {what happens - data exfiltration, code execution, etc.}

## Remediation

{Specific fix for THIS code, not generic advice}

### Recommended change

**File**: `{file}`
**Current code** (line {N}):
```{lang}
{vulnerable code snippet}
```

**Fixed code**:
```{lang}
{secure code snippet}
```

### Additional recommendations

- {Any additional hardening steps}

## Code Evidence

{Relevant code snippets with line numbers that support the finding}

```{lang}
// {file}:{line}
{code}
```

---

**Note**: Deduplication status and judge verdicts live in `dedupe-results.json` and
`judge-verdicts.json` respectively, keyed by `finding_id`. This reviewer file
is IMMUTABLE after emission - downstream agents never edit it.

## SNIPPET QUOTING - read before writing a finding

`verify-evidence.py` parses this frontmatter with a line-based reader, not a full
YAML parser. Two consequences:

1. **YAML block scalars (`|`, `|-`, `>`) are NOT supported.** The value is read
   literally as `|-`, the snippet will not match, and the finding is quarantined.
2. **Single-quote every snippet.** A snippet almost always contains double
   quotes; single-quoting passes them through untouched:

   ```yaml
   source_snippet: '    return jdbc.query("SELECT * FROM t WHERE id = " + id);'
   ```

   Do NOT double-quote and escape (`\"`) - the escapes become literal
   backslashes and the substring check fails.
   If the line itself contains a single quote, double-quote the value instead and
   leave the inner single quote as-is.

The snippet must be a literal substring of the real line at the claimed number.
Read the file; never copy a line out of a scanner's excerpt.
