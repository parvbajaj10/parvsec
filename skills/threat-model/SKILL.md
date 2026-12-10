---
name: threat-model
description: >-
  Produce a repository-grounded threat model consuming the threat-context
  bundle, parvsec findings, and any scanner SARIF outputs. Emits
  threat-model.md, risk-register.md, findings.sarif, tests.feature, and
  threat-model.tc.json into `security-review/threat-model-outputs/`. This is
  a reasoning/context layer on top of SAST/SCA results - it does NOT replace
  scanner execution.
argument-hint: "[repo-path-or-name]"
allowed-tools:
  - Agent
  - Read
  - Write
  - Edit
  - Bash(git *)
  - Bash(ls *)
  - Bash(mkdir *)
  - Bash(find *)
  - Bash(cat *)
  - Bash(jq *)
  - Bash(echo *)
  - Grep
  - Glob
---

# Threat model

Generate an evidence-backed threat model for the target repository. Consumes:

- `security-review/threat-context/` - 8-file context bundle (required; produced by `build-threat-context`)
- `security-review/findings/` + `security-review/findings.json` - parvsec reviewer findings (optional)
- `security-review/scanners/` - any SARIF files emitted by external SAST/SCA (optional)
- `${PARVSEC_WORKSPACE_PATH}/context-pack/` - org-level context (optional)

Produces:

- `security-review/threat-model-outputs/threat-model.md` - narrative report
- `security-review/threat-model-outputs/risk-register.md` - prioritized DREAD-scored register
- `security-review/threat-model-outputs/findings.sarif` - SARIF 2.1 (tool name: `parvsec-threat-model`, distinct from scanner SARIF)
- `security-review/threat-model-outputs/tests.feature` - Gherkin security regression tests
- `security-review/threat-model-outputs/threat-model.tc.json` - AWS Threat Composer JSON

**SARIF namespace isolation**: the threat-model SARIF uses tool `parvsec-threat-model` and rule IDs `TH-xx`. Scanner SARIF retains its own tool name (`parvsec-scanner`, `semgrep`, `snyk`, etc.). Code-scanning UIs see them as distinct runs.

## Usage

```
/parvsec:threat-model backend
/parvsec:threat-model ~/code/repo-a
/parvsec:threat-model .
```

## Steps

### Step 1 - Resolve repo path

Same resolution as `build-threat-context`:
1. Absolute/relative path that exists → use it
2. Bare repo name → `${PARVSEC_WORKSPACE_PATH:-~/code}/{name}`
3. `.` or empty → current working directory

### Step 2 - Precondition check: threat-context present

Verify the context bundle exists:

```bash
CTX="{repo-path}/security-review/threat-context"
for f in stack.md arch.md arch-dfd.md identity.md data-classification.md controls.md GAPS.md threat-context-summary.md; do
  [ -f "$CTX/$f" ] || MISSING="$MISSING $f"
done
```

- If all 8 files exist → proceed
- If some are missing and `--strict` flag is set → abort with list of missing files
- Otherwise → offer the user:
  - Run `/parvsec:build-threat-context {repo}` first (recommended)
  - Or proceed with partial context (degraded mode - clearly flagged in outputs)

Skip the prompt in non-interactive mode and default to proceeding in degraded mode, but set the output frontmatter field `degraded_mode: true` and list missing files.

### Step 3 - Create output directory

```bash
mkdir -p {repo-path}/security-review/threat-model-outputs
```

### Step 4 - Load all inputs (silent - surface only conflicts)

**Layer 1 - org context** (search in order; use whichever resolves):
```
{repo-path}/security-review/org-context
{repo-path}/skills/engineering/org-context            # legacy
${PARVSEC_WORKSPACE_PATH:-~/code}/context-pack
${PARVSEC_WORKSPACE_PATH:-~/code}/org-context
```

**Layer 2 - repo threat context**: `{repo-path}/security-review/threat-context/`

**Layer 3 - parvsec findings**: `{repo-path}/security-review/findings/*.md` and `{repo-path}/security-review/findings.json` if present.

**Layer 4 - scanner outputs**: any `*.sarif` under `{repo-path}/security-review/scanners/` if present.

**Layer 5 - assumption register**: `{org-context-dir}/assumption-master.md` if present.

Merge rules (repo overrides org):
- `[NOT FOUND IN REPO]` → trust org
- `[CONFIRMED ABSENT]` → repo wins even if org disagrees
- `[ASSUMED]` in org carries forward unless repo resolves with `[DERIVED]` or `[CONFIRMED ABSENT]`
- Conflicts with strong evidence both sides → treat less-secure interpretation as current and tag `[CONFLICT - verify before acting]` in scope

### Step 5 - Phase 1: Scope (show to user, wait for approval unless non-interactive)

Produce:

```
System boundary:       ...
Model goal:            ...
Data flows in scope:   ...
Compliance hooks:      ...
Excluded:              ...
Context gaps / assumptions: ...
Assumption register matches used: ...
Resolved-but-write-back-pending assumptions used: ...
parvsec findings ingested: {count}
Scanner SARIF files ingested: {count} ({list tool names})
Degraded mode: {true if threat-context partial}
```

In non-interactive mode: write this block to `security-review/threat-model-outputs/_scope.md` and continue. In interactive mode: show and wait for "proceed".

### Step 6 - Phase 2: Load reference modules on demand

Load one at a time as each analysis phase starts. Do NOT pre-load all references.

| Analysis phase | Reference file |
|:---------------|:---------------|
| Asset mapping | `{plugin-root}/references/threat-model/01-asset-mapper.md` |
| Attacker profiling | `{plugin-root}/references/threat-model/02-attacker-profiler.md` |
| STRIDE analysis | `{plugin-root}/references/threat-model/03-stride-analyst.md` |
| Control advice | `{plugin-root}/references/threat-model/04-control-advisor.md` |
| Risk scoring + tests | `{plugin-root}/references/threat-model/05-risk-scorer.md` |

`{plugin-root}` is the directory containing this plugin's `plugin.json` - typically discovered via `CLAUDE_PLUGIN_DIR` or by walking up from the current SKILL.md file. If neither resolves, fall back to the workspace-relative `plugins/parvsec/references/threat-model/`.

### Step 7 - Integrate with parvsec findings

Each parvsec reviewer finding (JKR-*, TSR-*, PYR-*, TFR-*, AZR-*, SCR-*, DPR-*) becomes an input to the STRIDE analysis, not its own top-level threat row.

For each confirmed reviewer finding:
- Map its `sink` and `source` to assets from the asset inventory
- Identify which attacker profile(s) could reach it
- Assign a STRIDE category (most SQLi/XSS/command-injection = Tampering+Information-Disclosure; IDOR = Elevation-of-Privilege; hardcoded secrets = Information-Disclosure)
- Promote to a threat row `TH-xx` if the finding is P1 or P2 after DREAD adjustment
- Keep the reviewer-level ID in a `source_findings` array on the threat row

This ensures `findings.json` (scanner output) and `threat-model.tc.json` (threat-model output) are cross-referenced, not duplicated.

### Step 8 - Phase 3: False-positive gate

Apply all three gates in `references/threat-model/false-positive-guard.md` before any finding reaches the main report. A finding that fails any gate is either downgraded to P4 or moved to the excluded-findings appendix with a reason.

### Step 9 - Phase 4: Critic pass

Apply `references/threat-model/anti-patterns.md`. Remove or rewrite any finding that cannot be expressed in full threat grammar, is transferable verbatim to a different codebase, lacks an asset/actor ID, or duplicates another finding.

### Step 10 - Phase 5: Write outputs

Use `references/threat-model/output-formats.md` and `references/threat-model/report-template.md` as the shell. Write all five files:

```
security-review/threat-model-outputs/
  threat-model.md           # narrative
  threat-model.tc.json      # AWS Threat Composer
  findings.sarif            # SARIF (tool: parvsec-threat-model)
  risk-register.md          # DREAD-scored register
  tests.feature             # Gherkin tests for top 5 risks
```

**SARIF specifics** (scanner-separation requirement):

```json
{
  "tool": {
    "driver": {
      "name": "parvsec-threat-model",
      "version": "1.0.0",
      "informationUri": "https://github.com/ExampleCorp/parvsec",
      "rules": [
        { "id": "TH-01", "properties": { "tags": ["security", "stride/information-disclosure", "threat-model"] } }
      ]
    }
  }
}
```

Never reuse `parvsec-scanner` or a reviewer prefix (JKR/TSR/PYR/TFR/AZR/SCR/DPR) as SARIF rule IDs in this file. The threat-model SARIF is a logically separate run.

**Volume**: 10-20 threats total. Fewer sharp findings beat more generic ones.

### Step 11 - Terminal summary

**Interactive mode**:

```
Threat model complete - {repo-name}
──────────────────────────────────────────────────────
Threat-context mode:      {full | degraded-{reason}}
Inputs consumed:
  Repo context files:     {count}/{8}
  Org context files:      {count}
  parvsec findings:       {count} (confirmed), {count} (downgraded)
  Scanner SARIF files:    {count} ({list tools})
Threats identified:       {count} ({P1 count} P1, {P2 count} P2)
Controls recommended:     {count}
Risks registered:         {count}
Output files:             {list}

Top 5 P1/P2 risks:
  1. R-01 - {title} - Tier {tier} - Owner {owner}
  ...
──────────────────────────────────────────────────────
```

**Non-interactive mode** - machine-parseable:

```
PARVSEC_THREAT_MODEL_COMPLETE
repo={repo-name}
degraded_mode={true|false}
missing_context_files={comma-list or "none"}
threats_total={n}
threats_p1={n}
threats_p2={n}
risks_registered={n}
controls_recommended={n}
report={absolute path to threat-model.md}
sarif={absolute path to findings.sarif}
exit_code={0 if no P1/P2 threats confirmed, 1 otherwise}
```

## Degraded modes

| Situation | Behavior |
|:----------|:---------|
| No threat-context bundle | Abort unless user confirms degraded run. Suggest `/parvsec:build-threat-context` first. |
| Partial threat-context | Flag `degraded_mode: true` in output frontmatter. List missing files. Use `[ASSUMED]` liberally for missing fields. |
| No org context | Proceed. Every org-level gap surfaces as `[ASSUMED]`. Flag in scope. |
| No parvsec findings | Proceed. Threat model is purely context-driven - no per-file code evidence. Note in each TH row. |
| No scanner SARIF | Proceed. |
| No assumption register | Proceed. |

## Notes

- This skill does not mutate `security-review/threat-context/`. It only reads from it.
- The threat-model SARIF is intentionally separate from scanner SARIF so GitHub Code Scanning (or equivalent) can filter them independently.
- A P1 threat must have an attack tree in Mermaid format - if one cannot be built, the threat must be downgraded.
- Running twice in a row without repo changes should produce identical outputs modulo timestamps.
