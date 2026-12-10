---
name: report
description: >-
  Generate or regenerate a consolidated security report from existing findings
  in a security-review directory. Useful for re-running the report phase
  without repeating the full scan.
argument-hint: "[findings-directory]"
allowed-tools:
  - Agent
  - TaskCreate
  - TaskUpdate
  - TaskList
  - TaskOutput
  - Read
  - Write
  - Grep
  - Glob
  - Bash(jq *)
  - Bash(ls *)
---

# Report - Generate Security Report

Generate a consolidated report from previously collected security findings.

## Usage

```
/parvsec:report
/parvsec:report ~/code/backend/security-review
```

## Steps

### Step 1: Locate Findings

Parse `$ARGUMENTS`:
- If a path is given → use it as the security-review directory
- If empty → look for `security-review/` in the current directory

Verify the directory contains findings:
```bash
ls {dir}/findings/
ls {dir}/security-context.md
```

### Step 2: Check for Required Inputs

The report generator needs:
- `security-context.md` - required
- `findings/` directory with finding files - required
- `dedupe-results.json` - optional (if missing, skip dedup summary)
- `judge-verdicts.json` - canonical name. Optional: if missing, report all findings as-is with `judge_verdict: unjudged` and surface the gap in the executive summary.
- `pattern-activation-summary.json` - optional. If present, include a brief
  audit section showing which reviewer lanes actually read which patterns.
- Plugin-global Jira cache at `${PARVSEC_HISTORY_CACHE_DIR:-${CLAUDE_PLUGIN_DATA}/history-cache}` - optional, read-only. Used to resolve `historical_tickets` links referenced in `dedupe-results.json`. If the cache is absent, those links are simply omitted from the report. The report skill itself never fetches from Jira.

### Step 3: Delegate to report-generator

```
Generate the final security review report from the findings in {dir}.
Available inputs: {list which files exist}
Write: final-report.md, engineering-summary.md, security-summary.md, findings.json
```

### Step 4: Present Results

Show the report summary and the path to the full report files.

## Notes

- This skill only generates the report - it does not run scans
- Useful for regenerating reports after manually editing finding files
- Can be run after manually adding or removing findings from the findings/ directory
