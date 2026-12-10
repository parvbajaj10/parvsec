---
name: scan-repo
description: >-
  Full repository security scan. Builds security context, loads cached Jira
  history (read-only, if present - never fetches live), runs all applicable
  language and domain reviewers, deduplicates, verifies findings, and produces
  a consolidated report. Works without Atlassian access; if the Jira cache is
  missing, history is simply skipped.
argument-hint: "[repo-path-or-name]"
allowed-tools:
  - Agent
  - TaskCreate
  - TaskUpdate
  - TaskList
  - TaskOutput
  - Read
  - Write
  - Edit
  - Bash(git *)
  - Bash(gh *)
  - Bash(ls *)
  - Bash(cat *)
  - Bash(mkdir *)
  - Bash(jq *)
  - Grep
  - Glob
---

# Scan Repository - Full Security Review

Run a complete security review of an entire repository.

## Usage

```
/parvsec:scan-repo backend
/parvsec:scan-repo ~/code/repo-a
/parvsec:scan-repo .
/parvsec:scan-repo backend --recall     # bug-finding mode (recall-first)
```

### `--recall` (recommended for bug-finding)

If `$ARGUMENTS` contains `--recall` (strip it before path resolution), set
`PARVSEC_HUNT_MODE=1` for this run. Recall-first is the right posture when the
goal is to FIND bugs: reviewers go exhaustive, plausible-but-unconfirmed hits are
filed as ranked LEADS instead of dropped, the judge triages rather than only
filters, and a coverage report is emitted. The precision-first default (few
fully-confirmed findings, low false positives) stays the default for clean
audits and CI gating. See HUNT MODE in the orchestrator. When a run sets recall,
record `hunt_mode: recall` in `INTAKE.md`.

## Steps

### Step 1: Resolve the Repository Path

Resolution order (stop at first match):
1. `$ARGUMENTS` is an absolute/relative path that exists → use it
2. `$ARGUMENTS` is a bare repo name → resolve to `${PARVSEC_WORKSPACE_PATH:-~/code}/{name}`
3. `$ARGUMENTS` is `.` or empty → use current working directory

Record the resolved workspace root (the value of `$PARVSEC_WORKSPACE_PATH`, if set, or the default) in `INTAKE.md` so the scan is reproducible.

Verify the path exists and is a git repository:
```bash
git -C {repo-path} rev-parse --show-toplevel
```

### Step 2: Create Output Directory

```bash
mkdir -p {repo-path}/security-review/findings
```

### Step 3: INTAKE.md is written by the orchestrator

Do NOT write `INTAKE.md` here. The parvsec orchestrator writes the full, versioned `INTAKE.md` template in Phase 1 of the workflow you invoke in Step 5 (including degradation flags, resolved config values, and phase outcomes that backfill as the scan progresses).

Writing a minimal `INTAKE.md` here would just be overwritten - skip it.

### Step 4: Confirm with User

**Skip this step if any of `$PARVSEC_NON_INTERACTIVE`, `$CI`, or `$PARVSEC_CI` is set to a truthy value** - proceed directly to Step 5.

Otherwise, present the scan scope and ask for confirmation:
```
Security scan: full repository
Repository: {repo-name} ({repo-path})
Output:     {repo-path}/security-review/
History:    {cache-only - hit | cache-only - miss (scan proceeds without history) | off}
Cache dir:  {$PARVSEC_HISTORY_CACHE_DIR or ${CLAUDE_PLUGIN_DATA}/history-cache}

Proceed with the scan?
```

### Step 5: Execute the Orchestrator Workflow

Follow the parvsec orchestrator's Phase 2-8 workflow:
1. **Context** → delegate to `context-builder`
2. **Threat context (default ON - `$PARVSEC_THREAT_CONTEXT_MODE=auto`)** → delegate to `threat-context-builder` per the full decision tree in the orchestrator's Phase 2.5 (mode: `auto` / `refresh` / `load` / `off`). **This phase is not "optional" in the sense of "skip by default"** - it is enabled by default and must explicitly run (build, load, or log a loud failure). If it silently reports `unavailable` without a concrete reason, that is a bug.
3. **History** → **cache-load only** from `${CLAUDE_PLUGIN_DATA}/history-cache` (or `$PARVSEC_HISTORY_CACHE_DIR`). Scans NEVER call Jira. If cache missing, surface a loud warning (see Phase 3 in orchestrator) and continue.
4. **Scan** → delegate to applicable reviewers in parallel
4.5. **Verify evidence** → run `scripts/verify-evidence.py` to quarantine any finding whose claimed snippet isn't at the claimed line. Proceeds with the remaining findings; surfaces the count to Phase 8.
5. **Deduplicate** → delegate to `dedup-correlator` (uses cache read-only)
6. **Judge** → delegate to `finding-judge` (emits `technical_severity` + `operational_priority`)
7. **Report** → delegate to `report-generator` (merges into `merged_priority`; surfaces any `fix_regression_detected` findings as a headline section)
8. **Present** → show summary to user

**Before returning from Step 5, verify the orchestrator's output explicitly named each phase's outcome.** If any phase silently reports `unavailable` or `skipped` without a reason, surface that to the user before presenting results - a silent skip means a regression to the pre-v3 behaviour where threat-context and Jira history quietly produced zero signal.

**This skill does not require the Atlassian plugin.** If you want Jira-backed deduplication, run `/parvsec:sync-history` separately; otherwise scans proceed without history.

### Step 6: Present Results

Show the user:
- Total findings by severity
- Top 3 highest-risk findings
- Deduplication breakdown
- Path to full report

## Notes

- Full repo scans can take several minutes for large repositories
- The scan creates a `security-review/` directory in the repo root
- Jira history is optional. Default is `cache-only` - reads the plugin-global cache if present, skips if absent. Populate the cache with `/parvsec:sync-history`.
- `historical-findings.json` and `recurring-patterns.json` are NOT written into per-repo output anymore - they live only in the plugin-global cache.
- Run `/parvsec:report` to regenerate the report from existing findings

## CI / Headless Use

For CI pipelines, cron jobs, or any non-interactive invocation:

```bash
export PARVSEC_NON_INTERACTIVE=1
# or rely on the standard $CI=true set by GitHub Actions, GitLab CI, etc.
```

In this mode the skill will:
- Skip the "Proceed with the scan?" prompt
- Skip follow-up action prompts at the end
- Emit a machine-parseable `PARVSEC_SCAN_COMPLETE` block with exit code semantics (non-zero if any confirmed critical/high findings)
