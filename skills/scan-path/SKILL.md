---
name: scan-path
description: >-
  Directory-targeted security scan. Reviews a specific directory or set of
  files for security vulnerabilities. Useful for focused review of a module,
  service, or feature area. Does not require Atlassian access - Jira history
  is loaded cache-only if present.
argument-hint: "[directory-path]"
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
  - Bash(find *)
  - Bash(jq *)
  - Grep
  - Glob
---

# Scan Path - Directory-Targeted Security Review

Review a specific directory or set of files for security vulnerabilities.

## Usage

```
/parvsec:scan-path src/main/kotlin/com/example/auth
/parvsec:scan-path ~/code/backend/src/main/kotlin/com/example/account
/parvsec:scan-path ./controllers
/parvsec:scan-path ./controllers --recall    # bug-finding mode (recall-first)
```

### `--recall` (recommended for bug-finding)

If `$ARGUMENTS` contains `--recall` (strip it before path resolution), set
`PARVSEC_HUNT_MODE=1` for this run: reviewers go exhaustive, unconfirmed-but-
plausible hits are filed as ranked LEADS instead of dropped, the judge triages
rather than only filters, and a coverage report is emitted. Precision-first stays
the default for clean audits / CI gating. Record `hunt_mode: recall` in `INTAKE.md`
when set. See HUNT MODE in the orchestrator.

## Steps

### Step 1: Resolve the Path

Parse `$ARGUMENTS` for the directory path. If it's not absolute and doesn't exist as a relative path, try `${PARVSEC_WORKSPACE_PATH:-~/code}/{arg}`. Verify the final path exists:
```bash
ls -la {path}
```

Detect the repository root:
```bash
git -C {path} rev-parse --show-toplevel
```

### Step 2: List Target Files

```bash
find {path} -type f \( -name "*.java" -o -name "*.kt" -o -name "*.ts" -o -name "*.tsx" -o -name "*.py" -o -name "*.tf" \) | head -200
```

### Step 3: Create Output Directory

```bash
mkdir -p {repo-root}/security-review/findings
```

### Step 4: INTAKE.md is written by the orchestrator

Do NOT write `INTAKE.md` here. The parvsec orchestrator writes the full, versioned `INTAKE.md` template in Phase 1 (including degradation flags, resolved config values, and phase outcomes that backfill as the scan progresses).

Pass the target path and file count into your delegation prompt so the orchestrator can include them in `INTAKE.md`.

### Step 5: Confirm and Execute

Confirm scope with user **unless** `$PARVSEC_NON_INTERACTIVE`, `$CI`, or `$PARVSEC_CI` is set to a truthy value - in that case, proceed directly.

Then run:
1. Lightweight context for the target directory
2. Applicable reviewers for files in the directory
3. Verify evidence via `scripts/verify-evidence.py {repo-root} {output-dir}` (Phase 4.5) - quarantines findings whose snippet is not at the claimed line
4. Dedup, Judge, Report as standard

## Notes

- Useful for reviewing a specific module after changes
- Can be combined with service-level context from a prior full scan
- Jira history is optional (`cache-only` by default). Populate via `/parvsec:sync-history` if you want it.
- For CI runs, set `PARVSEC_NON_INTERACTIVE=1` to skip prompts
