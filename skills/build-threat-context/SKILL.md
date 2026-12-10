---
name: build-threat-context
description: >-
  Build or refresh the repository threat-model context - stack, architecture,
  DFD, identity model, data classification, controls inventory, gaps. Produces
  the `security-review/threat-context/` bundle consumed by reviewers, the
  finding-judge, and the threat-model skill. Complements (does NOT replace)
  SAST/SCA scanning - improves severity accuracy, exploitability reasoning,
  business-impact assessment, and compliance mapping.
argument-hint: "[repo-path-or-name] [--refresh|--load]"
allowed-tools:
  - Agent
  - Read
  - Write
  - Edit
  - Bash(git *)
  - Bash(ls *)
  - Bash(mkdir *)
  - Bash(find *)
  - Bash(echo *)
  - Grep
  - Glob
---

# Build threat context

Map a repository's threat-relevant architecture from code, config, IaC, and docs. Writes the `security-review/threat-context/` bundle - an 8-file set of evidence-backed context that every downstream parvsec agent can consume.

**This is a context layer, not a scanner.** No vulnerability findings are produced here. The output sharpens severity, exploitability, and business-impact reasoning elsewhere.

## Usage

```
/parvsec:build-threat-context backend
/parvsec:build-threat-context ~/code/repo-a
/parvsec:build-threat-context .                   # current directory
/parvsec:build-threat-context backend --refresh   # force regenerate
/parvsec:build-threat-context backend --load      # load existing (no regen)
```

## Steps

### Step 1 - Resolve repository path

Resolution order (stop at first match):
1. `$ARGUMENTS` is an absolute/relative path that exists → use it
2. `$ARGUMENTS` is a bare repo name → resolve to `${PARVSEC_WORKSPACE_PATH:-~/code}/{name}`
3. `$ARGUMENTS` is `.` or empty → use current working directory

Verify it is a git repository:
```bash
git -C {repo-path} rev-parse --show-toplevel
```

### Step 2 - Parse mode flag

- `--refresh` → force regenerate all context files
- `--load` → only load existing files; fail clearly if missing
- _(no flag)_ → auto: regenerate if missing or >14 days old; else load

### Step 3 - Ensure output directory

```bash
mkdir -p {repo-path}/security-review/threat-context
```

### Step 4 - Confirm with user

**Skip if `$PARVSEC_NON_INTERACTIVE`, `$CI`, or `$PARVSEC_CI` is truthy** - proceed directly.

Otherwise show:
```
Build threat context
Repository: {repo-name} ({repo-path})
Mode: {refresh | load | auto}
Output: {repo-path}/security-review/threat-context/
Org context lookup: ${PARVSEC_WORKSPACE_PATH:-~/code}/context-pack/ (if present)

Proceed?
```

### Step 5 - Delegate to threat-context-builder

Invoke the `threat-context-builder` sub-agent via the Agent tool:

```
Build the threat-model context for this repository.
Repo path:       {repo-path}
Output dir:      {repo-path}/security-review/threat-context/
Workspace root:  ${PARVSEC_WORKSPACE_PATH:-~/code}
Refresh mode:    {refresh | load | auto}
Legacy read:     false   # set true only if explicitly requested

Produce the full 8-file bundle:
  stack.md, arch.md, arch-dfd.md, identity.md,
  data-classification.md, controls.md, GAPS.md,
  threat-context-summary.md

Honor the canonical tag contract. Never read .env. Never write outside
the output dir.
```

### Step 6 - Present results

Read `{repo-path}/security-review/threat-context/threat-context-summary.md` and show the user:

- Run mode (regenerate / load / auto-skipped)
- Number of files written
- Crown-jewel candidates (top 2-5)
- Top 5 critical gaps
- Org-context load status (found / not found)
- Path to the bundle

In non-interactive mode, print this as a terminal-parseable block:

```
PARVSEC_THREAT_CONTEXT_COMPLETE
repo={repo-name}
mode={refresh|load|auto-skipped}
output_dir={absolute path}
org_context_loaded={true|false}
files_written={n}
critical_gaps={n}
important_gaps={n}
summary={path to threat-context-summary.md}
```

## Degraded modes

- **No org context found** - the builder proceeds using repo context only. All org-level gaps surface as unresolved. Note in summary.
- **Repo has no `.git`** - the builder continues on file-system scan alone. Flag this in GAPS.md.
- **`--load` with missing files** - abort with clear error listing missing files and suggest re-running without `--load`.

## Notes

- The bundle is idempotent - running with `--refresh` always produces the same files from the same codebase (modulo timestamps).
- `finding-judge` and the `threat-model` skill consume this bundle automatically if present; if absent, they operate in degraded mode using only code-level evidence.
- To populate org context, create `${PARVSEC_WORKSPACE_PATH}/context-pack/` with at minimum `org.md` and `compliance.md`. Any files matching the canonical names (org-controls.md, org-identity.md, org-data-classification.md, compliance.md, incidents.md, cross-repo-dfd.md, org-architecture.md, org-attack-surface.md, org-gaps.md) are picked up automatically.
