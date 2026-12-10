---
name: scan-pr
description: >-
  PR/diff security scan. Reviews only the changed files in a pull request for
  security vulnerabilities. Faster than a full repo scan. Does not require
  Atlassian access - Jira history is loaded from the plugin-global cache if
  present, skipped if absent.
argument-hint: "[PR-number-or-URL]"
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

# Scan Pull Request - Diff Security Review

Review only the changed files in a pull request for security vulnerabilities.

## Usage

```
/parvsec:scan-pr 42
/parvsec:scan-pr https://github.com/ExampleCorp/backend/pull/42
/parvsec:scan-pr                  # scans current branch diff against base
```

## Steps

### Step 1: Resolve the PR

Parse `$ARGUMENTS`:
- If a number → `gh pr view {number} --json baseRefName,headRefName,changedFiles,url,title,body`
- If a URL → extract owner/repo/number and fetch via `gh`
- If empty → detect current branch and diff against `main`

### Step 2: Get Changed Files

```bash
# From a PR
gh pr diff {number} --name-only

# From current branch
git diff main...HEAD --name-only
```

### Step 3: Get the Full Diff

```bash
# From a PR
gh pr diff {number}

# From current branch
git diff main...HEAD
```

### Step 4: Create Output Directory

```bash
mkdir -p {repo-path}/security-review/findings
```

### Step 5: INTAKE.md is written by the orchestrator

Do NOT write `INTAKE.md` here. The parvsec orchestrator writes the full, versioned `INTAKE.md` template in Phase 1 (including degradation flags, resolved config values, and phase outcomes that backfill as the scan progresses).

Pass the PR-specific metadata (PR number, title, base/head refs, changed files) into your delegation prompt to the orchestrator so it can include them in `INTAKE.md`.

### Step 6: Confirm with User

**Skip this step if any of `$PARVSEC_NON_INTERACTIVE`, `$CI`, or `$PARVSEC_CI` is set to a truthy value** - proceed directly to Step 7. This is the expected mode for GitHub Actions / GitLab CI PR-review jobs.

Otherwise:
```
Security scan: PR diff
Repository: {repo-name}
PR: #{number} - {title}
Changed files: {N} files
Base: {base} → Head: {head}

Proceed with the scan?
```

### Step 7: Build Lightweight Context (cache-aware)

**Before** delegating to `context-builder`, the orchestrator consults a
lightweight PR context cache keyed by (repo, changed-files, manifest
fingerprints). See the `Phase 2.preflight` block in `agents/parvsec.md` for
the full logic.

- Cache hit → `security-context.md` is reused; `context-builder` is NOT invoked
- Cache miss / disabled / n/a → delegate to `context-builder` with changed
  files + full diff, then store the fresh output for the next PR scan
- Cache applies only to `security-context.md` (the lightweight PR context);
  reviewers, Judge, dedup, and report still run as normal

Cache configuration:

| Env var | Default | Behaviour |
|:--------|:--------|:----------|
| `PARVSEC_PR_CONTEXT_CACHE_DIR` | `${CLAUDE_PLUGIN_DATA}/pr-context-cache` | Target directory |
| `PARVSEC_PR_CONTEXT_CACHE_DISABLED` | unset | Set to `1` to skip lookup + store |

The cache is PR-scoped - `scan-repo` and `scan-path` never consult it.

### Step 8: Run Reviewers on Changed Files Only (optional fast-mode)

Delegate to applicable reviewers, passing:
- The list of changed files
- The full diff
- The security context (lightweight)
- Instruction to focus on changed files and their immediate callers/callees

**PR scans include immediate callers/callees of changed files by design - they
are not strict diff-only.** This is intentional: a vulnerability introduced
in an unchanged caller of a changed sink still matters.

**Fast-mode (optional).** Set `PARVSEC_PR_FAST_REVIEWERS=1` to downshift the
four heaviest reviewers (`java-kotlin-reviewer`, `typescript-react-reviewer`,
`api-authz-reviewer`, `secrets-crypto-reviewer`) from sonnet to haiku for
latency. The other reviewers (python, terraform, dependency) are already
haiku and are not affected by the flag.

| Flag state | Eligible reviewers use | Other reviewers use |
|:-----------|:-----------------------|:--------------------|
| unset (default) | sonnet | haiku (python/terraform/dep) |
| `1` / `true`    | haiku (`-fast` variant) | haiku |

Tradeoffs in fast-mode:
- Latency improves substantially; exact speedup depends on PR size.
- API/authz nuance and complex crypto-lifecycle reasoning may lose precision
  on haiku. Fast variants are instructed to emit borderline findings with
  `confidence: low` and flag them for default-reviewer follow-up on the next
  full-repo scan.
- Fast-mode applies ONLY to `scan-pr`. If the flag is set for `scan-repo` or
  `scan-path`, it is ignored and a degradation flag is recorded.

### Step 8.5: Verify Evidence

Before Phase 5, run `scripts/verify-evidence.py {repo-path} {output-dir}` to quarantine findings whose claimed snippet is not at the claimed line. Hallucinated evidence must not reach the judge/report.

### Step 9: Deduplicate, Judge, Report

Follow the standard Phase 5-7 workflow with the PR-specific findings (plus the Phase 4.5 evidence-verification step above).

### Step 10: Present Results

Show findings inline with the PR context:
- Which changed files have findings
- Finding severity and description
- Suggested code changes in the PR diff context

## Notes

- PR scans are faster than full-repo scans, but wall-clock varies a lot with
  PR size and stack. Expect multiple minutes on a moderate PR; larger PRs or
  cold caches run longer. The exact timing of every phase lands in
  `security-review/phase-timings.json` after each scan - use that instead of
  guessing from this doc.
- `PARVSEC_PR_FAST_REVIEWERS=1` can cut PR scan latency substantially at the
  cost of reviewer depth on the sonnet reviewers (see fast-mode table above).
- The PR context cache makes repeat scans of an unchanged diff near-instant
  for the context phase. Cache hit/miss is recorded in `phase-timings.json`
  and in the non-interactive `PARVSEC_SCAN_COMPLETE` block.
- The scan checks changed files AND their immediate callers/callees - it is
  not strict diff-only.
- Jira history is optional (`cache-only` by default). Scans never call Jira - populate the cache with `/parvsec:sync-history` if you want historical deduplication.
- To also check the full repo, run `/parvsec:scan-repo` separately.

## CI / Headless Use

`scan-pr` is the primary skill for CI. Example GitHub Actions step:

```yaml
- name: parvsec security review
  env:
    PARVSEC_NON_INTERACTIVE: "1"
    # History is cache-only by default. The Atlassian plugin is NOT required for
    # PR scans. If you want historical Jira dedup in CI, pre-populate the cache
    # out-of-band (e.g. nightly `/parvsec:sync-history` on a dedicated
    # runner) and persist ${CLAUDE_PLUGIN_DATA}/history-cache/ across runs.
    # PARVSEC_HISTORY_MODE: "cache-only"   # default
    # PARVSEC_WORKSPACE_PATH: ${{ github.workspace }}
  run: claude run "/parvsec:scan-pr ${{ github.event.pull_request.number }}"
```

In non-interactive mode:
- No "Proceed?" prompt
- No trailing follow-up-action prompts
- Machine-parseable `PARVSEC_SCAN_COMPLETE` summary emitted
- Exit code is non-zero when any confirmed critical/high finding exists (suitable for PR gating)
