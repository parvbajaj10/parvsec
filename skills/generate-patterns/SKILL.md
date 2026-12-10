---
name: generate-patterns
description: >-
  Generate org-specific security skills from recurring vulnerability patterns in
  the cached Jira history (populated by /parvsec:sync-history) plus
  previous scan findings. Does NOT fetch from Jira - reads cache only. If the
  cache is missing, it stops and tells the user to sync first.
argument-hint: "[findings-directory] [--scan-only]"
allowed-tools:
  - Agent
  - Read
  - Write
  - Grep
  - Glob
  - Bash(jq *)
  - Bash(mkdir *)
  - Bash(ls *)
  - Bash(cat *)
  - Bash(find *)
---

# Generate Internal Skills - Org-Specific Security Patterns

Analyze cached historical findings plus previous scan results to generate reusable, org-specific security skills. **This skill does not call Jira.** It reads the plugin-global Jira cache populated by `/parvsec:sync-history`.

## Usage

```
/parvsec:generate-patterns                                  # cache + all scan findings under workspace
/parvsec:generate-patterns ~/code/backend/security-review   # cache + this specific scan dir
/parvsec:generate-patterns --scan-only                      # ignore cache; use scan findings only
```

## Steps

### Step 1 - Resolve inputs

Resolve these paths:

- Jira cache dir: `${PARVSEC_HISTORY_CACHE_DIR:-${CLAUDE_PLUGIN_DATA}/history-cache}`
- Scan findings root: `${PARVSEC_WORKSPACE_PATH:-~/code}` - search for `*/security-review/findings/` directories
- Optional explicit scan dir: `$ARGUMENTS` first positional, if it exists
- Optional `--scan-only` flag: skip cache, use scan findings only

### Step 2 - Verify data sources

Check each:

1. **Jira cache present?** Files expected:
   - `all-findings.json`
   - `recurring-patterns.json`
   - `repo-pattern-index.json`
   - `metadata.json`

2. **Scan findings present?** At least one `security-review/findings/` dir with files.

Decision table:

| Cache | Scans | `--scan-only` | Action |
|:------|:------|:--------------|:-------|
| ✓ | ✓ | no | Use both (recommended) |
| ✓ | ✗ | no | Use cache only |
| ✗ | ✓ | no | Stop with clear message (see below) |
| ✗ | ✓ | yes | Use scans only |
| ✗ | ✗ | any | Stop - nothing to analyze |
| any | any | yes | Cache ignored even if present |

**If cache is missing and `--scan-only` was NOT passed, stop and print:**

```
Historical Jira cache not found at {cache_dir}.

To enable Jira-backed pattern generation, run:
    /parvsec:sync-history

Or rerun this skill with --scan-only to generate skills from scan history alone:
    /parvsec:generate-patterns --scan-only
```

Do NOT implicitly invoke `history-fetcher`. Do NOT implicitly run `sync-history`. The user decides.

### Step 3 - Delegate to skill-generator

Build the delegation prompt from whichever sources resolved:

```
Analyze the following inputs for recurring vulnerability patterns:

Jira cache (read-only, may be absent):
  cache_dir:              {cache_dir or "NOT AVAILABLE"}
  all-findings.json:      {path or "NOT AVAILABLE"}
  recurring-patterns.json:{path or "NOT AVAILABLE"}
  repo-pattern-index.json:{path or "NOT AVAILABLE"}
  cache_timestamp:        {from metadata.json or "n/a"}

Previous scan findings (optional):
  findings_dirs:          {list of absolute paths to security-review/findings/ dirs}
  total_finding_files:    {count}

Threshold for skill generation:
  Generate an org-specific skill for any pattern that appears ≥3 times combined
  across cache + scan findings (or ≥2 times if the pattern is specific to the target's
  stack/frameworks).

Write drafts to:
  {output_dir}/generated-skills/

Each skill must be narrow (one pattern), include anonymized examples from
the target's own code, carry schema metadata, and where possible include a test fixture.
Mark every skill as "status: draft - human review required".
```

The orchestrator's "SKILL GENERATION MODE" section has the detailed requirements.

### Step 4 - Present results

Show:

```
Skill generation complete
──────────────────────────────────────────
Sources used:
  Jira cache:     {yes, {N} findings from {M} repos | no}
  Scan findings:  {yes, {N} findings across {M} scans | no}

Patterns analyzed:  {N}
Patterns qualifying:{N} (≥3 occurrences OR org-specific)
Skills drafted:     {N}
Output dir:         {path}

Generated skills (drafts - review before adoption):
  - {skill-name-1} ({CWE}, {occurrences} occurrences)
  - ...

Next steps:
  1. Review each draft in {output_dir}/generated-skills/
  2. Promote approved skills to plugins/parvsec/data/patterns/
  3. Reference them in the relevant reviewer agent prompts
```

In non-interactive mode, emit a `PARVSEC_PATTERN_GEN_COMPLETE` block with counts and paths.

## Notes

- This skill only **reads** the Jira cache - it never writes to it.
- Cache freshness is the user's responsibility. If the cache is stale, the user re-runs `/parvsec:sync-history` first.
- Scan-only mode (`--scan-only`) is useful when the Atlassian plugin isn't installed or when you want to see purely code-based patterns.
- Optional: an external scanner corpus (SARIF or similar), when available, can
  feed in here alongside scan findings and the history cache.
