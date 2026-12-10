---
name: sync-history
description: >-
  Primary and only normal way to fetch historical security findings from the
  Jira security board. Writes to a plugin-global cache that scan flows read
  from read-only. Occasional maintenance step - not required before each scan.
  Supports full-board sync or targeted sync by repo/service.
argument-hint: "[repo-or-service-name]"
allowed-tools:
  - Agent
  - Read
  - Write
  - Edit
  - Bash(jq *)
  - Bash(mkdir *)
  - Bash(ls *)
  - Bash(cat *)
  - Bash(echo *)
  - Bash(date *)
  - mcp__plugin_atlassian_atlassian__atlassianUserInfo
  - mcp__plugin_atlassian_atlassian__getAccessibleAtlassianResources
  - mcp__plugin_atlassian_atlassian__getJiraIssue
  - mcp__plugin_atlassian_atlassian__searchJiraIssuesUsingJql
  - mcp__plugin_atlassian_atlassian__getVisibleJiraProjects
  - mcp__plugin_atlassian_atlassian__search
  - mcp__claude_ai_Atlassian__atlassianUserInfo
  - mcp__claude_ai_Atlassian__getAccessibleAtlassianResources
  - mcp__claude_ai_Atlassian__getJiraIssue
  - mcp__claude_ai_Atlassian__searchJiraIssuesUsingJql
  - mcp__claude_ai_Atlassian__getVisibleJiraProjects
  - mcp__claude_ai_Atlassian__search
  - mcp__claude_ai_Atlassian__fetch
---

# Sync Jira Findings - Historical Security Cache

Fetch historical security issues from the Jira security board and populate the plugin-global cache. This is the **only normal path that calls Jira**. Scan flows (`scan-repo`, `scan-pr`, `scan-path`) never fetch live - they read this cache if present and skip history otherwise.

**When to run this**

- Before your first scan against a repo, if you want historical deduplication
- After a new class of security tickets has been triaged on the board
- Periodically (e.g. weekly) as a maintenance task
- Before `/parvsec:generate-patterns` if you want Jira-backed pattern generation

You do **not** need to run this before every scan.

## Usage

```
/parvsec:sync-history                 # Full-board sync (all tickets)
/parvsec:sync-history backend         # Targeted sync for one repo/service
/parvsec:sync-history repo-a
```

## Steps

### Step 1 - Resolve configuration

- Tracker project key: `$PARVSEC_TRACKER_PROJECT_KEY` (no default - set it to your org's security-board project key; if unset, stop and tell the user)
- Tracker board ID: `$PARVSEC_TRACKER_BOARD_ID` (no default; optional - sync by project key alone if unset)
- Cache dir: `$PARVSEC_HISTORY_CACHE_DIR` (default `${CLAUDE_PLUGIN_DATA}/history-cache`)
- Sync mode:
  - No arguments → full-board sync
  - `$ARGUMENTS` non-empty → targeted sync for that repo/service name

Record the resolved values and print them before starting so the user can verify.

### Step 2 - Ensure cache directory exists

```bash
CACHE_DIR="${PARVSEC_HISTORY_CACHE_DIR:-${CLAUDE_PLUGIN_DATA}/history-cache}"
mkdir -p "$CACHE_DIR"
ls -la "$CACHE_DIR"
```

If `$CLAUDE_PLUGIN_DATA` is unset, fall back to `${HOME}/.cache/parvsec/history-cache` and note the fallback in terminal output.

### Step 3 - Confirm with user (skip in non-interactive mode)

Skip if `$PARVSEC_NON_INTERACTIVE`, `$CI`, or `$PARVSEC_CI` is truthy.

Otherwise:
```
Jira history sync
Mode:           {full | targeted}
Target:         {all | repo-or-service-name}
Jira project:   {PROJECT}
Cache dir:      {CACHE_DIR}
Cache status:   {empty | last sync {timestamp} - {N} findings / {M} patterns}

Proceed? This will refresh cache. Existing data:
  - Full mode: overwrite entirely
  - Targeted mode: merge - other repos untouched
```

### Step 4 - Delegate to history-fetcher

Invoke the `history-fetcher` sub-agent:

```
Fetch historical security findings from the Jira security board into the
plugin-global cache.

Jira project key:  {PROJECT}
Jira board ID:     {BOARD}
Cache dir:         {CACHE_DIR}
Sync scope:        {"all" | repo-or-service name}

Produce the full 4-file cache bundle:
  all-findings.json
  recurring-patterns.json
  repo-pattern-index.json
  metadata.json

For targeted syncs: merge into existing all-findings.json (upsert by ticket_id),
preserve other repos, then regenerate recurring-patterns.json and
repo-pattern-index.json from the merged dataset.

For full syncs: overwrite entirely.

Return a JIRA_SYNC_COMPLETE summary on stdout.
```

### Step 5 - Present results

Read the returned `JIRA_SYNC_COMPLETE` block and show:

```
Jira sync complete
──────────────────────────────────────────
Mode:              {full | targeted: {scope}}
Cache dir:         {path}
Findings added:    {N}
Findings updated:  {N}
Findings unchanged:{N}
Patterns total:    {N}
Patterns new:      {N}
Queries issued:    {N}
Last sync:         {timestamp}

Top 5 recurring patterns across the cache:
  1. {pattern name} - {occurrences} occurrences across {repo count} repos
  ...

Next steps:
  - Run /parvsec:scan-repo {repo} - cache is now available for dedup
  - Run /parvsec:generate-patterns - cache is now available for skill generation
```

In non-interactive mode, emit the raw `JIRA_SYNC_COMPLETE` block as-is to stdout.

## Error handling

| Situation | Behavior |
|:----------|:---------|
| Atlassian MCP not installed | Fail with clear instructions: `Install the Atlassian plugin: /plugin install atlassian@claude-plugins-official` |
| Atlassian auth failure | Fail and preserve existing cache. Do NOT overwrite with empty data. Tell user to authenticate with the Atlassian plugin. |
| `$CLAUDE_PLUGIN_DATA` unset | Use `${HOME}/.cache/parvsec/history-cache` and note the fallback |
| Target repo not present in any Jira ticket | Write an empty `repos.{target}` entry in `repo-pattern-index.json`. Don't fail. |
| JQL returns 0 results | Warn but don't fail. Suggest widening the search or running full-board. |

## Notes

- This is the only skill with `mcp__plugin_atlassian_atlassian__*` tool access.
- Cache is idempotent: re-running with the same scope produces deterministic files (modulo timestamps and pattern sequencing).
- The cache is plugin-global, not per-repo. One cache serves every scan target.
- `$PARVSEC_HISTORY_MODE=refresh` is allowed only for this skill. Scans will ignore it and revert to `cache-only`.
