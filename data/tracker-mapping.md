---
artifact: tracker-mapping
schema_version: "1.0"
description: >-
  Maps an issue-tracker's fields to parvsec's normalized finding schema. Jira is
  the reference adapter; the field-mapping logic is tracker-agnostic. All
  connection values are engagement-specific and come from the context pack or
  env vars - this file ships with no target baked in.
  Update these mappings if the Jira board structure changes.
---

# Issue-tracker field mapping

## Board Configuration

These are **defaults**. At runtime, the project key and board ID come from env vars (populated by `userConfig` or CI), resolved in this order: explicit arg → env var → default.

| Setting | Env Var | Default | Notes |
|:--------|:--------|:--------|:------|
| **Tracker base URL** | `$PARVSEC_TRACKER_URL` | _(none - pack-supplied)_ | e.g. `https://acme.atlassian.net` |
| **Project Key** | `$PARVSEC_TRACKER_PROJECT_KEY` | _(none - pack-supplied)_ | the security project/board key |
| **Board ID** | `$PARVSEC_TRACKER_BOARD_ID` | _(none - pack-supplied)_ | optional; only needed for board-scoped queries |
| **JQL Base** | _derived_ | `project = ${PROJECT_KEY}` | Substitute the resolved project key; never hard-code a key |

## Field Mapping

### Standard Fields

| Normalized Field | Jira Field | API Field Name | Notes |
|:-----------------|:-----------|:---------------|:------|
| ticket_id | Key | `key` | e.g., `VULN-123` |
| title | Summary | `summary` | |
| summary | Description | `description` | May contain markdown |
| severity | Priority | `priority` | See severity mapping below |
| status | Status | `status` | See status mapping below |
| resolution | Resolution | `resolution` | See resolution mapping below |
| affected_component | Components | `components` | Array - service/module names |
| labels | Labels | `labels` | Array - vuln classes, services, severity tags |
| created | Created | `created` | ISO date |
| resolved | Resolution Date | `resolutiondate` | ISO date, null if open |

### Custom Fields (update these if board changes)

| Normalized Field | Jira Custom Field | Notes |
|:-----------------|:------------------|:------|
| vulnerability_class | Labels OR description text | Extract from labels (sqli, xss, idor, etc.) or parse description |
| cwe | Labels OR description text | Look for `CWE-NNN` pattern in labels or description |
| affected_repo | Labels, hostname lookup, OR description text | Resolution order: labels → host match against [`host-repo-mapping.md`](./host-repo-mapping.md) → repo-name keyword in title/description |
| affected_service | Components | Primary component = service name |
| affected_files | Description text | Parse file paths from description (look for `src/...` patterns) |
| root_cause_pattern | Description text | Extract from RCA section if present |
| remediation_pattern | Description text | Extract from fix/remediation section |

## Severity Mapping

| Jira Priority | Normalized Severity |
|:-------------|:--------------------|
| Highest | `critical` |
| High | `high` |
| Medium | `medium` |
| Low | `low` |
| Lowest | `informational` |

## Status Mapping

| Jira Status | Normalized Status |
|:------------|:------------------|
| To Do | `open` |
| Open | `open` |
| Backlog | `open` |
| In Progress | `in_progress` |
| In Review | `in_progress` |
| Code Review | `in_progress` |
| Done | `fixed` |
| Closed | `fixed` |
| Resolved | `fixed` |
| Won't Fix | `accepted_risk` |
| Won't Do | `accepted_risk` |
| Duplicate | `duplicate` |
| Cannot Reproduce | `dismissed` |

## Resolution Mapping

| Jira Resolution | Normalized Resolution |
|:---------------|:----------------------|
| Done | `fixed` |
| Fixed | `fixed` |
| Won't Fix | `accepted_risk` |
| Won't Do | `accepted_risk` |
| Duplicate | `duplicate` |
| Cannot Reproduce | `dismissed` |
| Incomplete | `open` |
| null | `open` |

## JQL Query Templates

### By service/repo name
```
project = ${PROJECT_KEY} AND (text ~ "{service}" OR component = "{service}") ORDER BY created DESC
```

### By vulnerability class
```
project = ${PROJECT_KEY} AND labels in ("{vuln-class}") ORDER BY created DESC
```

### By severity
```
project = ${PROJECT_KEY} AND priority in (Highest, High) ORDER BY created DESC
```

### Recent open issues
```
project = ${PROJECT_KEY} AND status not in (Done, Closed) ORDER BY created DESC
```

### All issues (paginated)
```
project = ${PROJECT_KEY} ORDER BY created DESC
```

## Label Conventions

Labels commonly used on security boards (adjust per target):

| Category | Labels |
|:---------|:-------|
| Vuln class | `sqli`, `xss`, `idor`, `ssrf`, `rce`, `csrf`, `auth-bypass`, `insecure-deser`, `path-traversal`, `command-injection`, `info-disclosure`, `hardcoded-secret` |
| Service | `backend`, `repo-a`, `repo-b`, `admin-ui`, `web-ui`, `ci-bot`, `repo-c`, `repo-d` |
| Severity | `p1`, `p2`, `p3`, `critical`, `high`, `medium`, `low` |
| Status | `needs-triage`, `confirmed`, `false-positive`, `accepted-risk`, `wontfix` |
| Source | `pentest`, `bounty`, `internal-scan`, `code-review`, `incident` |
