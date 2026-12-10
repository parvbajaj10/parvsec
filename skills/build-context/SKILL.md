---
name: build-context
description: >-
  Build security context for a repository without running a full scan.
  Maps architecture, trust boundaries, entry points, auth mechanisms,
  sensitive data flows, and tech stack. Useful as a standalone reconnaissance step.
argument-hint: "[repo-path-or-name]"
allowed-tools:
  - Agent
  - Read
  - Write
  - Bash(git *)
  - Bash(ls *)
  - Bash(mkdir *)
  - Grep
  - Glob
---

# Build Context - Repository Security Context

Map a repository's architecture from a security perspective without running vulnerability scans.

## Usage

```
/parvsec:build-context backend
/parvsec:build-context ~/code/repo-a
/parvsec:build-context .
```

## Steps

### Step 1: Resolve the Repository Path

Same as scan-repo Step 1 - honors `$PARVSEC_WORKSPACE_PATH` for bare repo names.

### Step 2: Create Output Directory

```bash
mkdir -p {repo-path}/security-review
```

### Step 3: Delegate to context-builder

Delegate the full context building to the `context-builder` sub-agent:

```
Analyze the repository at {repo-path}.
Map: architecture, modules, entry points, trust boundaries, sensitive data flows,
auth boundaries, external integrations, queues, schedulers, persistence layers,
API surfaces, and tech stack.
Write security-context.md to {repo-path}/security-review/
```

### Step 4: Present the Context

Read and present the security context to the user:
- Tech stack summary
- Number of entry points found
- Key trust boundaries
- Applicable reviewers
- Notable security-relevant files

## Notes

- This is a standalone reconnaissance step - no vulnerabilities are assessed
- The context can be reused by subsequent scans (`scan-repo`, `scan-pr`, `scan-path`)
- Useful for understanding a new or unfamiliar codebase before diving into details
