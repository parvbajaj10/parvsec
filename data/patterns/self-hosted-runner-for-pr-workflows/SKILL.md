---
name: self-hosted-runner-for-pr-workflows
description: >-
  Detects GitHub Actions workflows that schedule jobs on a self-hosted
  runner (`runs-on: self-hosted` or a self-hosted-labelled runner)
  inside a `pull_request` (or `pull_request_target`) trigger. Self-hosted
  runners persist environment state across jobs and live inside the
  org's network - running arbitrary PR-supplied code on them is a known
  persistence and lateral-movement vector. Grounded in the
  public GitHub Actions hardening guidance.
version: "1.0.0"
status: "active"
cwe: ["CWE-1357", "CWE-269", "CWE-829"]
reviewer_lane: "dependency-reviewer"
applicable_languages: ["yaml"]
language_agnostic: true   # authz/business-logic reasoning is not syntax-bound
applicable_frameworks: ["github-actions"]
applicable_repos: ["all"]
provenance: "generic"
---

# Self-hosted runner used for PR workflows

## What This Checks

Workflows whose `on:` trigger is `pull_request` OR `pull_request_target`
AND which schedule one or more jobs on `runs-on: self-hosted` (or any
runner label that maps to a self-hosted runner in the org's runner
config - e.g. `runs-on: [self-hosted, linux, x64-selfhosted]`,
`runs-on: arc-runner-set`, `runs-on: actions-runner-controller`).

GitHub-hosted runners are ephemeral and isolated. Self-hosted runners
persist between jobs by default (workspace can be left behind, system
packages installed by one job remain for the next), live inside the
org's VPC/network (so a script can reach internal services), and often
hold long-lived credentials in environment files.

When a PR triggers a job on a self-hosted runner, the PR author's code
executes on a host that:
- Can reach internal databases / services / metadata endpoints
- May have stale credentials in `/tmp`, env files, or cache directories
- Will leave artifacts that affect subsequent unrelated jobs

This is the documented attack vector behind several reported
"actions-runner-controller compromise" and self-hosted-runner-takeover
incidents.

## Background

A representative instance:
> PR workflows moved to self-hosted runner - increases the blast radius
> of a malicious PR commit, especially in combination with the
> `pull_request_target` + secrets-checkout pattern. A malicious PR can
> persist code on the runner, scan internal services, or wait for
> credential leaks.

The risk multiplies when paired with:
- `pull_request_target` + PR-head checkout (see
  `pull-request-target-secrets-checkout` skill)
- An unpinned upstream action (see `unpinned-github-action-ref`)
- A runner with cached cloud credentials (kube, AWS, GCP)

## Detection Pattern

### Source

A PR opened against the repo. The attacker is the PR author (could be
an internal contributor with limited blast radius, or - when the repo
accepts external contributions - anyone).

### Sink

Code execution on a self-hosted runner whose network and filesystem
reach exceeds the GitHub-hosted runner's isolation.

### Code Patterns to Search For

```bash
# 1. Find workflows triggered by pull_request[_target]
grep -rEnB1 -A5 '^on:' .github/workflows/ --include='*.yml' \
  | grep -E 'pull_request:|pull_request_target:'

# 2. For each, check the job's runs-on value
grep -rEnB2 -A20 '^on:.*pull_request' .github/workflows/ --include='*.yml' \
  | grep -E 'runs-on:'
# Inspect manually - what does each runs-on resolve to in the org runner setup?

# 3. Direct self-hosted reference
grep -rEn 'runs-on:.*self-hosted' .github/workflows/ --include='*.yml'

# 4. Self-hosted via runner labels (org-specific - check known label set)
grep -rEn 'runs-on:.*(arc-runner|self-hosted-runner|linux-self-hosted|x64-selfhosted|arm64-self-hosted)' \
  .github/workflows/ --include='*.yml'

# 5. Reusable workflow uses with potential self-hosted callees
grep -rEn 'uses:.*\.github/workflows/.*\.yml' .github/workflows/ --include='*.yml'
# Audit transitively - a `uses:` reusable workflow may schedule on self-hosted
```

### Example - Vulnerable Code

```yaml
# .github/workflows/pr-build.yml - VULNERABLE
on:
  pull_request:
    types: [opened, synchronize]

jobs:
  build:
    runs-on: [self-hosted, linux, x64-selfhosted]    # ← runs PR code on org-internal runner
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - name: Build
        run: ./gradlew build                    # ← attacker can swap build.gradle content
```

Even without `pull_request_target` + secrets, the attacker's gradle
build can:
- Probe `169.254.169.254` (cloud metadata) for IAM role creds
- Read `/var/lib/self-hosted-runner/cache/*` if previous jobs left state
- Establish a reverse shell back to attacker-controlled host
- Install a persistent crontab if the runner user has a writable home

### Example - Fixed Code

Option A - use GitHub-hosted runners for PR workflows:

```yaml
on:
  pull_request:
    types: [opened, synchronize]

jobs:
  build:
    runs-on: ubuntu-latest                      # ephemeral, isolated
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: ./gradlew build
```

Option B - if self-hosted is genuinely required (e.g. needs internal
network access to artifactory), use actions-runner-controller (ARC) or
equivalent with EPHEMERAL runners that are torn down after each job,
configure runner-level isolation (no host network, dedicated namespace,
no cached credentials), and restrict the runner label to internal-PR-only
trigger configurations.

## Heuristics

1. **Trigger × runner intersection rule:** Finding requires
   `pull_request` or `pull_request_target` ⨯ `self-hosted` (literal or
   via labels). Either alone is not a finding for this skill.

2. **Org-runner-label rule:** Know your org's self-hosted runner labels - read
   them from the context pack's `context.md` / CI posture rather than assuming.
   Common self-hosted label shapes include `self-hosted`, `arc-runner-set`,
   `*-self-hosted`, and custom actions-runner-controller (ARC) set names. Treat
   any label the pack marks as self-hosted (or any non-GitHub-hosted label) as
   self-hosted unless proven otherwise.

3. **Reusable workflow transitivity:** A `pull_request`-triggered
   workflow that uses a reusable workflow (`uses:
   org/repo/.github/workflows/foo.yml@<ref>`) inherits the callee's
   `runs-on`. Audit the callee.

4. **Ephemeral-runner mitigation:** If the org uses ARC with strict
   ephemeral lifecycle (runner pod torn down between jobs, no persistent
   volumes mounted, no host network), severity drops to medium - the
   persistence vector is closed but cloud-metadata / internal-network
   reach remains.

5. **Cloud-metadata reachability:** Verify whether the runner can reach
   `169.254.169.254` (IMDS), `metadata.google.internal`, or
   `169.254.170.23` (ECS task metadata). If yes - and IMDSv2 is not
   enforced - severity is high.

## False Positive Guidance

- **Self-hosted runner used only on `push` to main / tagged releases** -
  the trigger is privileged-by-default; no PR-supplied code runs there.
  Not a finding (still a hygiene note for review).
- **Self-hosted runner gated by `if: github.event.pull_request.head.repo.fork == false`** -
  only same-repo PRs (which require write access to open) run on the
  runner. Lower severity (the trust boundary is now "anyone with write
  access"); still file as medium if secrets are in scope.
- **ARC with strict ephemeral lifecycle AND restricted egress (NetworkPolicy
  blocks internet, IMDS access disabled)** - the isolation matches
  GitHub-hosted runners closely. Note as informational.
- **Workflow runs only via `workflow_dispatch`** - operator-triggered;
  not a PR vector.

## Remediation Template

1. Switch PR workflows to `runs-on: ubuntu-latest` (or
   `windows-latest` / `macos-latest`) for default GitHub-hosted runners.

2. If internal-network access is required:
   - Confirm an artifactory / package mirror exists that is reachable
     from GitHub-hosted runners over public network (via a private DNS
     and an internal LB with auth). Most artifact stores can be reached
     this way.
   - If not, set up an ARC-managed ephemeral runner pool with: strict
     no-state-between-jobs config, NetworkPolicy blocking egress except
     to the specific internal target, IMDSv2 enforced (or no IMDS), and
     no cached credentials on disk.

3. Add an `actionlint` rule (or org pre-receive hook) that warns on
   `pull_request` triggers with self-hosted runner labels.

4. Audit the existing runner image and host for cached creds, leftover
   `.kube/config`, leftover AWS profiles. Rotate any credentials that
   were available to PR-supplied code in the affected window.

## Operational Priority

- `recurring_pattern` - treat repeat instances of this shape in one
  codebase as a systemic gap, not isolated bugs.
- Escalate to `recurring_fix_failure` if prior remediation on the same
  file or handler was marked resolved and the issue is present again.

## References

- CWE-829
- GitHub docs: self-hosted runner security hardening for public repos
