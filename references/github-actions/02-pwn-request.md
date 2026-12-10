# Class 2 - Pwn-Request (`pull_request_target` with PR-head checkout)

CWE-94 · OWASP CICD-SEC-4 · Severity: typically Critical

## What this is

`pull_request_target` was introduced to allow workflows on PRs to access secrets and write tokens - for legitimate uses like commenting on the PR or applying labels. By design, the workflow file used is the one on the BASE branch (not the PR head), so a malicious PR cannot modify the workflow itself.

**The vulnerability**: workflows that *also* check out the PR head AND run build/install/test commands against it. The base workflow file is "trusted", but the code it executes (after checkout) is the attacker's. Combined with `pull_request_target`'s privilege (secrets + write token), this is RCE in the privileged context.

## Trigger model

| Trigger | Code from | Secrets | Write token | First-time PR approval |
|---|---|---|---|---|
| `pull_request` | merge commit (PR head + base) | NO (for forks) | NO (for forks) | YES |
| `pull_request_target` | BASE branch workflow | YES | YES | **NO** (works immediately) |
| `workflow_run` | default branch | YES | YES | N/A |
| `issue_comment` | default branch | YES | YES | NO |
| `pull_request` (same-repo) | branch | YES | YES | N/A |

`pull_request_target` runs IMMEDIATELY on a fork PR - the first-time-contributor approval gate does NOT apply. That's a critical distinguishing fact.

## Vulnerable pattern

```yaml
# vulnerable
on: pull_request_target

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v4
      with:
        ref: ${{ github.event.pull_request.head.sha }}    # PR head
    - run: npm install        # ← attacker's package.json, preinstall script, postinstall script
    - run: npm test           # ← attacker's test files
    - uses: completely/fakeaction@v2
      with:
        arg1: ${{ secrets.supersecret }}
```

The attacker controls everything after `checkout`: `package.json`, scripts, deps, code. They get RCE on the runner with the base repo's secrets and a write token.

## Variants

### 2a - Explicit head checkout

The most common form. Look for any of these refs on `actions/checkout` under a `pull_request_target` trigger:

```yaml
ref: ${{ github.event.pull_request.head.sha }}
ref: ${{ github.event.pull_request.head.ref }}
ref: ${{ github.event.pull_request.merge_commit_sha }}
ref: refs/pull/${{ github.event.pull_request.number }}/merge
ref: refs/pull/${{ github.event.pull_request.number }}/head
repository: ${{ github.event.pull_request.head.repo.full_name }}
```

### 2b - `persist-credentials: true` (default) leaks token to disk

Even if no build runs, `actions/checkout` defaults to writing the `GITHUB_TOKEN` to `.git/config` via `extraheader`. Any subsequent step (including ones added by a malicious PR's build) can read it. Mitigated by `with: persist-credentials: false`.

### 2c - Local action checkout (Apache Doris)

```yaml
- uses: actions/checkout@v3
  with:
    ref: ${{ github.event.pull_request.head.sha }}
- uses: ./.github/actions/action-sh-checker      # ← local action from PR head
```

The local action's source is in the checked-out PR - attacker controls its `action.yml` and any scripts it calls. Equivalent to running PR code.

### 2d - Non-default-branch vulnerabilities (Synacktiv)

`pull_request_target` workflows on release / feature branches that have been fixed on `main` but not backported. Detection: when you find a fix on `main`, check other branches for the same workflow path. Especially relevant for repos with long-lived release branches (e.g. `release-v0.4.7`, `branch-deltalake`).

### 2e - Broken-but-not-vulnerable variant

```yaml
on: [push, pull_request_target]    # default checkout, no head ref
jobs:
  build:
    steps:
      - uses: actions/checkout@v2
      - run: /bin/bash ./build.sh
```

This checks out the BASE branch (the default for `pull_request_target`), so `./build.sh` is the base's script - NOT attacker-controlled. The workflow is broken (doesn't actually test the PR) but not vulnerable. Note in Verification "broken-but-not-vulnerable variant" and move on; don't file as exploitable.

### 2f - Class 1 chained from `pull_request_target`

Even without an explicit checkout, a `run: echo "${{ github.head_ref }}"` under `pull_request_target` is Critical - branch-name injection in privileged context. This overlaps Class 1; file under whichever has the more concrete sink line.

## Detection signals

```bash
grep -A 20 -r "pull_request_target" <mirror>/ | \
  grep -E "(actions/checkout.*ref:.*head\.(sha|ref|label)|npm install|pip install|gradle|yarn|make|setup\.py|uses:\s*\./)"
```

Look for the combination:

1. `on: pull_request_target` (often with `types: [opened, synchronize, reopened]`)
2. `actions/checkout` with a `ref:` referencing the PR head
3. A build/install/test/script-execution step AFTER the checkout

All three together = pwn-request. The checkout alone, without a subsequent execution, is Class 2b at worst.

## False positives

- `pull_request_target` + checkout WITHOUT a head ref → checks out base, not vulnerable
- `pull_request_target` + checkout of head + ONLY passive operations (e.g., grep, diff, format check, file-list inspection) → not vulnerable
- `pull_request_target` + label gate where the label is added by maintainers only AND `head.sha` is used (not `head.ref`) → mitigated; but flag for Class 3 TOCTOU if `head.ref` is used
- A workflow that explicitly compares `head.repo.full_name == github.repository` at the JOB level - same-repo PRs only, fork PRs blocked. This is effective IF it's the first thing checked and IF it's at job-level not step-level.

## Mitigations - effective

```yaml
on: pull_request_target

jobs:
  fork-source-check:
    runs-on: ubuntu-latest
    if: github.event.pull_request.head.repo.full_name == github.repository
    steps:
      # ... only same-repo PRs reach here
```

Or split into the unprivileged-pull_request + privileged-workflow_run pattern (see Class 4 for the artifact-poisoning caveats there).

Or use label-gating with `head.sha` (immutable):

```yaml
on:
  pull_request_target:
    types: [labeled]

jobs:
  build:
    if: contains(github.event.pull_request.labels.*.name, 'safe-to-test')
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}   # SHA, not ref - see Class 3
```

## Mitigations - ineffective

- Approval gating via `environments:` - once `pull_request_target` runs, the secrets are in the runner; environment approval only gates DEPLOY steps, not the runner having the secrets.
- Repository checks at step level - too late if earlier steps already pulled PR head.
- First-time-contributor approval - does NOT apply to `pull_request_target`.
- Branch protection rules - orthogonal; protection is on the base branch, doesn't gate PR triggers.

## Severity

| Permissions / Secrets | Severity |
|---|---|
| Write token + secrets (incl. npm/PyPI/AWS/etc.) | **Critical** |
| Write token, no third-party secrets | **Critical** |
| Read token, secrets present | **High** |
| Read token, no secrets (Class 2b only - disk token grab) | **Medium** |

## Real-world examples

| Project | Repo | Notes |
|---|---|---|
| Microsoft confidential-sidecar-containers | `push_encfs_image.yml` | Praetorian disclosure; Azure creds stolen |
| Microsoft gpt-review | various | Tag retargeted; downstream `SynapseML` affected |
| Tinder ESLint Logstash | various | Tinder Workflow Auditor finding |
| Apache Doris | `code-checks.yml` on `branch-deltalake` | Class 2c local-action checkout variant |
| Cypress | `semantic-pull-request.yml` | npm install variant |
| Excalidraw | `autorelease-preview.yml` | issue_comment-triggered variant |
| AutoGPT | `ci.yml` on `release-v0.4.7` | Class 2d non-default-branch variant |
| Azure bicep-registry-modules | `fork-on-push-brm-generate.yml` | Repo-jacking adjacent |

## Tools reference

- `gato` (Praetorian) - pipeline enumeration; detects pwn-request candidates
- `octoscan` (Synacktiv) - static scan
- GitHub code search: `/echo.*\{\{\s*github.event.pull_request.(body|title|head.ref|head.label)\s*\}\}/ AND /on:\s*\n*pull_request_target/ lang:yaml path:/^.github\/workflows\// NOT is:fork`
