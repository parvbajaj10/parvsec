---
name: pull-request-target-secrets-checkout
description: >-
  Detects the canonical GitHub Actions privileged-checkout-of-attacker-code
  pattern: a workflow triggered on `pull_request_target` (which runs
  with secrets in scope) that ALSO checks out the PR head (attacker
  code) via `actions/checkout` with an explicit `ref:` referring to the
  PR ref/HEAD, then executes that attacker code in the privileged
  context. Reading the PR head while having secrets attached is the
  documented GHA failure mode. Grounded in the
  the documented `pull_request_target` pwn-request failure mode.
version: "1.0.0"
status: "active"
cwe: ["CWE-1357", "CWE-829", "CWE-269"]
reviewer_lane: "dependency-reviewer"
applicable_languages: ["yaml"]
language_agnostic: true   # authz/business-logic reasoning is not syntax-bound
applicable_frameworks: ["github-actions"]
applicable_repos: ["all"]
provenance: "generic"
---

# `pull_request_target` + checkout PR head + secrets

## What This Checks

A `.github/workflows/*.yml` workflow that:

1. Triggers on `pull_request_target` (NOT `pull_request`), AND
2. Uses `actions/checkout` with an explicit `ref:` pointing at the PR's
   head - `github.event.pull_request.head.sha`,
   `github.event.pull_request.head.ref`,
   `refs/pull/${{ github.event.number }}/merge`, or similar, AND
3. Has access to repository secrets (via `secrets:` keyword, `env:`
   referencing `secrets.X`, or implicit `GITHUB_TOKEN` if the workflow
   then runs scripts that can read it from `env.GITHUB_TOKEN`), AND
4. Executes code from the PR (npm scripts, gradle, shell, custom
   composite actions inside the PR tree, etc.).

`pull_request_target` is GitHub's "trusted" trigger - it runs from the
PR's base ref with secrets attached. `actions/checkout` with no
explicit `ref:` checks out the base, which is safe. Explicitly checking
out the PR head re-introduces attacker code into the trusted context,
defeating the entire safety design.

## Background

GitHub's own documentation calls this out as a critical anti-pattern:
> Using `pull_request_target` along with an explicit checkout of an
> untrusted PR is potentially unsafe.

A representative instance is a PR build that
workflow had been re-enabled with secrets and untrusted code. The
broader pattern is well-known and is the basis for several past
high-profile supply-chain incidents (a 2022 incident involving
typosquatted PR contributions to a public OSS repo).

## Detection Pattern

### Source

A PR opened by an external (or internal but lower-privileged)
contributor whose head ref contains an arbitrary edit (modified
package.json, modified npm postinstall, modified gradle build, modified
shell script).

### Sink

The workflow job runs the PR's modified code in the same context as
secrets - exfiltration is one curl call away.

### Code Patterns to Search For

```bash
# 1. Find all workflows triggered by pull_request_target
grep -rEnB1 -A5 '^on:|^\s*pull_request_target:' .github/workflows/ --include='*.yml'

# 2. For each, look for checkout with an explicit PR-ref input
grep -rEnB1 -A6 'pull_request_target' .github/workflows/ --include='*.yml' \
  | grep -E 'actions/checkout|ref:\s*\${{\s*github\.event\.(pull_request|number)|ref:\s*refs/pull/'

# 3. Cross-check: same workflow accesses secrets
grep -rEnB1 -A60 '^\s*pull_request_target' .github/workflows/ --include='*.yml' \
  | grep -E 'secrets\.|env:.*SECRET|env:.*TOKEN|env:.*PASSWORD'

# 4. Look for scripts that execute PR-supplied content
grep -rEnA40 'pull_request_target' .github/workflows/ --include='*.yml' \
  | grep -E 'npm install|npm ci|yarn install|pnpm install|gradle|mvn |bash -c|./scripts/|run:.*\$\{\{\s*github\.event\.pull_request'
```

### Example - Vulnerable Code

```yaml
# .github/workflows/build-and-test.yml - VULNERABLE
name: build-and-test
on:
  pull_request_target:                         # runs with secrets
    types: [opened, synchronize]

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          ref: ${{ github.event.pull_request.head.sha }}    # ← attacker's code
      - name: Install
        run: npm ci                                          # ← runs attacker's postinstall
        env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}                # ← secret in scope
      - name: Slack notify
        env:
          SLACK_BOT_TOKEN: ${{ secrets.SLACK_BOT_TOKEN }}    # ← second secret in scope
        run: ./scripts/notify.sh                             # ← scripts/ comes from the PR
```

The attacker's PR can modify `scripts/notify.sh` or any package's
`postinstall` script to exfiltrate `$NPM_TOKEN` and `$SLACK_BOT_TOKEN`
via a single `curl` call.

### Example - Fixed Code

Option A - use `pull_request` (the unprivileged trigger):

```yaml
on:
  pull_request:                                # runs WITHOUT secrets for forked PRs
    types: [opened, synchronize]
```

Option B - keep `pull_request_target` for build status but NEVER check
out the PR head; instead use `actions/labeler`-style metadata-only
workflows that don't execute PR code:

```yaml
on:
  pull_request_target:
    types: [opened, synchronize]

jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/labeler@<sha>           # only consumes PR metadata, doesn't execute PR code
```

Option C - split into two workflows. A `pull_request_target` workflow
does ONLY label/comment work with no checkout. A separate `pull_request`
workflow runs the actual build without secrets, posting results as a
status check, or via the `workflow_run` event from the first workflow
(carefully reviewed).

## Heuristics

1. **Trigger rule:** `on: pull_request_target` ALONE is not a finding.
   The finding requires `pull_request_target` + explicit PR-head
   checkout + secrets in the same job.

2. **Implicit-checkout rule:** `actions/checkout` with NO `ref:` checks
   out the BASE ref under `pull_request_target` (safe). The finding
   requires an explicit `ref:` set to a PR head expression.

3. **Secret-scope rule:** Confirm the job has secrets in scope.
   `secrets.X` references anywhere in the job tree count. If no secrets,
   severity drops to medium (still risky - `GITHUB_TOKEN` is still
   present and may have write scope).

4. **PR-code-execution rule:** If the job only inspects PR metadata
   (file paths, labels, title) without executing PR-supplied scripts,
   the finding is informational. Execution paths to check: `npm/yarn/pnpm
   install` (postinstall scripts), `gradle/mvn` (build scripts),
   `bash -c` / `./scripts/`, custom composite actions referenced via
   relative path.

5. **`workflow_run` chain rule:** If a `workflow_run`-triggered job
   downloads artifacts from a `pull_request`-triggered job and acts on
   them, the same TOCTOU concern applies - artifact content is
   attacker-controlled but the consumer runs with secrets. Flag as
   medium-high.

## False Positive Guidance

- **Workflows triggered only by `pull_request`** (not `pull_request_target`) -
  these run WITHOUT secrets for forked PRs by default. Not a finding
  unless the workflow elevates to a secret-scoped child job.
- **Workflows that explicitly use the BASE ref** - `ref:
  ${{ github.event.pull_request.base.sha }}` is the safe analog. Not a
  finding.
- **`pull_request_target` jobs with NO checkout step at all** - purely
  metadata-driven labeling / commenting. Lower severity. Note as
  informational.
- **PR comes from a trusted internal contributor with restricted token
  scope** - if the org enforces "approve from maintainers" on PRs from
  outside collaborators, that's a defence-in-depth control but does not
  eliminate the risk (maintainer accounts get compromised, internal PRs
  can be malicious). Note the control; don't downgrade below medium.

## Remediation Template

1. If the workflow's only goal is to label / comment / status-check the
   PR, switch trigger to `pull_request` (or keep `pull_request_target`
   but remove the explicit head checkout AND any step that executes PR
   code).

2. If the workflow needs to BUILD the PR, split into two workflows:
   - A `pull_request` workflow that does the build (no secrets,
     untrusted-code-safe).
   - A `pull_request_target` workflow that only consumes metadata
     (PR title, labels, list of changed files via
     `actions/changed-files`) and posts the status check.

3. Where secret access is genuinely required AND a build of the PR is
   required, restrict via `permissions:` keyword to the minimum scopes,
   and consider an `environment:` with required approvers so a maintainer
   has to approve every untrusted-PR build.

4. Add a CI lint (e.g. via `actionlint`) that warns on this combination.

## Operational Priority

- `recurring_pattern` - treat repeat instances of this shape in one
  codebase as a systemic gap, not isolated bugs.
- `live_incident` if a secret-token rotation log shows recent
  unexpected use of these secrets.

## References

- CWE-829: Inclusion of Functionality from Untrusted Control Sphere
- GitHub Security Lab: 'Preventing pwn requests'
