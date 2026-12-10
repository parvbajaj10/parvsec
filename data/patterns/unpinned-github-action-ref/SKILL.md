---
name: unpinned-github-action-ref
description: >-
  Detects GitHub Actions `uses:` directives that reference an upstream
  action by a mutable ref (`@main`, `@master`, `@v1`, `@v2`, named
  branches, semver-style major-version tags) instead of a 40-char SHA
  pin. Mutable refs let an attacker who compromises (or who has push
  rights to) the upstream repo silently inject code into every org CI
  job that pins to that ref. Widely documented in GitHub's own
  third-party-action guidance and in supply-chain incident write-ups. Compounds
  with `pull-request-target-secrets-checkout` when the targeted job
  also exposes secrets.
version: "1.0.0"
status: "active"
cwe: ["CWE-1357", "CWE-829", "CWE-494"]
reviewer_lane: "dependency-reviewer"
applicable_languages: ["yaml"]
language_agnostic: true   # authz/business-logic reasoning is not syntax-bound
applicable_frameworks: ["github-actions"]
applicable_repos: ["all"]
provenance: "generic"
---

# Unpinned GitHub Actions ref

## What This Checks

`.github/workflows/*.yml` and `action.yml` files where a `uses:` directive
references a third-party (or first-party but composite) action by a
mutable ref:

- `uses: ExampleCorp/api-tests@main`
- `uses: actions/checkout@v4`     (mutable major-version tag - Renovate / Dependabot can update without code review on some configs)
- `uses: org/action@master`
- `uses: org/action@develop`
- `uses: org/action@some-branch-name`

Acceptable:

- `uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11   # v4.1.1`
  (full 40-char SHA pin with a human-readable comment)

The SHA pin is the only ref that GitHub itself treats as immutable. Any
non-SHA ref can be re-pointed by the upstream maintainer (or attacker
who briefly controls the upstream account) AFTER the original code
review - silently changing what your CI job runs.

## Background

This shape recurs across CI workflows in the
repos. The most concerning is the `ExampleCorp/api-tests@main`
reference, because it is internal-org but still mutable, and the CI
job that uses it has access to `CI-ORCHESTRATOR_PASSWORD`, `GIT_ACCESS`, and
`SLACK_BOT_TOKEN` - a compromise of `api-tests` (or its `main` branch)
lets an attacker pull those secrets directly out of CI.

This is the same vector behind the well-known 2022 tj-actions/changed-files
incident and dozens of similar supply-chain incidents.

## Detection Pattern

### Source

A `uses: org/repo@<ref>` line in a workflow or composite action file.

### Sink

The job that uses the action - particularly if the same job has access
to repository secrets (`secrets:` keyword in env, or `with:` passing
secrets through).

### Code Patterns to Search For

```bash
# 1. All uses: directives in workflows
grep -rEn '^\s*-?\s*uses:\s*\S+@\S+' .github/ --include='*.yml' --include='*.yaml'

# 2. Filter to mutable refs (anything that's not a 40-char SHA)
grep -rEn '^\s*-?\s*uses:\s*[^@]+@(main|master|develop|v[0-9]+(\.[0-9]+)?|latest|HEAD|[a-zA-Z][a-zA-Z0-9_-]*)\s*$' \
  .github/ --include='*.yml' --include='*.yaml'

# 3. Inverse - SHA-pinned uses (these are the SAFE ones; useful for sibling
# comparison to demonstrate the repo's pinning norm)
grep -rEn '^\s*-?\s*uses:\s*\S+@[a-f0-9]{40}' .github/ --include='*.yml'

# 4. Check action.yml files (composite actions) - same patterns
grep -rEn '^\s*-?\s*uses:\s*\S+@\S+' . --include='action.yml' --include='action.yaml'

# 5. Cross-check secrets exposure in the same job
grep -rEnB30 '^\s*-?\s*uses:.*@(main|master|develop|v[0-9])' .github/ --include='*.yml' \
  | grep -E 'secrets\.|env:.*SECRET|env:.*TOKEN|env:.*PASSWORD'
```

### Example - Vulnerable Code

```yaml
# .github/workflows/api-tests.yml - VULNERABLE
jobs:
  run-api-tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4              # mutable major-version tag
      - uses: ExampleCorp/api-tests@main      # mutable branch - internal but still mutable
        with:
          CI-ORCHESTRATOR_PASSWORD: ${{ secrets.CI-ORCHESTRATOR_PASSWORD }}
          GIT_ACCESS: ${{ secrets.GIT_ACCESS }}
          SLACK_BOT_TOKEN: ${{ secrets.SLACK_BOT_TOKEN }}
      # ↑ Any change merged to ExampleCorp/api-tests:main runs with
      # these three secrets next time this workflow fires.
```

### Example - Fixed Code

```yaml
jobs:
  run-api-tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11   # v4.1.1
      - uses: ExampleCorp/api-tests@7a3c2f8e9b1d4c5e6f7a8b9c0d1e2f3a4b5c6d7e   # 2026-04-15 - sha pin of main HEAD at the time of review
        with:
          CI-ORCHESTRATOR_PASSWORD: ${{ secrets.CI-ORCHESTRATOR_PASSWORD }}
          GIT_ACCESS: ${{ secrets.GIT_ACCESS }}
          SLACK_BOT_TOKEN: ${{ secrets.SLACK_BOT_TOKEN }}
```

Renovate / Dependabot can be configured to bump SHA pins through PRs,
giving you the same maintenance ergonomics as `@v1` without the silent-mutation risk.

## Heuristics

1. **Ref shape rule:** Any `uses:` ending in a branch name, a `v<N>` or
   `v<N>.<M>` semver tag, or any non-SHA identifier is a candidate. Only
   a 40-char hex SHA is an acceptable pin.

2. **Secret-exposure compounds:** When the same job also references
   `secrets.X` or passes secrets through `with:`, severity is high. When
   the job is read-only / no secrets, severity is medium.

3. **First-party vs third-party:** Internal-org actions (`ExampleCorp/*`,
   org-private repos) are STILL findings - a compromised maintainer
   account or a stale token with push rights to that repo is the same
   attack vector. Don't downgrade because the repo "is ours".

4. **Reusable workflows:** `uses: org/repo/.github/workflows/foo.yml@<ref>`
   is the same pattern and is in scope. Reusable workflows execute
   arbitrary code with the caller's secrets visible if `secrets: inherit`
   is set.

5. **Composite actions:** `action.yml` files in this repo or others may
   themselves reference upstream actions with mutable refs. Audit
   transitively.

## False Positive Guidance

- **`uses: ./.github/actions/foo`** - local action references (relative
  path within the same repo) are not third-party and not a finding. The
  code is checked out into the same workspace.
- **`uses: docker://image:tag`** - Docker references in workflows are a
  separate concern (handled by image-pinning hygiene); not this skill's
  lane. Note as informational.
- **Test/draft workflows under `.github/workflows/_drafts/`** with no
  `on:` trigger - not currently active. File at informational.
- **Workflows triggered only by `workflow_dispatch` with no secrets** -
  the operator who fires the workflow is implicitly authorised, and the
  blast radius is limited if no secrets are exposed.

## Remediation Template

For each unpinned `uses:` directive:

1. Resolve the current commit SHA for the intended ref:
   ```bash
   gh api repos/<owner>/<repo>/git/ref/heads/main --jq .object.sha
   # or for a specific tag:
   gh api repos/<owner>/<repo>/git/ref/tags/v4 --jq .object.sha
   ```
2. Replace the ref with the SHA and add a trailing comment noting the
   original ref and the date of pinning:
   ```yaml
   - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11   # v4.1.1 (pin to a full 40-char SHA)
   ```
3. Enable Renovate's `pinDigests: true` (or Dependabot's
   `target-branch + commit-message-prefix` workflow) so future updates
   come as reviewable PRs that bump the SHA.
4. Add a CI lint that fails the PR if any new `uses:` line introduces a
   non-SHA ref. The org may already have this in the repo-wide pre-commit
   pipeline - confirm before recommending.

## Operational Priority

- `recurring_pattern` - treat repeat instances of this shape in one
  codebase as a systemic gap, not isolated bugs.
- `recent_incident` if the unpinned ref points at a recently-modified
  upstream branch.

## References

- CWE-1357: Reliance on Insufficiently Trustworthy Component
- CWE-829
- GitHub docs: using third-party actions securely
