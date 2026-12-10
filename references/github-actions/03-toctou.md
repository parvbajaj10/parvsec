# Class 3 - TOCTOU via Mutable Ref

CWE-367 · NEW (2025 - GitHub Security Lab Part 4) · Severity: High

## What this is

Label-gated workflows are a common defense pattern for `pull_request_target` and `issue_comment` workflows:

```yaml
on:
  pull_request_target:
    types: [labeled]

jobs:
  build:
    if: contains(github.event.pull_request.labels.*.name, 'safe-to-test')
```

The maintainer reviews the PR, adds the `safe-to-test` label, the workflow runs. Seems safe.

**The vulnerability**: between "label added" and "workflow picks up the latest commit", the attacker force-pushes new malicious commits to the PR head. If the workflow checks out `head.ref` (the branch name - mutable), it gets the malicious commits. If it checks out `head.sha` (the commit hash - immutable, frozen at label time), it gets the reviewed code.

Github Actions exposes both. The vast majority of workflows in the wild use `head.ref` - pattern-matching this is a productive scan.

## Vulnerable pattern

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
          ref: ${{ github.event.pull_request.head.ref }}     # ← MUTABLE
      - run: ./test.sh
```

Attack:
1. Attacker opens benign PR.
2. Maintainer applies `safe-to-test`.
3. Within seconds (the window between webhook → workflow start), attacker force-pushes malicious commit to their branch.
4. Workflow checks out the LATEST commit on `head.ref` - the malicious one.
5. `./test.sh` from malicious code runs with `pull_request_target` privileges.

## Fixed pattern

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
          ref: ${{ github.event.pull_request.head.sha }}     # ← IMMUTABLE
```

`head.sha` is the SHA captured in the webhook payload at the moment the label was added. Force-pushing doesn't change what gets checked out.

## A more subtle variant - `issue_comment` IssueOps

`issue_comment` workflows that operate on a referenced PR have the same TOCTOU surface. Common pattern:

```yaml
on: issue_comment

jobs:
  retest:
    if: github.event.comment.body == '/retest'
    steps:
      - uses: actions/github-script@v7
        id: pr
        with:
          script: |
            const pr = await github.rest.pulls.get({
              owner: context.repo.owner,
              repo: context.repo.repo,
              pull_number: context.issue.number
            });
            return pr.data.head.sha;
      - uses: actions/checkout@v4
        with:
          ref: ${{ steps.pr.outputs.result }}
```

This is BETTER than `head.ref` because the script resolves the SHA at comment time - but there's still a small TOCTOU window between `github.rest.pulls.get` and the actual checkout. In practice this is rarely exploitable; the dangerous pattern is when the workflow re-resolves `pulls.get` later, or stores the PR number and resolves at checkout time.

The cleaner pattern uses `pull_request_target: types: [labeled]` with `head.sha`. Recommend that.

## Detection signals

```bash
# pull_request_target with head.ref checkout
grep -B5 -r "head\.ref" <mirror>/ | grep -B5 "pull_request_target"

# label-gated workflow that uses head.ref instead of head.sha
grep -A 30 -r "contains(github.event.pull_request.labels" <mirror>/ | grep "head\.ref"
```

For each hit, verify:
1. Trigger is `pull_request_target` OR `issue_comment`
2. There's a label-or-comment gate
3. Checkout uses `head.ref` (not `head.sha`)
4. After checkout, code execution occurs

## False positives

- `head.ref` used in a `run: echo "branch: ${{ github.head_ref }}"` step but NOT for checkout - this is Class 1 (shell injection on the branch name), not Class 3 TOCTOU. File under Class 1.
- `head.ref` used in checkout but the workflow only does passive operations (linting, diff, no code execution) - not exploitable as RCE; lower severity.
- A `head.ref` checkout where the surrounding label gate is FALSE on a force-push event - depends on GitHub's specific re-trigger semantics; conservatively flag.

## Severity

| Trigger | Label gate? | head.ref? | Sink? | Severity |
|---|---|---|---|---|
| `pull_request_target` | Yes | Yes | Code exec | **High** |
| `pull_request_target` | No | Yes | Code exec | Critical via Class 2 anyway |
| `issue_comment` | Comment gate | Yes (via PR resolution) | Code exec | **High** |
| Any | Yes | Yes | No code exec (passive) | **Medium** |

## Mitigations

**Effective**: use `head.sha` consistently. For `issue_comment` workflows, resolve the SHA once at the start and pass it through; don't re-resolve.

**Effective**: deployment environments with `required_reviewers` - the WORKFLOW run waits for human approval just before deploy; force-push doesn't change the queued run.

**Ineffective**: shortening the gate→run window. Network delays are not a security boundary; force-pushing takes milliseconds.

**Ineffective**: actor checks at workflow start - `github.actor` doesn't tell you anything about who pushed the new commits.

## Real-world examples

- GitHub Security Lab Part 4 (Jan 2025) - `ActionsTOCTOU` proof-of-concept repo
- Adnan Khan `ActionsTOCTOU` reference repo

## Tools reference

- ActionsTOCTOU (Khan) - demo repo
- CodeQL `js/actions/toctou` - official
- No widely-deployed scanner specifically for Class 3 yet; manual grep + the pattern above is reliable.
