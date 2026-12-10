# Class 18 - `repository_dispatch` Privilege Escalation

CWE-269 / CWE-345 · Severity: typically High

## What this is

`repository_dispatch` is a GitHub Actions trigger that fires when an external POST is made to `/repos/<owner>/<repo>/dispatches` with a `Authorization: token <PAT>` header. The PAT must have `repo` scope or fine-grained `actions:write`.

```yaml
on:
  repository_dispatch:
    types: [merge-pr, deploy-prod]

jobs:
  do-merge:
    if: github.event.action == 'merge-pr'
    runs-on: ubuntu-latest
    steps:
      - run: gh pr merge "${{ github.event.client_payload.pr_number }}" --auto --squash
```

The trigger payload (`github.event.client_payload`) is set by the API caller and is arbitrary JSON. The workflow runs on the DEFAULT BRANCH with all secrets and the `GITHUB_TOKEN` accordingly.

**Two distinct vulnerability variants:**

## Variant 18a - Untrusted payload reaches sensitive sink

```yaml
on:
  repository_dispatch:
    types: [run-tests]

jobs:
  test:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.client_payload.branch }}     # ← attacker-controlled
      - run: ./test.sh "${{ github.event.client_payload.input }}"     # ← shell injection
```

If a PAT with dispatch scope is leaked (or a malicious developer with dispatch scope), the attacker can POST arbitrary `client_payload` and:
- Check out arbitrary branches (potentially fork branches)
- Inject shell via `client_payload.input`
- Pass arbitrary `merge_method`, `pr_number`, etc.

This is Class 1 (untrusted input → shell) with `client_payload` as the source. The trigger is privilege-asymmetric - the PAT-holder gets full workflow privileges.

## Variant 18b - Cross-workflow privilege escalation

A common pattern: workflow A (e.g., a fork-reachable PR workflow that's been compromised via Class 2) uses its `GITHUB_TOKEN` to dispatch workflow B (a privileged deploy workflow). Workflow B operates on `client_payload` from workflow A - including, potentially, attacker-controlled values from the original PR.

Adnan Khan's actions/runner-images attack chain used this exact technique. The compromised PR workflow had `GITHUB_TOKEN` with `actions: write`. He used it to POST `repository_dispatch` with `type: merge-pr` and `client_payload: { pr_number: <his-PR>, branch_name: <his-branch> }`. The MERGE workflow accepted these inputs and merged his PR using its higher-privilege PAT (`PRAPPROVAL_SECRET`).

Detection signal for 18b: a workflow triggered by `repository_dispatch` that USES A SECRET PAT for sensitive operations, where the payload reaches the operation.

## Why this is tricky

`repository_dispatch` looks SAFE because:
- It's not fork-reachable directly (no fork can POST `dispatches` to your repo without a token).
- The trigger comes from "your own API" - feels like trusted.
- Token holders are typically internal (CI scripts, bot accounts).

But:
- The token can be leaked (Class 14 paths) or stolen via Class 2/4/6.
- ANY workflow with `actions: write` can dispatch - so a low-privilege workflow can escalate to dispatch a high-privilege one.
- The `client_payload` is unauthenticated content from the API caller's perspective - the workflow MUST validate it as untrusted input.

## Detection signals

```bash
# all repository_dispatch triggers
grep -rln "on:.*repository_dispatch\|^\s*repository_dispatch:" <mirror>/

# of those, with client_payload usage
grep -A 30 -r "repository_dispatch" <mirror>/ | \
  grep "client_payload\."

# specifically with checkout of payload-controlled ref
grep -A 30 -r "repository_dispatch" <mirror>/ | \
  grep -E "ref:\s*\${{\s*github\.event\.client_payload\."

# or shell interpolation of payload
grep -A 30 -r "repository_dispatch" <mirror>/ | \
  grep -E "run:.*\${{\s*github\.event\.client_payload\."
```

For each candidate:

1. WHO can dispatch? (Any internal bot, any PAT-holder, any contributor with `actions: write`.)
2. What does the payload reach? (Shell, checkout, github-script - same sinks as Class 1.)
3. What does the workflow do with the result? (Merge, deploy, write to repo, etc.)
4. Are there validation checks on `client_payload` fields? (e.g., regex on `pr_number`, allowlist of `branch_name`.)

## False positives

- `repository_dispatch` workflow that ONLY reads `client_payload` as a label/notification reference (e.g., commenting on a PR with the payload) - Low severity.
- Validation present and strict (`if: github.event.client_payload.branch_name == 'main'`) - mitigated.
- Trigger restricted to specific `types:` AND the workflow only does well-validated operations - Medium at most.

## Mitigations

**Effective**:

- Treat `client_payload` as Class 1 untrusted input. Use env-var indirection:

  ```yaml
  - name: Process payload
    env:
      BRANCH: ${{ github.event.client_payload.branch }}
      PR_NUMBER: ${{ github.event.client_payload.pr_number }}
    run: |
      if ! [[ "$BRANCH" =~ ^[a-zA-Z0-9/_-]+$ ]]; then exit 1; fi
      if ! [[ "$PR_NUMBER" =~ ^[0-9]+$ ]]; then exit 1; fi
      # ... use $BRANCH and $PR_NUMBER
  ```

- Restrict who can dispatch: use fine-grained PATs with specific repo+`actions:write` scope, NOT classic `repo` PATs.
- For inter-workflow dispatch chains, validate `client_payload` schemas at every hop.
- Use environments + required reviewers for high-impact dispatch handlers.

**Ineffective**:

- "It requires a PAT to dispatch, so it's trusted." That PAT can be stolen.
- Restricting `types:` alone - type-filtering doesn't validate payload content.

## Severity

| Setup | Severity |
|---|---|
| `client_payload` → shell + secrets in scope | **High** |
| `client_payload` → checkout ref + build/install | **High** |
| `client_payload` → merge/deploy decision without validation | **High** |
| `client_payload` only used for labeling/logging | **Low** |

## Real-world examples

- Adnan Khan actions/runner-images - the `Merge_pull_request` workflow on `repository_dispatch` with `client_payload.ReleaseBranchName` + `PullRequestNumber`. Combined with stolen `GITHUB_TOKEN` from the self-hosted runner attack, this escalated to org-wide code push.
- Various CI-CD bot orchestration patterns at large orgs

## Tools reference

- No widely-deployed scanner specifically for Class 18 yet
- Manual grep + walk through dispatch chains
- Look in IaC-apply automation and similar bot-orchestration repos
