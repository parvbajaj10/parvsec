# Class 10 - Excessive `GITHUB_TOKEN` Permissions

CWE-272 / CWE-269 · OWASP CICD-SEC-5 · Severity: typically Medium; High when combined with another vuln

## What this is

Every workflow run gets a `GITHUB_TOKEN` (also accessible as `secrets.GITHUB_TOKEN` or `github.token`). The token is a short-lived `ghs_…` PAT scoped to the repository.

The token's PERMISSIONS depend on:

1. The org/repo's "Workflow permissions" setting:
   - **Read repository contents and packages permissions** (recommended, default for new orgs)
   - **Read and write permissions** (legacy default, still in use for older orgs)
2. The workflow file's explicit `permissions:` block (overrides the org default).

GitHub changed the default on Feb 2 2023 - orgs created BEFORE that date default to write tokens; orgs created AFTER default to read.

**The vulnerability**: when the token has write permissions and the workflow has ANY untrusted-code-execution path (Class 1, 2, 4, 6), the token can be used to:

- Push to branches
- Create/modify tags (move release tags)
- Create releases, including draft releases that look official
- Trigger other workflows via `repository_dispatch`
- Approve and merge pull requests (if "Allow GitHub Actions to approve PRs" is on)
- Delete release workflow logs to hide evidence (`DELETE /repos/.../actions/runs/<id>`)

## Token permission scopes

Full list from the GitHub docs. Each can be `read`, `write`, or `none`:

- `actions` - workflow runs (cancel, rerun, read logs)
- `attestations` - build attestations
- `checks` - check runs (CI status display)
- `contents` - repo contents (push, branches, tags, releases, files)
- `deployments` - deployments + environments
- `discussions` - GitHub Discussions
- `id-token` - OIDC tokens (Class 13)
- `issues` - issues + labels
- `models` - GitHub Models API
- `packages` - GitHub Packages
- `pages` - GitHub Pages
- `pull-requests` - PRs (create, comment, close)
- `repository-projects` - projects
- `security-events` - code scanning + secret scanning
- `statuses` - commit statuses

## Vulnerable patterns

### 10a - Missing permissions block + legacy org default

```yaml
on: pull_request_target
# no permissions: block
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm install                            # ← attacker code, write token by default
```

If the org was created before Feb 2 2023, the token has write to contents, packages, pull-requests, etc. Combined with pwn-request (Class 2) → tag retargeting, malicious release, write to default branch (with branch protections bypassed if Actions are exempt).

Check the org creation date. For orgs created before 2 Feb 2023 the default
token permission is read/write, so a missing `permissions:` block means
write-by-default.

### 10b - Explicit `permissions: write-all`

```yaml
permissions: write-all
```

Or:

```yaml
permissions:
  contents: write
  packages: write
  pull-requests: write
  actions: write
  # etc.
```

Explicit grant of broad scope. Often legacy boilerplate.

### 10c - Permissive at workflow level when only one job needs it

```yaml
permissions:
  contents: write              # ← whole workflow gets write

jobs:
  test:                        # ← test job doesn't need write but has it
    permissions:               # ← (per-job permissions would scope better)
```

Best practice: declare permissions at workflow level as `read-all` and elevate per-job:

```yaml
permissions: read-all

jobs:
  test:
    # uses workflow-level read-all
    steps: [...]
  release:
    permissions:
      contents: write
      packages: write
    steps: [...]
```

### 10d - `pull-requests: write` on a fork-reachable trigger

Particularly dangerous combo: `pull_request_target` + `pull-requests: write` allows malicious PR contents to bot-approve/merge themselves (limited by the "Allow GitHub Actions to approve PRs" setting, but if that's on…).

### 10e - `actions: write` allows log tampering

Token can delete run logs (the famous Adnan Khan move on actions/runner-images). Useful for attackers wanting to clean up evidence. Detection: any workflow that explicitly grants `actions: write` without need.

## Detection signals

```bash
# missing permissions block
for f in <mirror>/**/*.yml <mirror>/**/*.yaml; do
  if ! grep -q "^permissions:" "$f"; then
    echo "NO-PERMISSIONS-BLOCK: $f"
  fi
done

# explicit write-all
grep -l "permissions:\s*write-all" <mirror>/

# any write-scoped permission
grep -E "^\s+(contents|packages|pull-requests|deployments|releases|actions|statuses):\s*write" <mirror>/
```

Check whether `permissions:` blocks are present at workflow level. Missing
block plus a legacy org default is effectively write-all.

## False positives

- Workflow only triggers on `push` to default branch AND only authorized contributors can push there → write token is appropriate.
- `pull-requests: write` is required for a "comment on PR with CI results" workflow - but only if the workflow is locked to maintainer triggers (not fork-reachable). Verify.
- `contents: write` is required for deploy/release workflows - verify the trigger is `release: types: [published]` or `workflow_dispatch` (maintainer-gated), not a fork-reachable trigger.
- A workflow that explicitly drops `permissions: {}` for a `pull_request_target` job but escalates ONLY within a separate job that's gated on `head.repo.full_name == github.repository` - mitigated.

## Mitigations

**Effective**:

- Set workflow-level `permissions: read-all` (or specific `permissions: { contents: read }`) and elevate per-job.
- Set org-level default to "Read repository contents and packages permissions".
- For workflows that need NO permissions: `permissions: {}`.
- Use environment-based approval gates for write operations (`environments:` with `required_reviewers`).

**Ineffective**:

- Restricting via `if:` expressions - the token is created before the step runs; the permission is already on the runner.
- "Trusting the workflow code" - point is to limit blast radius if exploited.

## Severity

| Setup | Severity |
|---|---|
| Workflow has Class 1/2/4/6 + write token + reachable secrets | Upgrade the OTHER class to Critical |
| Workflow has write token + no other vuln (defense-in-depth issue) | **Medium** |
| Missing `permissions:` block + pre-Feb-2023 org + fork-reachable trigger | **High** (latent - only needs one of the OTHER classes to chain) |
| `permissions: write-all` explicit | **Medium** |
| Per-job permissions cleanly scoped | Not a finding |

## Companion to other classes

This class is usually NOT the most severe - it's a multiplier. Pwn-request (Class 2) + read-only token = High. Pwn-request + write token = Critical. The verifier should record the token scope as part of the OTHER finding's Verification section, and file Class 10 as a separate Medium finding for "hardening" recommendations when no other class fires.

## Real-world examples

- Adnan Khan actions/runner-images - used `contents: write` to delete logs
- Microsoft confidential-sidecar-containers - Praetorian; write token used to push to feature branch
- Any "release" workflow that's `pull_request_target` triggered with `contents: write`

## Tools reference

- OpenSSF Scorecards - `Token-Permissions` check
- Salesforce CI/CD best practices doc - explicit recommendation to set `read-all` default
- `octoscan` - flags missing permissions blocks
