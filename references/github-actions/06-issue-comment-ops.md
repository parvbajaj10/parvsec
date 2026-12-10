# Class 6 - `issue_comment` IssueOps

CWE-78 / CWE-345 · OWASP CICD-SEC-4 · Severity: typically Critical when secrets reachable

## What this is

"IssueOps" pattern - operators trigger CI actions by commenting on a PR or issue. Common at scale: `/retest`, `/deploy`, `/lgtm`, `@bot trigger release`. The pattern is convenient but the trigger model is dangerous:

- `issue_comment` is triggered by ANY comment on ANY issue/PR by ANY user - no first-time-contributor approval gate, no fork restriction.
- The workflow file used is the one on the DEFAULT BRANCH (like `pull_request_target`).
- The workflow gets the BASE repo's secrets and write token.

So: any GitHub user who can comment (effectively, any GitHub user, since most projects allow comments) can trigger a privileged workflow.

## Two vulnerability sub-classes

### 6a - Comment body in shell

```yaml
on: issue_comment
jobs:
  process:
    if: startsWith(github.event.comment.body, '/deploy')
    steps:
      - name: Parse target
        run: |
          TARGET=$(echo "${{ github.event.comment.body }}" | awk '{print $2}')
          # ↑ shell injection - Class 1 in disguise
```

This is Class 1 (untrusted input → shell injection) with a particularly dangerous trigger. The body is fully attacker-controlled. Any single quote, backtick, or `$()` in the comment becomes shell execution.

### 6b - PR checkout from issue comment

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
          ref: ${{ steps.pr.outputs.result }}    # PR head
      - run: npm install                          # PR code runs
```

Equivalent to Class 2 (pwn-request) but triggered by a comment instead of a PR event. Often missed by reviewers because `issue_comment` doesn't look like a "PR trigger".

Combined with Class 3 (TOCTOU): if the workflow uses `head.ref` instead of `head.sha`, and there's any delay between comment and checkout, the attacker can force-push.

## Ineffective mitigations - call these out explicitly

GitHub Security Lab Part 4 enumerates three patterns commonly used as gates but which DO NOT work:

**1. Actor checks:**

```yaml
if: github.actor == 'maintainer-bob' || contains(fromJson('["alice","bob"]'), github.actor)
```

`github.actor` is the actor of the triggering event (the commenter). An attacker who can comment can match this. But more importantly - see Class 17 - there are multiple identity contexts and `github.actor` is the LAST actor in the chain, not the author of any specific code.

**2. Date checks:**

```yaml
if: github.event.comment.created_at > github.event.pull_request.head_commit.timestamp
```

Comparing timestamps to verify "comment is newer than head commit". GitHub has no reliable way to know when a commit was pushed (vs. authored); commit timestamps are forgeable. Useless.

**3. Repository checks:**

```yaml
if: github.repository_owner == 'example-org'
```

`issue_comment` workflows ALWAYS run in the base repo's default-branch context. The check returns true for fork PRs too. Useless.

## Effective mitigation patterns

**Label gates with `pull_request_target: types: [labeled]`** - see Class 3:

```yaml
on:
  pull_request_target:
    types: [labeled]

jobs:
  build:
    if: contains(github.event.pull_request.labels.*.name, 'safe-to-test')
```

The labeled-activity event PAYLOAD includes the latest commit SHA - no need to resolve via API, no TOCTOU window. Use `head.sha` for checkout.

**Author-association gate:**

```yaml
if: |
  github.event.comment.author_association == 'OWNER' ||
  github.event.comment.author_association == 'MEMBER' ||
  github.event.comment.author_association == 'COLLABORATOR'
```

This is server-side: `author_association` is computed by GitHub based on org/repo membership at the moment of the comment. Cannot be spoofed by the commenter. Effective for restricting `issue_comment` to trusted users.

Valid values: `OWNER`, `MEMBER` (org member), `COLLABORATOR` (repo collaborator), `CONTRIBUTOR` (has merged commits), `FIRST_TIMER`, `FIRST_TIME_CONTRIBUTOR`, `MANNEQUIN`, `NONE`.

For public-comment IssueOps, restrict to `OWNER`/`MEMBER`/`COLLABORATOR`.

**Concurrency cancel:**

```yaml
concurrency:
  group: deploy-${{ github.event.issue.number }}
  cancel-in-progress: true
```

Limits the value of TOCTOU but doesn't replace `head.sha`.

## Detection signals

```bash
# all issue_comment workflows
grep -l -r "on:\s*issue_comment\|on:\s*\[.*issue_comment" <mirror>/

# those with shell interpolation of comment body
grep -A 50 -r "issue_comment" <mirror>/ | \
  grep -E "(github\.event\.comment\.body|run:.*\$\{\{)"

# those with PR-head checkout
grep -A 60 -r "issue_comment" <mirror>/ | \
  grep -E "(pull_request_target|pulls\.get|head\.sha|head\.ref)"
```

For each candidate:
1. What gate exists at job/step level?
2. Is it actor-based (broken), date-based (broken), or author-association-based (effective)?
3. Does the comment body interpolate into shell? (6a)
4. Does the workflow check out a PR head? (6b)
5. What secrets / token permissions are in scope?

## False positives

- `issue_comment` workflow that ONLY posts a follow-up comment via `actions/github-script` with no shell interpolation and no checkout - Low severity (still has secrets, still has write token, but no clear sink). Often used for "thank you for opening this issue" bot replies. Mark as Informational unless permissions are write.
- `if: github.event.issue.pull_request` check - restricts to PR-comments only; doesn't gate user identity.
- `author_association` gate restricted to `OWNER`/`MEMBER`/`COLLABORATOR` AND `head.sha` used for checkout - mitigated.

## Severity

| Pattern | Severity |
|---|---|
| Body in shell + no author gate + write token + secrets | **Critical** |
| Body in shell + no author gate + read token + secrets | **High** |
| PR checkout + no author gate + build/install + write token | **Critical** |
| PR checkout + author gate present but `head.ref` (TOCTOU) | **High** (Class 6 + Class 3) |
| Comment trigger but no shell sink and no checkout | **Informational** (still flag - pattern is dangerous) |

## Real-world examples

| Project | Workflow | Notes |
|---|---|---|
| excalidraw/excalidraw | `autorelease-preview.yml` | `@excalibot trigger release` body match; npm publish creds stolen |
| (internal) <repo> | `comment-trigger.yml` | Comment body in single-quoted shell |
| (internal) iac-apply | `apply.yaml` | issue_comment + repository_dispatch chain |
| (internal) test-suite-repo | "retest this please" pattern | Combined with Class 14 chain |

## Tools reference

- `octoscan` - issue_comment + body interpolation
- GitHub code search: `/echo.*\{\{\s*github.event.(issue|comment).(body|title)\s*\}\}/ AND /on:\s*\n*(issue|discussion)/ lang:yaml path:/^.github\/workflows\//`
