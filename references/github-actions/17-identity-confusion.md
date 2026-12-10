# Class 17 - PR-Author Identity Confusion (`github.actor` Trust)

CWE-290 / CWE-345 · Severity: typically High when combined with auto-merge

## What this is

GitHub Actions exposes MULTIPLE identity-like fields in the trigger context. They look interchangeable but mean different things and have different security properties:

| Context | What it means | Forgeable? |
|---|---|---|
| `github.actor` | LAST actor who performed an action on the run | Yes - last actor can be any subsequent commenter, force-pusher |
| `github.triggering_actor` | Actor who triggered THIS run (closer to "real triggerer") | Less; still see Dependabot trick below |
| `github.event.sender.login` | Webhook sender - same idea as triggering_actor for most events | Less |
| `github.event.pull_request.user.login` | PR AUTHOR (whoever opened the PR) | NO - this is the GitHub user identity tied to PR creation |
| `github.event.comment.user.login` | Comment author for `issue_comment` events | NO |
| `github.event.head_commit.author.{name,email}` | git commit author from commit object | YES - `git commit --author "Joe <joe@x>"` |
| `github.event.commits.*.committer.{name,email}` | git committer from commit object | YES - same |

**The vulnerability**: workflows that gate on `github.actor` to authorize sensitive actions are bypassable. The Synacktiv Dependabot writeup demonstrated this exactly:

```yaml
# vulnerable
on: pull_request_target

jobs:
  auto-merge:
    if: github.actor == 'dependabot[bot]'
    steps:
      - run: gh pr merge --auto --squash "$PR_URL"
```

Attack:
1. Attacker forks the repository.
2. Attacker triggers Dependabot on the fork (by modifying `dependabot.yml` to scan a vulnerable package).
3. Dependabot creates a branch like `dependabot/npm_and_yarn/some-pkg-1.0.0` on the fork.
4. Attacker opens PR from `<fork>/dependabot/npm_and_yarn/some-pkg-1.0.0` to the victim repo's main branch - bringing along their malicious commits.
5. PR is open by attacker, so `github.actor` is initially attacker. Gate FAILS.
6. Attacker comments `@dependabot rebase` on the PR - Dependabot force-pushes to the PR branch. NOW `github.actor` on the next run is `dependabot[bot]`. Gate PASSES.
7. Auto-merge fires; attacker's commits land on main.

The Dependabot variant is the most famous form, but the general pattern - gating on a "trusted" actor name when the actor identity can be flipped - is a class.

## Distinguishing the right field

- For "who opened this PR" - use `github.event.pull_request.user.login`. This is set ONCE at PR creation and doesn't change.
- For "who left this comment" - use `github.event.comment.user.login`.
- For "who is reviewing" - use `github.event.review.user.login` (similar for review_comment).
- For "is this Dependabot" - combine `github.event.pull_request.user.login == 'dependabot[bot]'` AND use the official `dependabot/fetch-metadata` action, which performs additional verification.

`dependabot/fetch-metadata` source:

```typescript
const DEPENDABOT_LOGIN = 'dependabot[bot]'

if (!skipVerification && pr.user.login !== DEPENDABOT_LOGIN) {
  core.debug(`PR author '${pr.user.login}' is not Dependabot.`)
  return false
}
```

This checks `pr.user.login` (PR author), not `github.actor`. Correct.

## Detection signals

```bash
# Workflows using github.actor in conditions
grep -rnE "if:\s*.*github\.actor" <mirror>/

# Specifically with auto-merge or write operations
grep -rnE "if:\s*.*github\.actor" <mirror>/ | \
  xargs -I{} sh -c 'F=$(echo "{}" | cut -d: -f1); grep -l "gh pr merge\|merge_method\|approve" "$F" && echo "{}"'

# Workflows that check author_association - these are often acceptable for issue_comment
grep -rnE "author_association" <mirror>/

# Workflows that check head_commit author - almost always wrong for security decisions
grep -rnE "head_commit\.author\." <mirror>/
```

For each `github.actor` check found:

1. What action does the workflow take based on the check? (Just labeling = informational. Auto-merge = critical pattern.)
2. Is there an additional check on `pull_request.user.login` or use of `dependabot/fetch-metadata`?
3. Is the trigger `pull_request_target` (susceptible to the Dependabot-rebase trick) or `pull_request` (closer to safe)?

## False positives

- `github.actor` used purely for logging/labeling - informational at most.
- `github.actor` used in combination with `pull_request.user.login` check - if both must be true, mostly mitigated. Verify the logic.
- `github.actor == 'github-actions[bot]'` to detect workflow-triggered events - fine; bot identity flipping requires bot impersonation.

## Mitigations

**Effective**:

- For Dependabot auto-merge: use `github.event.pull_request.user.login == 'dependabot[bot]'` AND `dependabot/fetch-metadata@v2`.
- For human-authorization gates: use `github.event.comment.author_association` (for issue_comment) - see Class 6.
- For "is this a bot" - use the specific bot's pull_request.user.login, not github.actor.

**Ineffective**:

- `github.actor == 'trusted-user'` - last-actor manipulation as shown
- `github.event.head_commit.author.email == 'ci-bot@example.com'` - git author is forgeable

## Severity

| Pattern | Severity |
|---|---|
| `github.actor` gate + auto-merge | **High** (Dependabot bypass) |
| `github.actor` gate + write operation | **High** |
| `github.actor` gate + read-only action | **Low** (logical bug, no impact) |
| `head_commit.author.*` gate for security decision | **High** |
| `github.actor` gate + additional `pull_request.user.login` gate | **Low** (defense-in-depth issue, mostly mitigated) |

## Real-world examples

| Project | Workflow | Notes |
|---|---|---|
| spring-projects/spring-security | `merge-dependabot-pr.yml` | Synacktiv disclosure; `github.actor == 'dependabot[bot]'` |
| trpc/trpc | `dependabot-approve.yml` | Synacktiv |
| spring-projects/spring-session | similar workflow | Same pattern as spring-security |
| Various Dependabot-auto-merge templates | | Pattern proliferated through copy-paste |

## Tools reference

- `octoscan` has a Dependabot-specific rule
- Scan every in-scope repo for `github.actor` in `if:` expressions and verify each
