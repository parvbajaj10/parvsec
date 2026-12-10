# Class 8 - Action Pinning Failures

CWE-829 / CWE-494 · OWASP CICD-SEC-3, CICD-SEC-9 · Severity: varies by sub-class

## What this is

`uses:` in a workflow imports code from another repo. The reference can be a branch (`@main`), a tag (`@v3`), or a commit SHA (`@a1b2c3d…`). Only the full SHA is immutable.

Tags and branches are pointers - anyone with push to the action repo can move them. A compromised maintainer, a stolen PAT, a rebased fork, or an explicit malicious update all move the pointer. Workflows pinned to the moved pointer immediately execute the new code with their full secrets and tokens.

## Sub-classes

### 8a - Branch ref (`@main`, `@master`, `@develop`)

```yaml
- uses: org/action@main
```

Every workflow run pulls the LATEST commit on `main`. A single malicious commit to `main` propagates to all consumers immediately.

Severity: Medium-High depending on the action's privilege. For a checkout, build, or deploy action: High.

### 8b - Mutable tag (`@v1`, `@v2.3`, `@latest`)

```yaml
- uses: org/action@v2
```

Tags can be force-pushed (`git tag -f v2 <new-sha>`). The owner can retarget `v2` at any time. Standard supply-chain attack vector - see Adnan Khan Microsoft gpt-review case (`@0.9.4` retargeted).

Severity: Medium. Higher if the action is high-trust (GitHub-published, large download count, used in deploy/publish workflows).

### 8c - Short SHA

```yaml
- uses: org/action@a1b2c3d
```

7-char SHAs were the default for short refs. GitHub deprecated short SHAs in workflows in 2021 but they still WORK in many cases - and they're vulnerable to chosen-prefix collisions ($60k attack against SHA-1 in 2017).

Severity: Medium. Mostly a hygiene issue at this point.

### 8d - Unpinnable actions (Palo Alto Networks Unit 42)

The action is PINNED to a full SHA, but the action's INTERNAL DEPENDENCIES are not:

```yaml
- uses: org/action@a1b2c3d4e5f6789012345678901234567890abcd   # full SHA
```

…but `org/action`'s own `action.yml` contains:

```yaml
runs:
  using: 'docker'
  image: 'docker://some/image:latest'                    # ← mutable tag
```

Or it has an internal step:

```yaml
- run: |
    pip install some-package                              # ← latest version pulled
    curl -fsSL https://get.example.com | bash             # ← server-controlled
    wget https://github.com/x/y/releases/latest/download  # ← latest release follows tag
```

The action is pinned, but the code it runs is whatever was on those servers when the workflow ran. PAN's audit found this in ~14% of GitHub-Marketplace actions.

**Detection**: requires reading the action's source. Walk `uses:` references and for each, fetch `action.yml` (or `Dockerfile` if `using: docker`). Look for:

- `docker://*:latest`, `docker://*:main`, `docker://*` without `@sha256:` digest
- `pip install <name>` without `==<version>` or hash
- `npm install` without lockfile (`package-lock.json` not present in action repo)
- `curl <url> | bash`, `wget <url> | bash`, `wget <url> -O - | sh`
- `apt-get install` without version pins (less critical - Ubuntu repos are GPG-signed)
- `gem install` without version
- `go install` without `@v…` ref

Find the action's own checkout step that fetches code from elsewhere.

For internal composite actions, this is in scope. Walk `<reusable-workflow-repo>/.github/actions/`.

### 8e - Imposter commits (Chainguard)

The pinned SHA exists in GitHub's commit database AND in the action's parent repository's namespace - but it's actually a commit from a FORK that was never merged into the parent.

GitHub uses Git alternates: commits from forks live in the same object pool as the parent. The parent repo CAN reference a fork's commit via SHA, and the GitHub UI shows the warning "This commit does not belong to any branch on this repository" - but workflows don't read UI warnings.

**Why this matters**:

- The action's maintainers never reviewed this commit.
- The "Allow only specific actions" org policy is bypassed because the action repository name matches the allowlist.
- Code-search and dependency tooling shows the workflow as pinned to "actions/checkout" - not to "some-fork-of-actions-checkout".

**Detection**: for each `uses: <owner>/<repo>@<full-sha>` reference:

1. Hit GitHub REST API: `GET /repos/<owner>/<repo>/commits/<sha>`
2. If 404 → bad SHA (rare).
3. If 200, get the commit object.
4. Hit GitHub REST API: `GET /repos/<owner>/<repo>/commits?sha=<sha>&per_page=1` - this returns commits ON A BRANCH if reachable; if the response is empty, the commit exists in the repo's namespace but is NOT on any branch → IMPOSTER COMMIT.

Tool: `clank` (Chainguard) automates this. Run it against the org workflow corpus.

Severity: High. The action is effectively unreviewed third-party code, and the standard "we pin SHAs so we're safe" mental model is violated.

### 8f - Internal reusable workflow on mutable ref

```yaml
- uses: example-org/<reusable-workflow-repo>/.github/workflows/build.yaml@main
  secrets: inherit
```

This is structurally Class 8a or 8b (mutable ref), but the impact pattern is different and worse:

- **Blast radius is the whole org**, not one action. A widely-referenced
  internal reusable can have hundreds of call sites across dozens of
  repositories; a single mutable-ref commit propagates to every caller within
  minutes of being pushed. Count the actual call sites before rating severity.
- **`secrets: inherit` is common at these call sites** - the entire caller secret namespace is passed to the reusable. A compromised internal reusable receives EVERY secret of every caller.
- **The trust boundary is internal review velocity.** Unlike third-party actions where you'd be cautious by default, internal reusables are reviewed at PR velocity. One under-reviewed merge to `<reusable-workflow-repo>/main` ships immediately to production.
- **Code owner review on `<reusable-workflow-repo>/` partially mitigates** (Class 16). Verify the CODEOWNERS file covers `.github/workflows/` AND that branch protection enforces it AND that `enforce_admins: true` closes the org-owner bypass.

Detection signal - internal reusable workflows referenced at `@main` /
`@master` rather than a pinned SHA:

```
web-ui/buildImage.yaml:27          example-org/<reusable-workflow-repo>/.../sysdig-ci-scan.yaml@main
web-ui/update-manifests.yaml:107   example-org/<reusable-workflow-repo>/.../update-manifest-v2.yaml@main
admin-ui/buildImage.yaml:62         example-org/<reusable-workflow-repo>/.../sysdig-ci-scan.yaml@main
web-ui/sonar.yml:28                example-org/sonarqube-scan-action@master
<repo>/buildImageOnTag.yaml:115 example-org/action-gh-release@master
```

The same audit reported "Only 2 SHA-pinned action references exist across the entire org" - meaning effectively the entire org runs on mutable internal references.

**Why filed as 8f instead of just 8a/8b:**

- Severity is **High** by default (vs Medium for third-party 8a/8b on low-impact actions) because the blast radius is org-wide AND the propagation is one-merge-fast.
- Remediation is the same (pin to SHA + dependabot.yml) but the org-level fix is more impactful - one shared dependabot.yml template propagated to every caller.
- Cross-references Class 16 (CODEOWNERS) and Class 14c (`secrets: inherit`) - these together form the "internal reusable trust chain" finding cluster.

Filter pattern to identify these specifically:

```bash
grep -rE "uses:\s+(example-org|example-capital)/" <mirror>/ | \
  grep -E "@(main|master|develop|HEAD|v[0-9]+(\.[0-9]+)?(\.[0-9]+)?$)" | \
  grep -v "@[a-f0-9]\{40\}"
```

Severity: **High** when `secrets: inherit` is on the same call site; **Medium** otherwise.

## Detection signals

```bash
# All uses references
grep -rh "uses:" <mirror>/ <reusable-workflow-repo>/ | \
  grep -oE "uses:\s*[^@]+@[^ ]+" | sort -u > /tmp/all-uses.txt

# Branch refs (8a)
grep -E "@(main|master|develop|trunk|HEAD)\b" /tmp/all-uses.txt

# Mutable tag refs (8b) - version pattern
grep -E "@v?[0-9]+(\.[0-9]+)?(\.[0-9]+)?$" /tmp/all-uses.txt

# Short SHA refs (8c) - 7 hex chars
grep -E "@[a-f0-9]{7}$" /tmp/all-uses.txt

# Full SHA refs (potential 8d if internally unpinned, or 8e if imposter)
grep -E "@[a-f0-9]{40}$" /tmp/all-uses.txt
```

For full-SHA refs (8d/8e):

1. For each `<owner>/<repo>`, clone or fetch the action's source.
2. For 8d: grep the action's source for the unpinned patterns above.
3. For 8e: use GitHub API to verify SHA reachability from a parent-repo branch.

## False positives

- `uses: ./.github/actions/<name>` - local action in the same repo, not subject to 8a/8b/8c/8e. Still subject to 8d if it has unpinned internal deps.
- `uses: <owner>/<repo>/.github/workflows/X.yml@<ref>` - reusable workflow. Same pinning rules apply.
- `uses: docker://image:tag` directly in a step - Class 8d candidate; flag based on tag mutability.
- `actions/checkout@v4` - GitHub-published, low-risk on its own. Still flag for hardening recommendation but don't file as High.

## Mitigations

**Effective**:

- Pin to full SHA (`@a1b2c3d4e5f6...`) - 40 hex chars.
- Combine with comment for human reference: `uses: actions/checkout@a1b2c3d... # v4.2.1`.
- Use Dependabot version updates with grouping for actions.
- Use the org-level setting "Allow specified actions and reusable workflows" with a verified-creator allowlist.

**For 8d**: pin the action's INTERNAL dependencies too. If the action uses `docker://image:tag`, fork it and pin to a digest. If it does `pip install foo`, fork and pin to `foo==X.Y.Z`. This is invasive but is the only complete fix.

**For 8e**: use Chainguard `clank` periodically. There's no purely-config-time defense; you must verify SHAs.

**Ineffective**:

- "Verified Creator" badge alone - Microsoft `gpt-review` was verified-creator and got tag-retargeted.
- "Pinned to a tag of a popular action" - popularity doesn't prevent ownership transfer (see Class 9 repo-jacking).

## Severity per sub-class

| Sub-class | Severity |
|---|---|
| 8a branch ref in high-impact action | **High** |
| 8a branch ref in low-impact action | **Medium** |
| 8b mutable tag in high-impact action | **Medium** |
| 8b mutable tag in low-impact action | **Low** |
| 8c short SHA | **Low** (hardening) |
| 8d unpinnable action | **Medium** to **High** depending on internal deps |
| 8e imposter commit | **High** (bypasses org allowlists) |
| 8f internal reusable on mutable ref + `secrets: inherit` | **High** |
| 8f internal reusable on mutable ref alone | **Medium** |

"High-impact" = action does checkout, uses `GITHUB_TOKEN`, runs build/deploy commands, signs releases.

## Real-world examples

| Incident | Sub-class | Notes |
|---|---|---|
| Microsoft gpt-review `@0.9.4` retargeted | 8b | Adnan Khan; SynapseML downstream affected |
| Tj-actions/changed-files compromise (Mar 2025) | 8b | Tag retargeted; thousands of repos pwned |
| Chainguard imposter PoC in `actions/checkout` namespace | 8e | Original disclosure |
| Various marketplace actions with `docker://*:latest` | 8d | PAN Unit 42 broad scan |

## Tools reference

- `clank` (Chainguard) - imposter commit detection
- Dependabot GHA grouping rules - pin updates
- `gha-pinact` - pin-to-SHA automation
- OpenSSF Scorecards - `Pinned-Dependencies` check
