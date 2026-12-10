# Class 19 - Repository & Organization Posture (API Context)

CWE-1390 / CWE-1100 · OWASP CICD-SEC-2, CICD-SEC-5, CICD-SEC-8 · Severity: varies by sub-class

## What this is

Most of Classes 1-18 are visible in `.github/workflows/*.yml` alone. This class is different: the findings live in **API-derived context files** that the workflow-audit sync script writes alongside the YAML. Each repo's directory under `<mirror>/<repo>/` contains:

- `_meta.json` - per-repo posture (branch protection, environments, GHAS settings, repo visibility, secret scanning alerts, webhooks, required status checks)
- `<mirror>/_org-context.json` - org-wide policy (allowed actions, default workflow permissions, runner groups, fork PR policy, org-wide secret scanning alert count, org-level secrets, rulesets)
- `<mirror>/_manifest.json` - fetch metadata (org name, fetch date, total first-party repos, workflow files list, forks skipped)
- `<mirror>/_oidc-roles.json` (optional) - cross-account AWS IAM role enumeration. Used by Class 13 stale-role detection. See `references/13-oidc-misconfig.md` for the schema and the fallback manual procedure when this file is absent.

If those files are missing, this entire class is unscannable - flag the gap in the pre-flight summary, do not silently skip.

Each sub-class below cites the specific JSON field to read. The values are read directly; this is the one class where YAML inspection is not required.

## Sub-classes

### 19a - Branch protection missing on default branch

`_meta.json:branch_protection`

```json
"branch_protection": "not_configured"
```

The default branch has no protection rules. Any contributor with push access can rewrite history, bypass review, push directly to main. Combined with any other workflow finding that consumes the default branch (e.g., `push: branches: [main]` triggered deploys), this is the canonical "single PR review away from production" foot-gun.

Severity: **High**

### 19b - No required PR reviews

`_meta.json:branch_protection.required_pull_request_reviews`

```json
"required_pull_request_reviews": null
```

Branch protection exists but doesn't require PR review. Workflow changes can be merged by the author alone. Combined with Class 16 missing CODEOWNERS, no human review is needed for workflow modifications.

Severity: **High**

### 19c - Admin bypass enabled

`_meta.json:branch_protection.enforce_admins.enabled`

```json
"enforce_admins": { "enabled": false }
```

Repository admins can bypass branch protection. Compromise of any admin account = unrestricted production push.

Severity: **Medium** (insider risk; combined with admin-account compromise → High)

### 19d - Push-triggered deploy without branch protection

Cross-reference: `_meta.json:all_branches` for any branch listed with `protected: false`, AND any workflow has `on: push: branches: [<that-branch>]` AND that workflow performs a deploy (assume role, kubectl apply, `gh release create`).

Severity: **Medium** (the deploy is one direct push away from production)

### 19e - Secret scanning disabled on deployment repo

`_meta.json:security_analysis.secret_scanning`

```json
"security_analysis": {
  "secret_scanning": "disabled",
  "secret_scanning_push_protection": "disabled"
}
```

GHAS secret scanning catches accidental commits of secrets. Push protection blocks them at commit time. Both disabled on a repo with deployment workflows = secrets WILL leak into git history eventually.

Severity:
- Both disabled on deployment repo: **High**
- `secret_scanning: enabled` but `push_protection: disabled`: **High** (push protection is the meaningful preventive control)
- `secret_scanning: disabled` on a non-deployment repo: **Medium**

### 19f - Dependabot security updates disabled

`_meta.json:security_analysis.dependabot_security_updates`

```json
"dependabot_security_updates": "disabled"
```

No automated security patches for vulnerable dependencies. Combined with Class 8a/8b (unpinned actions), a vulnerable action stays vulnerable indefinitely.

Severity: **Medium**

### 19g - No CodeQL on an application repo

`_meta.json:codeql_status`

```json
"codeql_status": "no_analyses"
```

CodeQL not configured. For an APPLICATION repo (built/deployed user-facing code), this is a coverage gap. For manifests/config/Terraform repos, this is expected (no application code to scan).

Repo classification: an application repo is one where any of the following are true:
- `_meta.json:primary_language` is `Java`, `Kotlin`, `TypeScript`, `JavaScript`, `Python`, `Go`, `Ruby`, or `Swift`
- The repo contains `Dockerfile`, `package.json`, `requirements.txt`, `build.gradle`, `pom.xml`, `Cargo.toml`, or similar build manifests
- The repo has any workflow that runs `npm test`/`pytest`/`gradle test`/`mvn test`/`go test`

A manifests-only repo has none of the above and typically contains `.tf`, `.yaml`, or chart files only.

Severity: **Medium** on application repos; not a finding on manifests/config repos.

### 19h - Dependabot version-updates config missing

The repo has no `.github/dependabot.yml`. Combined with 8a/8b findings, there's no automation to update action pins even when fixes exist.

Detection: `find <mirror>/<repo>/ -name "dependabot.yml" -o -name "dependabot.yaml"` returns empty.

Severity: **Medium** (hardening; multiplier with other classes)

### 19i - No deployment environments on a repo with deploys

`_meta.json:environments`

```json
"environments": []
```

Combined with any workflow that performs a deploy (cloud role assumption, `kubectl apply`, `helm upgrade`, `gh release create`, `npm publish`, etc.), the deploy has no `required_reviewers` gate. Any contributor with workflow-trigger access can deploy without human approval.

For production deploys, this should NEVER be empty for any repo whose workflows assume the `gha-<app>-deploy-production` AWS role (Class 13 inventory cross-reference).

Severity: **High** on repos with production deploys; **Medium** on repos with only non-prod deploys.

### 19j - Environment exists but has no required reviewers

`_meta.json:environments[].protection_rules`

```json
"environments": [{
  "name": "production",
  "protection_rules": []
}]
```

The environment is configured but is functionally non-protective. Workflows reference `environment: production` for the appearance of a gate, but no human approval is required.

Severity: **High**

### 19k - Org-wide secret scanning alerts open

`_org-context.json:secret_scanning_open_alerts`

```json
"secret_scanning_open_alerts": 14
```

There are unresolved secret scanning alerts org-wide. Each is a leaked secret that has not been rotated. The number IS the finding - every alert is a known-leaked credential.

Severity: **High** (any non-zero count)

### 19l - Org context unavailable (403)

`_org-context.json:actions_policy` or similar fields show:

```json
"actions_policy": { "status": "403" }
```

The audit token doesn't have org-admin scope to read org-level Actions policy. The following cannot be verified from the data alone and must be checked manually in the GitHub UI:

- Allowed actions list (org policy)
- Default workflow permissions (read vs. write - pre-Feb-2023 default)
- Runner group assignments and access scope
- Fork PR policy (first-time contributor approval setting)

This is NOT itself a finding - it's a data-availability gap. The audit report should include a "Manual Verification Required" section listing each unchecked field with GitHub UI navigation paths.

### 19m - Org default workflow permissions is write

`_org-context.json:default_workflow_permissions`

```json
"default_workflow_permissions": "write"
```

Org-level default for new repos and for repos with no `permissions:` block is write. Combined with any Class 1/2/4/6 finding, the token has write access by default. This is the pre-Feb-2023 GitHub default that persists for older orgs.

Severity: **Medium** by itself; multiplier on other classes.

Recommended action: change to `read` at the org level. Existing workflows that need write should declare it explicitly per-job (Class 10 best practice).

### 19n - Org-level fork PR approval is "first-time contributor"

`_org-context.json:fork_pr_workflow_approval`

```json
"fork_pr_workflow_approval": "first_time_contributor"
```

The org-wide default for fork PRs is to require approval only from first-time contributors. One trivial typo-fix PR per attacker bypasses this. For orgs with self-hosted runners on public repos (Class 7e), this is the configuration that gets exploited.

If every in-scope repo is private, this is informational - but flag any repo
flipped to public.

Severity: **Medium** if any public repo exists with self-hosted runners; **Informational** otherwise.

### 19o - Force-push allowed on protected branches

`_meta.json:branch_protection.allow_force_pushes`

```json
"branch_protection": {
  "allow_force_pushes": { "enabled": true }
}
```

Branch protection is configured but force-push is allowed. History can be rewritten - past commits (including security-relevant fixes) can be overwritten without trace. Combined with Class 8e (imposter commits), a force-push can change which SHA a branch points to AFTER review.

For repos with deploy workflows triggered on `push: branches: [main]`, force-push enables un-attestable production deployments.

Detection signal - repositories whose CI triggers on push while lacking
branch protection. Test and tooling repos are the usual offenders.

Severity: **Medium** on standard repos; **High** if combined with `push`-triggered deploy workflows.

### 19p - Branch protection with zero required reviewers

`_meta.json:branch_protection.required_pull_request_reviews.required_approving_review_count`

```json
"required_pull_request_reviews": {
  "required_approving_review_count": 0
}
```

The rule object exists, branch protection appears configured in tooling reports, but `required_approving_review_count: 0` means no human review is actually required. This is the "looks protected but isn't" pattern - worse than 19a (no protection) because it can mislead audit tooling that only checks existence of `required_pull_request_reviews`.

Detection: explicit check for `required_approving_review_count == 0` even when the rule object is present.

Severity: **High** (same as 19b - protection is effectively absent)

### 19q - Webhook inventory (post-launch verification)

`_meta.json:webhooks_count` plus per-webhook detail in `_meta.json:webhooks[]`

```json
"webhooks_count": 8,
"webhooks": [
  { "url_host": "hooks.slack.com", "events": ["push", "pull_request"], "active": true },
  { "url_host": "api.sonarqube.io", "events": ["push"], "active": true }
]
```

Webhooks exfiltrate every event payload (push, PR, comment, etc.) to the configured URL. A misconfigured or compromised webhook destination is a silent data-exfil channel. Webhook secrets, if set, do not appear in the API response - only the destination URL host and event filter are visible.

This is NOT a finding per webhook - it's an inventory check. The report should list each repo's webhook destinations so the security team can verify each is intentional.

Detection signals to flag specifically:

- `active: true` webhooks to destinations not in an expected allowlist (Slack, SonarQube, CircleCI, Datadog, internal CI)
- Webhooks pointing to ephemeral/test hostnames (`ngrok.io`, `webhook.site`, IP addresses)
- Webhooks on repos that have been archived (not cleaned up)
- Repos with abnormally high webhook counts (top quartile)

Severity: **Informational** for the inventory; **Medium** for any webhook flagged via the signals above.

### 19r - Org-level secret inventory

`_org-context.json:org_secrets[]`

```json
"org_secrets": [
  { "name": "ARGOCD_TOKEN", "visibility": "all" },
  { "name": "REPO_TOKEN", "visibility": "all" },
  { "name": "TEST_HACKERONE", "visibility": "all" }
]
```

Org-level secrets are accessible to workflows across many repos depending on `visibility` (`all` / `private` / `selected`). Each `visibility: all` secret expands the blast radius: any compromised workflow in any repo can extract the secret.

Inventory check, not a per-secret finding. The report should list every org-level secret with its visibility scope and flag:

- Secrets named generically (`REPO_TOKEN`, `UAT_TOKEN`, `API_KEY`) - broad-scope names suggest unclear ownership
- Secrets that look like cloud creds (`AWS_*`, `GCP_*`) - should be eliminated if OIDC is in use
- Secrets with `visibility: all` that look service-specific (a specific app's API key shouldn't be org-wide)
- Test/integration tokens (e.g. `TEST_HACKERONE`) - confirm still needed

Severity: **Informational** for the inventory; **Medium** per flagged secret depending on what it grants.

### 19s - Runner group misconfiguration

`_org-context.json:runner_groups[]`

```json
"runner_groups": [
  { "name": "prod", "visibility": "selected", "allows_public_repositories": false },
  { "name": "Default", "visibility": "all", "allows_public_repositories": false },
  { "name": "LargerRunners", "visibility": "all", "allows_public_repositories": false },
  { "name": "Blacksmith runners 01JV9TM...", "visibility": "all", "allows_public_repositories": true }
]
```

Per-runner-group checks:

- `visibility: all` on a runner group that has access to production secrets → any repo in the org can use it → **High**
- `allows_public_repositories: true` on any group → if the org ever flips a repo to public, that group is fork-PR-reachable → **Medium**, **High** if the group has secrets/production-network access
- Production runner group (`prod` in the example) with `visibility: selected` → correct posture; emit as `verified_secure: true`

Cross-reference the runner inventory in the context pack (if supplied) to map
runner-group → labels → expected callers.

### 19t - Org rulesets vs per-repo branch protection

`_org-context.json:org_ruleset_count` and `_org-context.json:rulesets[]`

```json
"org_ruleset_count": 0
```

Org rulesets are GitHub's mechanism for applying branch protection org-wide. With `org_ruleset_count: 0`, branch protection must be configured per-repo, leading to drift - commonly a large fraction of repos end up with no
protection at all (see 19a/19b).

This isn't itself a vulnerability - it's an architectural observation that explains drift. The fix is org-level rulesets that enforce defaults across all repos.

Severity: **Informational** standalone; cross-reference any 19a/19b cluster.

### 19u - SAST not configured as required status check

Per-repo: `_meta.json:required_status_checks[]` lacks any SAST tool name (semgrep, codeql, snyk-code, sonarqube-sast, gitleaks-required, etc.)

```json
"required_status_checks": ["build", "test"]
```

No SAST scanner is gated as a required check. A PR introducing new injection patterns (Class 1, 6, 11, 18) can be merged without any automated block.

Detection: across all repos, count how many have ANY SAST tool name in `required_status_checks`. If zero or near-zero, file once at org-level - "no repo in the org has SAST as a required CI check."

Recommended SAST gates for GHA-specific patterns: semgrep `p/github-actions`, octoscan, CodeQL `js/actions/*`.

Severity: **Medium** at org level; not per-repo.

### 19v - Dependabot security updates can't block merges

Different from 19f (disabled). 19f flags repos where Dependabot security updates are off entirely. 19v flags the architectural gap: even when Dependabot security updates are ON, they only RAISE PRs - they don't BLOCK merges of new code with vulnerable deps.

`actions/dependency-review-action` is GitHub's blocking gate but requires GitHub Advanced Security (paid). Note in the report whether GHAS is licensed for the org (`_org-context.json:ghas_enabled`).

Severity: **Medium** at org level; cross-reference 19f and 19u.

## Detection workflow

```bash
WS="${PARVSEC_WORKSPACE_PATH:-$HOME/code}"
AUDIT="$MIRROR"   # workflow mirror root from the context pack, if supplied

# Org-level checks once
ORG_CTX="$AUDIT/_org-context.json"
if [ -f "$ORG_CTX" ]; then
  jq -r '
    [
      if .secret_scanning_open_alerts > 0 then "19k: \(.secret_scanning_open_alerts) open alerts" else empty end,
      if (.actions_policy.status // "") == "403" then "19l: actions_policy unavailable" else empty end,
      if .default_workflow_permissions == "write" then "19m: org default permissions is write" else empty end,
      if .fork_pr_workflow_approval == "first_time_contributor" then "19n: fork PR approval is first_time_contributor" else empty end,
      if (.org_ruleset_count // 0) == 0 then "19t: no org-level rulesets" else empty end,
      if (.allowed_actions // "") == "all" then "19u-amp: allowed_actions=all amplifies HIGH-action-pinning findings" else empty end
    ] | .[]
  ' "$ORG_CTX"

  # Org secret inventory (19r)
  jq -r '.org_secrets[]? | "19r: \(.name) (visibility=\(.visibility))"' "$ORG_CTX"

  # Runner group inventory (19s)
  jq -r '.runner_groups[]? |
    if .allows_public_repositories then "19s-pub: \(.name) allows_public_repositories=true" else empty end,
    if (.visibility == "all" and (.name | test("prod|production|infra|admin"))) then "19s-vis: \(.name) visibility=all but name suggests privileged scope" else empty end
  ' "$ORG_CTX"
fi

# Per-repo checks
for META in "$AUDIT"/*/_meta.json; do
  REPO=$(basename "$(dirname "$META")")
  jq -r --arg repo "$REPO" '
    [
      if .branch_protection == "not_configured" then "\($repo) 19a: no branch protection" else empty end,
      if .branch_protection.required_pull_request_reviews == null then "\($repo) 19b: no required PR reviews" else empty end,
      if (.branch_protection.required_pull_request_reviews.required_approving_review_count // 1) == 0 then "\($repo) 19p: 0 required reviewers (empty rule)" else empty end,
      if (.branch_protection.enforce_admins.enabled // true) == false then "\($repo) 19c: admin bypass enabled" else empty end,
      if (.branch_protection.allow_force_pushes.enabled // false) == true then "\($repo) 19o: force-push allowed" else empty end,
      if .security_analysis.secret_scanning == "disabled" then "\($repo) 19e-1: secret scanning disabled" else empty end,
      if .security_analysis.secret_scanning_push_protection == "disabled" then "\($repo) 19e-2: push protection disabled" else empty end,
      if .security_analysis.dependabot_security_updates == "disabled" then "\($repo) 19f: dependabot security updates disabled" else empty end,
      if (.codeql_status // "no_analyses") == "no_analyses" then "\($repo) 19g: no codeql (verify if application repo)" else empty end,
      if (.environments | length) == 0 then "\($repo) 19i: no environments configured" else empty end,
      if (.webhooks_count // 0) > 0 then "\($repo) 19q-inv: \(.webhooks_count) webhooks configured" else empty end,
      if ((.required_status_checks // []) | map(test("semgrep|codeql|snyk|sonarqube|gitleaks")) | any) | not then "\($repo) 19u: no SAST in required checks" else empty end
    ] | .[]
  ' "$META"

  # 19q-flagged: webhooks pointing to suspicious destinations
  jq -r --arg repo "$REPO" '
    .webhooks[]? | select(.active == true) |
    select(.url_host | test("ngrok|webhook\\.site|^[0-9.]+$|^\\["))
    | "\($repo) 19q-sus: webhook to \(.url_host)"
  ' "$META"
done
```

Each hit becomes a candidate finding. Cross-reference with the YAML side:

- 19d requires both a `_meta.json:all_branches` entry with `protected: false` AND a workflow that triggers on `push:` to that branch AND performs a deploy. Walk both.
- 19g requires repo classification - read `_meta.json:primary_language` and the file listing.
- 19i requires the workflow side to show a deploy operation.

## Source/Sink for Class 19 findings

This class doesn't have a YAML source/sink because the finding is the JSON content. Cite:

```yaml
source_file: "<mirror>/<repo>/_meta.json"
source_line: <line where the field appears>
source_snippet: '"branch_protection": "not_configured"'    # the field=value line
sink_file: ""    # leave empty - no sink for posture findings
sink_line: 0
sink_snippet: ""
```

For cross-class findings (19d, 19i + workflow), cite the workflow as `sink_file` and the JSON field as `source_file`.

For org-level findings (19k/19m/19n) use:

```yaml
source_file: "<mirror>/_org-context.json"
```

`verify-evidence.py` should accept JSON files for source citations the same way it accepts YAML - confirm with the orchestrator team if it currently filters by file extension.

## False positives

- 19a/19b/19c on archived repos - branch protection on archived repos is expected to be missing. Filter `_meta.json:archived == true`.
- 19a/19b on internal docs / vendored / fork-tracking repos - verify before filing.
- 19e on a manifest-only repo with no secrets ever committed - lower severity to Informational; the missing control is still real but the immediate risk is low.
- 19g on terraform-only / helm-chart-only repos - not a finding (no application code; see classification above).
- 19i on a repo where deploys go through a centralized reusable workflow that has its own environment - verify the reusable, not the caller.

## Mitigations

**Effective**:

- Set org-level defaults: branch protection on default branches across all repos (use repo rulesets at the org level).
- Enable GHAS secret scanning + push protection org-wide.
- Set `default_workflow_permissions: read` at the org level.
- Require environments + reviewers for any AWS role assumption (Class 13 integration).
- Create a baseline `dependabot.yml` template and apply via `.github` org repo.

**Ineffective**:

- Per-repo configuration drift handling - without org-level enforcement, settings revert as repos are created.
- "We require team review" without it being encoded in branch protection - relies on convention, not control.

## Severity summary

| Sub-class | Severity (default) |
|---|---|
| 19a no branch protection on default | **High** |
| 19b no required PR reviews | **High** |
| 19c admin bypass | **Medium** |
| 19d push-deploy on unprotected branch | **Medium** |
| 19e secret scanning disabled (deploy repo) | **High** |
| 19f dependabot security updates disabled | **Medium** |
| 19g no CodeQL (application repo) | **Medium** |
| 19h no `dependabot.yml` | **Medium** |
| 19i no environments + deploys exist | **High** (prod) / **Medium** (non-prod) |
| 19j environments without reviewers | **High** |
| 19k open secret scanning alerts | **High** (any non-zero) |
| 19l org context 403 | Not a finding - manual verification required |
| 19m org default permissions write | **Medium** |
| 19n fork PR approval first-time-contributor | **Medium** if public repos exist, else Informational |
| 19o force-push allowed | **Medium** standalone / **High** with push-deploy |
| 19p zero required reviewers (empty rule) | **High** |
| 19q webhook inventory | **Informational** baseline; **Medium** per flagged destination |
| 19r org-secret inventory | **Informational** baseline; **Medium** per flagged secret |
| 19s runner group misconfigured | **Medium** to **High** by impact |
| 19t no org rulesets | **Informational** (architectural) |
| 19u no SAST as required check | **Medium** at org level |
| 19v Dependabot can't block merges (no GHAS) | **Medium** at org level |

## Real-world examples

- Posture findings are typically the bulk of "systemic" issues in a CI audit:
  many repositories share the same `branch_protection: not_configured` and
  `push_protection: disabled` state, so report them as one systemic finding
  with an affected-repo list rather than N separate findings.
- OWASP CICD-SEC-2 ("Inadequate Identity and Access Management") and CICD-SEC-8 ("Ungoverned Pipeline Visibility") map almost entirely to this class.

## Tools reference

- The workflow-audit sync script (`scripts/fetch-workflows.sh`) writes `_meta.json` and `_org-context.json` - this is the data source. If a field is missing, the sync script is out of date; flag and update.
- OpenSSF Scorecards - `Branch-Protection`, `Code-Review`, `Maintained`, `Token-Permissions` checks map closely
- GitHub's built-in security overview (org-level page) - manual cross-check
