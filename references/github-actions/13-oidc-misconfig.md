# Class 13 - OIDC Misconfiguration

CWE-287 / CWE-1390 · Severity: Critical when trust policy is broken; otherwise Medium

## What this is

GitHub Actions can mint short-lived OIDC tokens (JWT) signed by `token.actions.githubusercontent.com`. Cloud providers (AWS, Azure, GCP, Vault) can be configured to accept those JWTs and exchange them for cloud credentials, eliminating long-lived static secrets.

The trust relationship is encoded in the cloud provider's IAM/role trust policy. For AWS:

```json
{
  "Effect": "Allow",
  "Principal": { "Federated": "arn:aws:iam::ACCOUNT:oidc-provider/token.actions.githubusercontent.com" },
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": {
    "StringEquals": {
      "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
      "token.actions.githubusercontent.com:sub": "repo:example-org/repo-b:ref:refs/heads/main"
    }
  }
}
```

The `Condition` tightly scopes WHICH workflow runs can assume the role. Get the conditions wrong and any GHA workflow in the world can assume the role.

## Standard OIDC claims (issued by GitHub)

- `iss` - `https://token.actions.githubusercontent.com`
- `sub` - `repo:OWNER/REPO:<context>` (see below)
- `aud` - defaults to repository owner URL; cloud providers usually require `sts.amazonaws.com` etc.
- `repository` - `OWNER/REPO`
- `repository_owner` - `OWNER`
- `repository_id` - numeric repo ID
- `repository_visibility` - public/private/internal
- `ref` - git ref (`refs/heads/main` etc.)
- `ref_type` - branch/tag
- `sha` - commit SHA
- `event_name` - push/pull_request/etc.
- `workflow` - workflow name
- `workflow_ref` - `OWNER/REPO/.github/workflows/X.yml@REF`
- `workflow_sha` - workflow's commit SHA
- `job_workflow_ref` - for reusable workflows, the CALLED workflow's ref
- `runner_environment` - github-hosted/self-hosted
- `actor` - last-actor login
- `actor_id` - last-actor numeric ID
- `environment` - deployment environment name (if set)
- Plus repo custom properties (2026, GA): `repo_property_<name>`

## `sub` claim formats by trigger

GitHub auto-formats `sub` based on what triggered the workflow:

| Trigger | `sub` format |
|---|---|
| Push to a branch | `repo:OWNER/REPO:ref:refs/heads/BRANCH` |
| PR (same-repo or fork) | `repo:OWNER/REPO:pull_request` |
| Tag push | `repo:OWNER/REPO:ref:refs/tags/TAG` |
| Environment | `repo:OWNER/REPO:environment:ENVNAME` |
| Reusable workflow caller | `repo:OWNER/REPO:job_workflow_ref:OWNER2/REPO2/.github/workflows/X.yml@REF` |
| Workflow dispatch | `repo:OWNER/REPO:ref:refs/heads/BRANCH` |

Org admins can customise the `sub` claim format via the GitHub API - but this affects how the cloud provider's trust policy must be written.

## Sub-classes of misconfiguration

### 13a - Trust policy missing `sub` condition

```json
"Condition": {
  "StringEquals": { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" }
}
```

Any GHA workflow in the WORLD that targets `aud=sts.amazonaws.com` can assume this role. Plus `aud` is configurable per workflow call, so even that check is weak. Severity: **Critical** - total IAM role takeover.

### 13b - `ForAllValues:` operator (returns true on missing claim)

```json
"Condition": {
  "ForAllValues:StringLike": {
    "token.actions.githubusercontent.com:sub": "repo:example-org/*:*"
  }
}
```

`ForAllValues` returns TRUE if the claim is absent or empty (it's a "for all values" quantifier - vacuously true on empty set). Combined with the fact that you can request OIDC tokens that omit certain claims, this is bypassable. AWS specifically documented this pitfall.

Use `StringEquals` or `StringLike` (without `ForAllValues`).

### 13c - Overly broad `sub` patterns

```json
"sub": "repo:example-org/*"            # any repo in the org
"sub": "repo:example-org/repo-b:*"     # any branch/tag/PR in repo-b
```

The first: any repo in example-org can assume the role. If ONE repo is compromised, ALL roles bound to example-org/* are reachable.

The second: any workflow context in repo-b. PR-triggered workflows (which run with attacker-controlled code via Class 2) can assume the role.

Best: pin to a specific `<repo>:ref:refs/heads/main` or `<repo>:environment:production`.

### 13d - `StringLike` wildcards over `sub`

```json
"StringLike": {
  "sub": "repo:example-org/repo-b*"
}
```

This matches `repo:example-org/repo-b`, `repo:example-org/repo-b-canary`, AND `repo:example-org/repo-b-attacker-clone`. Wildcards in middle/end of `sub` are usually unintentional.

### 13e - Missing `aud` claim check

```json
"Condition": {
  "StringEquals": { "sub": "repo:example-org/repo-b:ref:refs/heads/main" }
  // no aud check
}
```

The default `aud` is the repo owner URL - not a sensitive value but still worth pinning to e.g. `sts.amazonaws.com` so that the OIDC token can't be reused outside AWS's STS endpoint.

### 13f - No `job_workflow_ref` requirement when org uses reusable-workflow pattern

If your organization's pattern is "only the `<reusable-workflow-repo>/.github/workflows/deploy.yml` reusable workflow should assume role X", then the trust policy should require:

```json
"sub": "repo:example-org/repo-b:ref:refs/heads/main",
"job_workflow_ref": "example-org/<reusable-workflow-repo>/.github/workflows/deploy.yml@refs/heads/main"
```

Without the `job_workflow_ref`, ANY job in repo-b-main can assume the role, not just deploys via the central reusable workflow. Defeats the centralization-as-control-plane benefit.

### 13g - `id-token: write` on overly broad workflows

```yaml
permissions:
  id-token: write              # ← required for OIDC
  contents: read
```

Required, but: any step in this workflow can mint an OIDC token. If the workflow has Class 1/2/4/6 sinks, attacker-controlled code mints OIDC tokens and assumes cloud roles directly.

Detection: `id-token: write` should be JOB-scoped to the specific deploy/release job, not workflow-scoped. And the workflow should not be `pull_request_target` or `issue_comment` triggered (or if it is, the OIDC-using job should be gated behind environments).

### 13h - Stale OIDC roles (cross-account enumeration)

Roles that trust GitHub OIDC but haven't been assumed in a long time (or ever). Each stale role is unnecessary trust surface: if the role's permissions are over-broad and someone discovers it, there's no operational signal anyone is watching it.

This sub-class **requires AWS API access** to each cloud account to read `RoleLastUsed.LastUsedDate`. The skill itself runs in a sandbox and cannot call AWS. Two delivery modes:

**Option C (preferred) - sync-script-fed JSON.** If the workflow-audit sync script has been extended to enumerate AWS IAM roles, it writes `<mirror>/_oidc-roles.json`:

```json
{
  "by_account": {
    "239700674053": {
      "name": "example",
      "github_oidc_roles": [
        {
          "name": "stable-saas-v2-blacksmith-github-actions-role",
          "arn": "arn:aws:iam::239700674053:role/stable-saas-v2-blacksmith-github-actions-role",
          "sub_claims": ["repo:example-org/backend:*", "repo:example-org/repo-a:*"],
          "aud": "sts.amazonaws.com",
          "last_used_date": "2026-05-07",
          "last_used_region": "ap-southeast-1"
        },
        {
          "name": "stable-saas-v2-business-arc-runner-iam-role",
          "arn": "arn:aws:iam::239700674053:role/stable-saas-v2-business-arc-runner-iam-role",
          "sub_claims": ["repo:example-org/backend:*", "repo:example-org/repo-a:*", "repo:example-org/web-ui:*"],
          "aud": "sts.amazonaws.com",
          "last_used_date": null,
          "last_used_region": null
        }
      ]
    },
    "850009543370": { "name": "example_production", "github_oidc_roles": [] },
    "792477075977": { "name": "non-prod", "github_oidc_roles": [] }
  }
}
```

If the file is present, run these checks:

```bash
WS="${PARVSEC_WORKSPACE_PATH:-$HOME/code}"
OIDC_FILE="$WS/<mirror>/_oidc-roles.json"

if [ -f "$OIDC_FILE" ]; then
  # Never-used roles
  jq -r '.by_account | to_entries[] | .key as $acct |
    .value.github_oidc_roles[] |
    select(.last_used_date == null) |
    "13h-never: \($acct) / \(.name)"' "$OIDC_FILE"

  # Stale roles (last used > 180 days ago)
  THRESHOLD=$(date -u -d '180 days ago' +%Y-%m-%d 2>/dev/null || \
              date -u -v-180d +%Y-%m-%d)
  jq -r --arg t "$THRESHOLD" '.by_account | to_entries[] | .key as $acct |
    .value.github_oidc_roles[] |
    select(.last_used_date != null and .last_used_date < $t) |
    "13h-stale: \($acct) / \(.name) (last used \(.last_used_date))"' "$OIDC_FILE"

  # Cross-reference with workflow `role-to-assume` references - find roles
  # that ARE trusted by GitHub OIDC but no workflow references them
  jq -r '.by_account[].github_oidc_roles[].arn' "$OIDC_FILE" | sort -u > /tmp/oidc-roles-trusted.txt
  grep -rh "role-to-assume:" "$WS/<mirror>/" "$WS/<reusable-workflow-repo>/" 2>/dev/null | \
    grep -oE "arn:aws:iam::[0-9]+:role/[A-Za-z0-9_+=,.@-]+" | sort -u > /tmp/oidc-roles-used.txt
  comm -23 /tmp/oidc-roles-trusted.txt /tmp/oidc-roles-used.txt | \
    sed 's/^/13h-orphan: /'
fi
```

Findings to file from this data:

- **13h-never** - role exists, trusts GitHub OIDC, has never been assumed. Severity: **Medium** (delete-or-justify). Severity rises to **High** if the role has admin or production-tier permissions.
- **13h-stale** - role last used >180 days ago. Severity: **Low** initially; flag for review.
- **13h-orphan** - role is trusted by GitHub OIDC but no workflow in the corpus references it. May be referenced by a not-yet-fetched repo OR is genuinely orphaned. Severity: **Informational** with a note to verify.

**Option B (fallback) - `_oidc-roles.json` absent.** Skill cannot perform this check itself. Instead, emit a Class 13h-todo placeholder finding that includes the manual procedure for the audit team:

```bash
# Manual procedure - run from a workstation with SSO access to each AWS account.
# Requires iam:ListRoles + iam:GetRole. Read-only.

ACCOUNTS=(239700674053 850009543370 792477075977 431016317895)
NAMES=(example example_production non-prod infra-replica)

for i in "${!ACCOUNTS[@]}"; do
  ACCT="${ACCOUNTS[$i]}"
  NAME="${NAMES[$i]}"
  echo "=== $NAME ($ACCT) ==="

  # Assume your audit role into this account first (replace ROLE_NAME)
  CREDS=$(aws sts assume-role \
    --role-arn "arn:aws:iam::$ACCT:role/ExampleAuditReadOnly" \
    --role-session-name gha-audit \
    --output json 2>/dev/null) || { echo "  (skip - no access)"; continue; }

  export AWS_ACCESS_KEY_ID=$(echo "$CREDS" | jq -r '.Credentials.AccessKeyId')
  export AWS_SECRET_ACCESS_KEY=$(echo "$CREDS" | jq -r '.Credentials.SecretAccessKey')
  export AWS_SESSION_TOKEN=$(echo "$CREDS" | jq -r '.Credentials.SessionToken')

  # Find roles trusting GitHub OIDC
  aws iam list-roles --query 'Roles[].[RoleName,AssumeRolePolicyDocument]' --output json | \
    jq -r '.[] | select(.[1] | tostring | contains("token.actions.githubusercontent.com")) | .[0]' | \
    while read -r ROLE; do
      LAST_USED=$(aws iam get-role --role-name "$ROLE" \
        --query 'Role.RoleLastUsed.LastUsedDate' --output text 2>/dev/null)
      echo "  $ROLE  last_used=${LAST_USED:-NEVER}"
    done

  unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
done
```

The output of this script can be hand-converted into `_oidc-roles.json` and committed to the workspace so subsequent audit runs can use Option C automatically.

When Option B is in effect, the skill emits ONE finding at the org level with title "Stale OIDC role enumeration requires manual procedure" and includes the script in the remediation block. Don't emit per-role placeholders.

## Detection signals

```bash
# workflows that mint OIDC tokens
grep -rn "id-token:\s*write" <mirror>/ <reusable-workflow-repo>/

# AWS configure-aws-credentials usage (the most common consumer)
grep -rn "aws-actions/configure-aws-credentials" <mirror>/ <reusable-workflow-repo>/

# Specific role-to-assume references
grep -rE "role-to-assume:\s*arn:aws:iam" <mirror>/

# The role ARNs that show up here are candidates for trust-policy audit on the AWS side
```

For each role-to-assume found, map it to the following. A cloud-role inventory
in the context pack can supply these; otherwise derive what you can from the
trust policy itself:
- Which workflows are EXPECTED to assume the role
- What the trust policy `sub` pattern should be (so we can compare with what's there)
- Which environments / `job_workflow_ref` patterns are required

This skill flags YAML-side issues; the AWS trust policy side is `terraform-reviewer`'s scope. But we should flag any `role-to-assume` that's NOT in the expected the inventory as suspicious.

## False positives

- A workflow with `id-token: write` that's strictly `workflow_dispatch` triggered with `required_reviewers` on a production environment - gated.
- A workflow that mints OIDC for a non-cloud consumer (PyPI Trusted Publishing, GHCR with OIDC, etc.) where the consumer's trust policy is hardened.
- `aud` default value used with cloud providers that handle aud-validation differently (Azure, GCP) - verify per provider.

## Mitigations

**Effective** trust-policy patterns:

```json
"Condition": {
  "StringEquals": {
    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
    "token.actions.githubusercontent.com:sub": "repo:example-org/repo-b:environment:production"
  }
}
```

Or for reusable-workflow centralization:

```json
"Condition": {
  "StringEquals": {
    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
    "token.actions.githubusercontent.com:job_workflow_ref": "example-org/<reusable-workflow-repo>/.github/workflows/deploy.yml@refs/heads/main"
  },
  "StringLike": {
    "token.actions.githubusercontent.com:sub": "repo:example-org/*:*"
  }
}
```

The `StringLike` on `sub` is fine here because `job_workflow_ref` is the actual control point.

**Workflow-side**:

- Put `id-token: write` at JOB level, not WORKFLOW level.
- Pair OIDC-using jobs with `environment:` references that have `required_reviewers` for production.
- Pin `aws-actions/configure-aws-credentials` to a full SHA (Class 8).

## Severity

| Trust policy issue | Severity |
|---|---|
| Missing `sub` condition (13a) | **Critical** |
| `ForAllValues` operator (13b) | **Critical** |
| Org-wildcard `sub` (13c, `repo:org/*`) | **High** |
| Workflow-scoped `id-token: write` on `pull_request_target` workflow | **High** |
| Missing `job_workflow_ref` requirement | **Medium** (defense-in-depth) |
| Workflow-level vs job-level `id-token: write` | **Medium** |
| `StringLike` wildcards (13d) | **Medium-High** depending on pattern |
| Never-used role with admin/prod perms (13h-never) | **High** |
| Never-used role with limited perms (13h-never) | **Medium** |
| Stale role >180d (13h-stale) | **Low** |
| Orphan role (13h-orphan) | **Informational** |
| Stale-role enumeration unavailable (Option B) | **Informational** (manual procedure required) |

## Real-world examples

- Various consultancies have found `ForAllValues` misconfigs in client AWS accounts
- Microsoft Devops Loop talks (2024)
- eparon.me 2026 OIDC writeups

## Tools reference

- AWS IAM Access Analyzer policy validation
- `gh-oidc-sub` (Terraform Pascoal) - manage `sub` claim customization at GH side
- For the trust policies: cross-reference with `terraform-reviewer` outputs

Target-specific role ARNs, allowed `sub` patterns, and expected
`job_workflow_ref` values belong in the context pack.
