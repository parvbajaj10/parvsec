#!/usr/bin/env bash
# fetch-ci-audit-context.sh
#
# Master orchestrator for the github-actions-reviewer skill's input corpus.
# Consolidates four previously-separate scripts into one resumable pipeline:
#
#   Phase 1 - Per-repo posture (was: fetch-workflows.sh / fetch-ci-context.sh)
#     → <mirror>/_org-context.json
#     → <mirror>/<repo>/_meta.json
#
#   Phase 2 - Per-repo final detail (was: fetch-final-context.sh)
#     → <mirror>/_org-final-context.json
#     → <mirror>/<repo>/_final-context.json
#     → <mirror>/_final-summary.json
#
#   Phase 3 - AWS OIDC role enumeration (was: verify-aws-oidc-trust.sh)
#     → <mirror>/_oidc-roles.json     (Class 13h Option C input)
#     → <mirror>/_oidc-roles-review.md
#     Includes last_used_date for stale-role detection (NEW)
#
#   Phase 4 - Fast YAML-only pwn-request scan (was: check-pull-req.sh)
#     → <mirror>/_pwn-request-scan.txt
#
# The github-actions-reviewer skill expects all of these files at fixed paths.
# Forensic data (audit log, workflow runtime data) is NOT part of this script;
# see scripts/fetch-security-investigation.sh in the same directory for that.
#
# Prerequisites:
#   - <mirror>/ already exists with _manifest.json (run the upstream
#     workflow-YAML fetcher first)
#   - gh CLI authenticated; scopes required: repo, read:org, security_events
#   - jq installed
#   - aws CLI configured (for Phase 3 only - skipped if missing or no creds)
#
# Usage:
#   ./fetch-ci-audit-context.sh                          # all phases
#   ./fetch-ci-audit-context.sh --depth quick            # phases 1+4 only (~30 min)
#   ./fetch-ci-audit-context.sh --depth full             # phases 1+2+3+4 (default, ~3h on estate)
#   ./fetch-ci-audit-context.sh --phases 1,2             # run specific phases
#   ./fetch-ci-audit-context.sh --resume                 # skip phases whose output is <7 days old
#   ./fetch-ci-audit-context.sh --audit-dir custom/path  # non-default <mirror>/ location
#
# Exit codes:
#   0  success (all requested phases completed)
#   1  prerequisite failure (gh not authed, manifest missing, etc.)
#   2  one or more phases failed but the script kept going (partial corpus)

set -uo pipefail   # NOT -e - we want to continue on phase failures
IFS=$'\n\t'

# ── Defaults / args ───────────────────────────────────────────────────────────
AUDIT_DIR="${PARVSEC_CI_MIRROR_DIR:-ci-workflow-mirror}"
DEPTH="full"
PHASES=""
RESUME=false
STALE_DAYS=7

while [[ $# -gt 0 ]]; do
  case "$1" in
    --audit-dir)   AUDIT_DIR="$2"; shift 2 ;;
    --depth)       DEPTH="$2"; shift 2 ;;
    --phases)      PHASES="$2"; shift 2 ;;
    --resume)      RESUME=true; shift ;;
    --stale-days)  [[ $# -ge 2 ]] || { echo "[ERROR] --stale-days requires a value" >&2; exit 1; }
                   [[ "$2" =~ ^[0-9]+$ ]] || { echo "[ERROR] --stale-days must be an integer (got: $2)" >&2; exit 1; }
                   STALE_DAYS="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,47p' "$0"; exit 0 ;;
    *)
      echo "[ERROR] Unknown option: $1" >&2
      echo "        Try: $0 --help" >&2
      exit 1 ;;
  esac
done

# Resolve PHASES based on DEPTH if --phases not given explicitly
if [[ -z "$PHASES" ]]; then
  case "$DEPTH" in
    quick) PHASES="1,4" ;;
    full)  PHASES="1,2,3,4" ;;
    *) echo "[ERROR] --depth must be 'quick' or 'full' (got: $DEPTH)" >&2; exit 1 ;;
  esac
fi

# Validate an explicit --phases. Without this a typo ("9", "1-4", "1, 2")
# matches no phase, runs nothing, and still exits 0 - indistinguishable from
# a real success to any automation.
if [[ ! "$PHASES" =~ ^[1-4](,[1-4])*$ ]]; then
  echo "[ERROR] --phases must be comma-separated phase numbers 1-4, no spaces (got: $PHASES)" >&2
  exit 1
fi

MANIFEST="$AUDIT_DIR/_manifest.json"
PHASE_OK=()
PHASE_SKIP=()
PHASE_FAIL=()

# ── Logging ───────────────────────────────────────────────────────────────────
log()  { echo "[INFO]  $*"; }
warn() { echo "[WARN]  $*"; }
err()  { echo "[ERROR] $*" >&2; }
ok()   { echo "[OK]    $*"; }
hdr()  { echo ""; echo "━━━ $* ━━━"; echo ""; }

# ── Prerequisite checks ───────────────────────────────────────────────────────
hdr "Prerequisite checks"

for cmd in gh jq; do
  if ! command -v "$cmd" &>/dev/null; then
    err "'$cmd' not found in PATH."
    exit 1
  fi
done

if ! gh auth status &>/dev/null; then
  err "gh CLI not authenticated. Run: gh auth login"
  exit 1
fi

if [[ ! -f "$MANIFEST" ]]; then
  err "Manifest not found at $MANIFEST"
  err "Run the workflow-YAML fetcher first to create <mirror>/_manifest.json"
  exit 1
fi

ORG=$(jq -r '.org // empty' "$MANIFEST")
if [[ -z "$ORG" ]]; then
  err "Could not read .org from $MANIFEST"
  exit 1
fi

# Token scope check (warning only - Phase 1 self-degrades on missing scopes)
TOKEN_SCOPES=$(gh api /user --include 2>/dev/null \
  | grep -i '^x-oauth-scopes:' \
  | sed 's/x-oauth-scopes:[[:space:]]*//' | tr -d '\r' || echo "")
log "Token scopes: ${TOKEN_SCOPES:-unknown}"

MISSING_SCOPES=()
echo "$TOKEN_SCOPES" | grep -q 'read:org\|admin:org' || MISSING_SCOPES+=("read:org")
echo "$TOKEN_SCOPES" | grep -q 'repo'                || MISSING_SCOPES+=("repo")
echo "$TOKEN_SCOPES" | grep -q 'security_events'     || MISSING_SCOPES+=("security_events")
if [[ ${#MISSING_SCOPES[@]} -gt 0 ]]; then
  warn "Missing recommended scopes: ${MISSING_SCOPES[*]}"
  warn "Affected fields will show 'unavailable'. Fix: gh auth refresh -s repo,read:org,security_events"
fi

log "Org              : $ORG"
log "Audit dir        : $AUDIT_DIR"
log "Depth            : $DEPTH"
log "Phases           : $PHASES"
log "Resume mode      : $RESUME (stale threshold ${STALE_DAYS}d)"

# ── Helpers ───────────────────────────────────────────────────────────────────
# gh_api_safe: gh api wrapper that rejects non-JSON and error envelopes
gh_api_safe() {
  local endpoint="$1" fallback='{}'
  [[ $# -ge 2 ]] && fallback="$2"
  local raw
  if ! raw=$(gh api "$endpoint" 2>/dev/null); then
    echo "$fallback"; return 0
  fi
  if ! echo "$raw" | jq empty >/dev/null 2>&1; then
    echo "$fallback"; return 0
  fi
  if echo "$raw" | jq -e 'type=="object" and has("message") and (.message | type=="string")' \
      >/dev/null 2>&1; then
    echo "$fallback"; return 0
  fi
  echo "$raw"
}

gh_api_array_safe() {
  local endpoint="$1"
  local raw; raw=$(gh_api_safe "$endpoint" "[]")
  if echo "$raw" | jq -e 'type=="object"' >/dev/null 2>&1; then
    echo "$raw" | jq '[to_entries[] | select(.value | type=="array")] | first | .value // []' \
      2>/dev/null || echo "[]"
    return 0
  fi
  echo "$raw"
}

# is_stale: returns 0 (true) if file is missing or older than $STALE_DAYS
is_stale() {
  local f="$1"
  [[ -f "$f" ]] || return 0
  local mtime now
  mtime=$(stat -c %Y "$f" 2>/dev/null || stat -f %m "$f")
  now=$(date +%s)
  local age_days=$(( (now - mtime) / 86400 ))
  (( age_days >= STALE_DAYS ))
}

# should_skip: in --resume mode, skip if the canary output is fresh
should_skip() {
  local canary="$1"
  if [[ "$RESUME" == "true" ]] && ! is_stale "$canary"; then
    log "  --resume: $canary is fresh - skipping phase"
    return 0
  fi
  return 1
}

phase_requested() {
  local p="$1"
  [[ ",$PHASES," == *",${p},"* ]]
}

# Build first-party repo list once for all phases
build_first_party_repos() {
  local has_forks_list
  has_forks_list=$(jq 'has("forks_skipped")' "$MANIFEST")

  if [[ "$has_forks_list" != "true" ]]; then
    log "  Old manifest schema - fetching isFork status to derive first-party list..."
    local fork_set
    fork_set=$(gh repo list "$ORG" --limit 1000 --json name,isFork 2>/dev/null \
      | jq -r '.[] | select(.isFork == true) | .name' | sort -u)
    local forks_json total_forks
    forks_json=$(echo "$fork_set" | jq -R . | jq -s .)
    total_forks=$(echo "$forks_json" | jq 'length')
    jq --argjson forks_skipped "$forks_json" \
       --argjson total_forks_skipped "$total_forks" \
       '. + {forks_skipped: $forks_skipped, total_forks_skipped: $total_forks_skipped}' \
       "$MANIFEST" > "$MANIFEST.tmp" && mv "$MANIFEST.tmp" "$MANIFEST"
    ok "  Patched manifest with forks_skipped"
  fi

  local all_repos fork_set first_party=""
  all_repos=$(jq -r '.workflow_files[]' "$MANIFEST" | cut -d'/' -f1 | sort -u)
  fork_set=$(jq -r '.forks_skipped[]? // empty' "$MANIFEST" | sort -u)

  while IFS= read -r repo; do
    if ! echo "$fork_set" | grep -qxF -- "$repo"; then
      first_party="$first_party"$'\n'"$repo"
    fi
  done <<< "$all_repos"
  echo "$first_party" | grep -v '^$' || true
}

# ─────────────────────────────────────────────────────────────────────────────
# Phase 1 - Per-repo posture (org context + _meta.json per repo)
# ─────────────────────────────────────────────────────────────────────────────
phase_1() {
  hdr "Phase 1 - Per-repo posture (_org-context.json + _meta.json)"

  local org_ctx="$AUDIT_DIR/_org-context.json"
  if should_skip "$org_ctx"; then
    PHASE_OK+=("1")
    return 0
  fi

  # Org-level
  log "Org-level fetch..."
  local actions_policy allowed_actions workflow_perms runner_groups secret_alerts
  actions_policy=$(gh_api_safe       "orgs/$ORG/actions/permissions")
  allowed_actions=$(gh_api_safe      "orgs/$ORG/actions/permissions/selected-actions")
  workflow_perms=$(gh_api_safe       "orgs/$ORG/actions/permissions/workflow")
  runner_groups=$(gh_api_array_safe  "orgs/$ORG/actions/runner-groups")
  secret_alerts=$(gh_api_array_safe  "orgs/$ORG/secret-scanning/alerts?state=open&per_page=1")
  local secret_alert_count
  secret_alert_count=$(echo "$secret_alerts" | jq 'length' 2>/dev/null || echo '"unavailable"')

  # Validate each as JSON before --argjson
  for v in actions_policy allowed_actions workflow_perms runner_groups; do
    if ! echo "${!v}" | jq empty >/dev/null 2>&1; then
      eval "$v='{}'"
    fi
  done

  jq -n \
    --argjson actions_policy "$actions_policy" \
    --argjson allowed_actions "$allowed_actions" \
    --argjson workflow_perms "$workflow_perms" \
    --argjson runner_groups "$runner_groups" \
    --argjson secret_alert_count "$secret_alert_count" \
    --arg fetched_at "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" \
    '{
      fetched_at: $fetched_at,
      actions_policy: $actions_policy,
      allowed_actions: $allowed_actions,
      default_workflow_permissions: $workflow_perms,
      runner_groups: $runner_groups,
      secret_scanning_open_alerts: $secret_alert_count
    }' > "$org_ctx"
  ok "  Wrote $org_ctx"

  # Per-repo
  local repos count=0 total
  repos=$(build_first_party_repos)
  total=$(printf '%s' "$repos" | grep -c . || true); total=${total:-0}
  log "Per-repo fetch ($total first-party repos)..."

  while IFS= read -r repo; do
    [[ -n "$repo" ]] || continue
    count=$((count + 1))
    local meta="$AUDIT_DIR/$repo/_meta.json"
    [[ -d "$AUDIT_DIR/$repo" ]] || { warn "  [$count/$total] $repo - no directory; skipping"; continue; }
    if should_skip "$meta"; then continue; fi

    echo "[$count/$total] $repo"

    local repo_meta is_private default_branch security_analysis
    repo_meta=$(gh_api_safe "repos/$ORG/$repo")
    is_private=$(echo "$repo_meta" | jq -r '.private // "unknown"')
    default_branch=$(echo "$repo_meta" | jq -r '.default_branch // "main"')
    security_analysis=$(echo "$repo_meta" | jq '{
      secret_scanning: (.security_and_analysis.secret_scanning.status // "unknown"),
      secret_scanning_push_protection: (.security_and_analysis.secret_scanning_push_protection.status // "unknown"),
      advanced_security: (.security_and_analysis.advanced_security.status // "unknown"),
      dependabot_security_updates: (.security_and_analysis.dependabot_security_updates.status // "unknown")
    }' 2>/dev/null || echo '{}')

    local bp_raw branch_protection all_branches
    bp_raw=$(gh api "repos/$ORG/$repo/branches/$default_branch/protection" 2>/dev/null || echo "")
    if [[ -z "$bp_raw" ]] || echo "$bp_raw" | jq -e 'has("message")' >/dev/null 2>&1; then
      branch_protection='"not_configured"'
    else
      branch_protection="$bp_raw"
    fi
    all_branches=$(gh api "repos/$ORG/$repo/branches" \
      --jq '[.[] | {name: .name, protected: .protected}]' 2>/dev/null || echo "[]")

    # Environments
    local environments_raw env_names env_details="[]"
    environments_raw=$(gh_api_safe "repos/$ORG/$repo/environments")
    env_names=$(echo "$environments_raw" | jq -r '.environments[]?.name // empty' 2>/dev/null || true)
    if [[ -n "$env_names" ]]; then
      local env_array=()
      while IFS= read -r env_name; do
        env_array+=("$(gh_api_safe "repos/$ORG/$repo/environments/$env_name")")
      done <<< "$env_names"
      env_details=$(printf '%s\n' "${env_array[@]}" | jq -s '.')
    fi

    # CodeQL + Dependabot - route through safe wrappers
    local codeql_raw codeql_status dependabot_raw dependabot_open
    codeql_raw=$(gh_api_array_safe "repos/$ORG/$repo/code-scanning/analyses?per_page=1")
    if echo "$codeql_raw" | jq -e 'type=="array" and length > 0' >/dev/null 2>&1; then
      codeql_status="enabled"
    elif echo "$codeql_raw" | jq -e 'type=="array"' >/dev/null 2>&1; then
      codeql_status="no_analyses"
    else
      codeql_status="unavailable"
    fi

    dependabot_raw=$(gh_api_array_safe "repos/$ORG/$repo/dependabot/alerts?state=open&per_page=1")
    if echo "$dependabot_raw" | jq -e 'type=="array"' >/dev/null 2>&1; then
      dependabot_open=$(echo "$dependabot_raw" | jq 'length')
    else
      dependabot_open='"unavailable"'
    fi

    jq -n \
      --arg repo "$repo" --arg org "$ORG" \
      --arg fetched_at "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" \
      --arg is_private "$is_private" \
      --arg default_branch "$default_branch" \
      --argjson security_analysis "$security_analysis" \
      --argjson branch_protection "$branch_protection" \
      --argjson all_branches "$all_branches" \
      --argjson environments "$env_details" \
      --arg codeql_status "$codeql_status" \
      --argjson dependabot_open "$dependabot_open" \
      '{
        repo: $repo, org: $org, fetched_at: $fetched_at,
        is_private: ($is_private | if . == "true" then true elif . == "false" then false else . end),
        default_branch: $default_branch,
        security_analysis: $security_analysis,
        branch_protection: $branch_protection,
        all_branches: $all_branches,
        environments: $environments,
        codeql_status: $codeql_status,
        dependabot_open_alerts: $dependabot_open
      }' > "$meta"
  done <<< "$repos"

  ok "Phase 1 complete ($count repos processed)"
  PHASE_OK+=("1")
}

# ─────────────────────────────────────────────────────────────────────────────
# Phase 2 - Per-repo final detail (CODEOWNERS, dependabot.yml, secrets, webhooks, BP detail)
# ─────────────────────────────────────────────────────────────────────────────
phase_2() {
  hdr "Phase 2 - Per-repo final detail (_org-final-context.json + _final-context.json)"

  local org_final="$AUDIT_DIR/_org-final-context.json"
  if should_skip "$org_final"; then
    PHASE_OK+=("2")
    return 0
  fi

  # Org-level final
  local org_rulesets ruleset_count org_secrets_raw org_secrets org_secret_count
  org_rulesets=$(gh_api_array_safe "orgs/$ORG/rulesets")
  ruleset_count=$(echo "$org_rulesets" | jq 'if type=="array" then length else 0 end' 2>/dev/null || echo 0)
  org_secrets_raw=$(gh_api_safe "orgs/$ORG/actions/secrets")
  org_secrets=$(echo "$org_secrets_raw" | jq '[.secrets[]?.name] // []' 2>/dev/null || echo "[]")
  org_secret_count=$(echo "$org_secrets" | jq 'length' 2>/dev/null || echo 0)

  jq -n \
    --arg fetched_at "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" \
    --argjson org_rulesets "$org_rulesets" \
    --argjson ruleset_count "$ruleset_count" \
    --argjson org_secret_names "$org_secrets" \
    --argjson org_secret_count "$org_secret_count" \
    '{
      fetched_at: $fetched_at,
      org_rulesets: $org_rulesets,
      org_ruleset_count: $ruleset_count,
      org_secret_names: $org_secret_names,
      org_secret_count: $org_secret_count
    }' > "$org_final"
  ok "  Wrote $org_final (rulesets: $ruleset_count, org secrets: $org_secret_count)"

  # Per-repo
  local repos count=0 total summary_rows=()
  repos=$(build_first_party_repos)
  total=$(printf '%s' "$repos" | grep -c . || true); total=${total:-0}

  # Helper: does a file path exist in a repo?
  file_exists() {
    local repo="$1" path="$2"
    local result
    result=$(gh api "repos/$ORG/$repo/contents/$path" 2>/dev/null) || { echo "false"; return; }
    echo "$result" | jq -e 'has("name")' >/dev/null 2>&1 && echo "true" || echo "false"
  }

  log "Per-repo final fetch ($total repos)..."
  while IFS= read -r repo; do
    [[ -n "$repo" ]] || continue
    count=$((count + 1))
    local out="$AUDIT_DIR/$repo/_final-context.json"
    [[ -d "$AUDIT_DIR/$repo" ]] || { warn "  [$count/$total] $repo - no directory; skipping"; continue; }
    if should_skip "$out"; then continue; fi

    echo "[$count/$total] $repo"

    # default_branch from _meta.json if available
    local meta="$AUDIT_DIR/$repo/_meta.json" default_branch="main"
    if [[ -f "$meta" ]]; then
      default_branch=$(jq -r '.default_branch // "main"' "$meta")
    fi

    # 2a. Branch protection DETAIL
    local bp_detail bp_required_reviews bp_dismiss_stale bp_code_owner_review
    local bp_enforce_admins bp_allow_force bp_allow_deletions bp_required_checks bp_strict
    local protection_status
    bp_detail=$(gh_api_safe "repos/$ORG/$repo/branches/$default_branch/protection" "null")
    if [[ "$bp_detail" != "null" ]] && [[ "$bp_detail" != "{}" ]]; then
      bp_required_reviews=$(echo "$bp_detail" | jq '.required_pull_request_reviews.required_approving_review_count // 0')
      bp_dismiss_stale=$(echo "$bp_detail" | jq '.required_pull_request_reviews.dismiss_stale_reviews // false')
      bp_code_owner_review=$(echo "$bp_detail" | jq '.required_pull_request_reviews.require_code_owner_reviews // false')
      bp_enforce_admins=$(echo "$bp_detail" | jq '.enforce_admins.enabled // false')
      bp_allow_force=$(echo "$bp_detail" | jq '.allow_force_pushes.enabled // false')
      bp_allow_deletions=$(echo "$bp_detail" | jq '.allow_deletions.enabled // false')
      bp_required_checks=$(echo "$bp_detail" | jq '[.required_status_checks.contexts[]? // empty] | length')
      bp_strict=$(echo "$bp_detail" | jq '.required_status_checks.strict // false')
      protection_status="configured"
    else
      bp_required_reviews=0; bp_dismiss_stale="false"; bp_code_owner_review="false"
      bp_enforce_admins="false"; bp_allow_force="false"; bp_allow_deletions="false"
      bp_required_checks=0; bp_strict="false"; protection_status="not_configured"
    fi

    # 2b. CODEOWNERS
    local co_root co_github co_docs codeowners_exists="false" codeowners_path="none"
    co_root=$(file_exists "$repo" "CODEOWNERS")
    co_github=$(file_exists "$repo" ".github/CODEOWNERS")
    co_docs=$(file_exists "$repo" "docs/CODEOWNERS")
    if [[ "$co_github" == "true" ]]; then
      codeowners_exists="true"; codeowners_path=".github/CODEOWNERS"
    elif [[ "$co_root" == "true" ]]; then
      codeowners_exists="true"; codeowners_path="CODEOWNERS"
    elif [[ "$co_docs" == "true" ]]; then
      codeowners_exists="true"; codeowners_path="docs/CODEOWNERS"
    fi

    # 2c. dependabot.yml
    local dependabot_yml
    dependabot_yml=$(file_exists "$repo" ".github/dependabot.yml")
    if [[ "$dependabot_yml" == "false" ]]; then
      dependabot_yml=$(file_exists "$repo" ".github/dependabot.yaml")
    fi

    # 2d. Actions secrets (names only)
    local secrets_raw secret_names secret_count high_risk_secrets high_risk_count
    secrets_raw=$(gh_api_safe "repos/$ORG/$repo/actions/secrets")
    secret_names=$(echo "$secrets_raw" | jq '[.secrets[]?.name] // []' 2>/dev/null || echo "[]")
    secret_count=$(echo "$secret_names" | jq 'length' 2>/dev/null || echo 0)
    high_risk_secrets=$(echo "$secret_names" | jq '[.[] | select(
      test("AWS_SECRET|AWS_ACCESS|GCP_SA|AZURE_CLIENT|VAULT_TOKEN|DEPLOY_KEY|SSH_PRIVATE|PAT|PERSONAL_ACCESS|API_KEY|DATABASE_URL|DB_PASSWORD|PROD_"; "i")
    )]' 2>/dev/null || echo "[]")
    high_risk_count=$(echo "$high_risk_secrets" | jq 'length' 2>/dev/null || echo 0)

    # 2e. Webhooks
    local hooks_raw hook_count hooks_summary
    hooks_raw=$(gh_api_array_safe "repos/$ORG/$repo/hooks")
    hook_count=$(echo "$hooks_raw" | jq 'if type=="array" then length else 0 end' 2>/dev/null || echo 0)
    hooks_summary=$(echo "$hooks_raw" | jq '[.[]? | {id: .id, url: .config.url, events: .events, active: .active}]' 2>/dev/null || echo "[]")

    # Write _final-context.json
    jq -n \
      --arg repo "$repo" \
      --arg fetched_at "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" \
      --arg default_branch "$default_branch" \
      --arg protection_status "$protection_status" \
      --argjson bp_detail "$( [[ "$bp_detail" != "null" ]] && echo "$bp_detail" || echo 'null' )" \
      --argjson bp_required_reviews "$bp_required_reviews" \
      --argjson bp_dismiss_stale "$bp_dismiss_stale" \
      --argjson bp_code_owner_review "$bp_code_owner_review" \
      --argjson bp_enforce_admins "$bp_enforce_admins" \
      --argjson bp_allow_force "$bp_allow_force" \
      --argjson bp_allow_deletions "$bp_allow_deletions" \
      --argjson bp_required_checks "$bp_required_checks" \
      --argjson bp_strict "$bp_strict" \
      --argjson codeowners_exists "$( [[ "$codeowners_exists" == "true" ]] && echo 'true' || echo 'false' )" \
      --arg codeowners_path "$codeowners_path" \
      --argjson dependabot_yml "$( [[ "$dependabot_yml" == "true" ]] && echo 'true' || echo 'false' )" \
      --argjson secret_names "$secret_names" \
      --argjson secret_count "$secret_count" \
      --argjson high_risk_secrets "$high_risk_secrets" \
      --argjson high_risk_count "$high_risk_count" \
      --argjson webhook_count "$hook_count" \
      --argjson webhooks "$hooks_summary" \
      '{
        repo: $repo, fetched_at: $fetched_at, default_branch: $default_branch,
        branch_protection: {
          status: $protection_status,
          required_reviews: $bp_required_reviews,
          dismiss_stale_reviews: $bp_dismiss_stale,
          require_code_owner_reviews: $bp_code_owner_review,
          enforce_admins: $bp_enforce_admins,
          allow_force_pushes: $bp_allow_force,
          allow_deletions: $bp_allow_deletions,
          required_status_check_count: $bp_required_checks,
          strict_status_checks: $bp_strict
        },
        codeowners: { exists: $codeowners_exists, path: $codeowners_path },
        dependabot_yml: { exists: $dependabot_yml },
        secrets: {
          count: $secret_count, names: $secret_names,
          high_risk_names: $high_risk_secrets, high_risk_count: $high_risk_count
        },
        webhooks: { count: $webhook_count, detail: $webhooks }
      }' > "$out"

    summary_rows+=("{\"repo\":\"$repo\",\"bp_status\":\"$protection_status\",\"bp_required_reviews\":$bp_required_reviews,\"bp_enforce_admins\":$bp_enforce_admins,\"bp_code_owner_review\":$bp_code_owner_review,\"bp_allow_force\":$bp_allow_force,\"codeowners\":$codeowners_exists,\"dependabot_yml\":$dependabot_yml,\"secret_count\":$secret_count,\"high_risk_secret_count\":$high_risk_count,\"webhook_count\":$hook_count}")
  done <<< "$repos"

  # Aggregate summary
  local summary_json="["
  local first=true
  for row in ${summary_rows[@]+"${summary_rows[@]}"}; do
    [[ "$first" == "true" ]] && first=false || summary_json+=","
    summary_json+="$row"
  done
  summary_json+="]"

  echo "$summary_json" | jq '{
    total_repos: length,
    branch_protection: {
      fully_configured:           [.[] | select(.bp_status == "configured")] | length,
      not_configured:             [.[] | select(.bp_status == "not_configured")] | length,
      with_required_reviews_gt0:  [.[] | select(.bp_required_reviews > 0)] | length,
      with_code_owner_review:     [.[] | select(.bp_code_owner_review == true)] | length,
      with_enforce_admins:        [.[] | select(.bp_enforce_admins == true)] | length,
      allowing_force_push:        [.[] | select(.bp_allow_force == true)] | length
    },
    codeowners: {
      repos_with_codeowners:    [.[] | select(.codeowners == true)] | length,
      repos_without_codeowners: [.[] | select(.codeowners == false)] | length
    },
    dependabot_yml: {
      repos_with_dependabot_yml:    [.[] | select(.dependabot_yml == true)] | length,
      repos_without_dependabot_yml: [.[] | select(.dependabot_yml == false)] | length
    },
    secrets: {
      repos_with_no_secrets:        [.[] | select(.secret_count == 0)] | length,
      repos_with_high_risk_secrets: [.[] | select(.high_risk_secret_count > 0)] | length
    },
    webhooks: {
      repos_with_webhooks: [.[] | select(.webhook_count > 0)] | length
    }
  }' > "$AUDIT_DIR/_final-summary.json"
  echo "$summary_json" > "$AUDIT_DIR/_final-summary-rows.json"

  ok "Phase 2 complete ($count repos processed)"
  ok "  Aggregate: $AUDIT_DIR/_final-summary.json"
  PHASE_OK+=("2")
}

# ─────────────────────────────────────────────────────────────────────────────
# Phase 3 - AWS OIDC role enumeration (Class 13h Option C)
# ─────────────────────────────────────────────────────────────────────────────
phase_3() {
  hdr "Phase 3 - AWS OIDC role enumeration (_oidc-roles.json)"

  local out_json="$AUDIT_DIR/_oidc-roles.json"
  local out_md="$AUDIT_DIR/_oidc-roles-review.md"

  if should_skip "$out_json"; then
    PHASE_OK+=("3")
    return 0
  fi

  if ! command -v aws &>/dev/null; then
    warn "aws CLI not found - skipping Phase 3. Class 13h (stale-role detection) will use Option B (manual)."
    PHASE_SKIP+=("3")
    return 1
  fi

  if ! aws sts get-caller-identity &>/dev/null; then
    warn "aws CLI not authenticated - skipping Phase 3. Class 13h will use Option B."
    PHASE_SKIP+=("3")
    return 1
  fi

  local caller_account caller_arn
  caller_account=$(aws sts get-caller-identity --query Account --output text)
  caller_arn=$(aws sts get-caller-identity --query Arn --output text)
  log "Currently authenticated to AWS account: $caller_account ($caller_arn)"
  warn "Phase 3 will only enumerate roles in account $caller_account."
  warn "For cross-account coverage, re-run after SSO into each account, or use AssumeRole."

  # Extract every role ARN referenced in workflows
  local roles_referenced
  roles_referenced=$(grep -RhoE 'arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+' "$AUDIT_DIR" 2>/dev/null | sort -u)
  local total
  total=$(printf '%s' "$roles_referenced" | grep -c . || true); total=${total:-0}
  log "Found $total unique IAM role ARN(s) referenced in workflows"

  # Also: enumerate ALL roles trusting GitHub OIDC in current account
  log "Enumerating GitHub-OIDC-trusting roles in $caller_account..."
  local all_roles_json
  all_roles_json=$(aws iam list-roles --output json 2>/dev/null || echo '{"Roles":[]}')

  # Filter to roles trusting GitHub Actions OIDC
  local oidc_role_names
  oidc_role_names=$(echo "$all_roles_json" | jq -r '.Roles[]
    | select(.AssumeRolePolicyDocument | tostring | contains("token.actions.githubusercontent.com"))
    | .RoleName')

  local oidc_count
  oidc_count=$(printf '%s' "$oidc_role_names" | grep -c . || true); oidc_count=${oidc_count:-0}
  log "Found $oidc_count role(s) trusting GitHub OIDC in account $caller_account"

  # Build the per-account roles array
  local roles_array="[]"
  local tmp_roles; tmp_roles=$(mktemp)
  trap 'rm -f "$tmp_roles"' RETURN

  while IFS= read -r role_name; do
    [[ -n "$role_name" ]] || continue

    local role_detail trust_doc last_used last_region sub_claims aud_claims
    role_detail=$(aws iam get-role --role-name "$role_name" --output json 2>/dev/null || echo '{}')
    trust_doc=$(echo "$role_detail" | jq '.Role.AssumeRolePolicyDocument // {}')
    last_used=$(echo "$role_detail" | jq -r '.Role.RoleLastUsed.LastUsedDate // empty')
    last_region=$(echo "$role_detail" | jq -r '.Role.RoleLastUsed.Region // empty')

    sub_claims=$(echo "$trust_doc" | jq '[.. | objects | ."token.actions.githubusercontent.com:sub"? // empty] | flatten | unique')
    aud_claims=$(echo "$trust_doc" | jq '[.. | objects | ."token.actions.githubusercontent.com:aud"? // empty] | flatten | unique')

    # Validate
    [[ -z "$sub_claims" ]] && sub_claims="[]"
    [[ -z "$aud_claims" ]] && aud_claims="[]"

    jq -n \
      --arg name "$role_name" \
      --arg arn "arn:aws:iam::${caller_account}:role/${role_name}" \
      --argjson sub_claims "$sub_claims" \
      --argjson aud_claims "$aud_claims" \
      --arg last_used_date "$last_used" \
      --arg last_used_region "$last_region" \
      '{
        name: $name,
        arn: $arn,
        sub_claims: $sub_claims,
        aud_claims: $aud_claims,
        last_used_date: (if $last_used == "" then null else $last_used end),
        last_used_region: (if $last_used_region == "" then null else $last_used_region end)
      }' >> "$tmp_roles"
  done <<< "$oidc_role_names"

  # Combine all roles into single array
  roles_array=$(jq -s '.' "$tmp_roles" 2>/dev/null || echo "[]")
  rm -f "$tmp_roles"

  # Write _oidc-roles.json
  jq -n \
    --arg fetched_at "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" \
    --arg caller_account "$caller_account" \
    --argjson role_arns_referenced_in_workflows "$(echo "$roles_referenced" | jq -R . | jq -s .)" \
    --argjson roles_array "$roles_array" \
    '{
      fetched_at: $fetched_at,
      caller_account: $caller_account,
      cross_account_warning: "Only account \($caller_account) was enumerated. Re-run with SSO into each cloud account for full cross-account coverage.",
      role_arns_referenced_in_workflows: $role_arns_referenced_in_workflows,
      by_account: {
        ($caller_account): {
          github_oidc_roles: $roles_array
        }
      }
    }' > "$out_json"
  ok "  Wrote $out_json"

  # Build Markdown review table
  {
    echo "# AWS GitHub OIDC Trust Policy Review"
    echo ""
    echo "**Account enumerated:** \`$caller_account\`"
    echo "**Fetched:** $(date -u +'%Y-%m-%dT%H:%M:%SZ')"
    echo ""
    echo "## Roles trusting GitHub OIDC in this account"
    echo ""
    echo "| Role | sub claims | aud | Last used | Risk |"
    echo "|---|---|---|---|---|"

    echo "$roles_array" | jq -r '.[] |
      [.name,
       (.sub_claims | join("; ")),
       (.aud_claims | join("; ")),
       (.last_used_date // "NEVER"),
       (
         if (.sub_claims | length) == 0 then "HIGH - no sub condition"
         elif (.sub_claims | join(",") | test("repo:[^/]+/\\*")) then "HIGH - org wildcard"
         elif (.sub_claims | join(",") | test(":\\*$")) then "HIGH - any branch/ref/PR in repo"
         elif (.sub_claims | join(",") | test("environment:production|ref:refs/heads/(main|master|production)")) then "LOW - scoped"
         else "REVIEW"
         end
       )
      ] | "| `\(.[0])` | `\(.[1])` | `\(.[2])` | \(.[3]) | \(.[4]) |"
    '

    echo ""
    echo "## Role ARNs referenced in workflows (cross-account scan)"
    echo ""
    echo "These ARNs appear in workflow YAML. Roles in accounts other than \`$caller_account\` cannot be read from the current credentials."
    echo ""

    echo "$roles_referenced" | while read -r arn; do
      [[ -n "$arn" ]] || continue
      local acct=$(echo "$arn" | sed -E 's#arn:aws:iam::([0-9]{12}):.*#\1#')
      local rname=$(echo "$arn" | sed -E 's#arn:aws:iam::[0-9]{12}:role/##')
      local readable
      if [[ "$acct" == "$caller_account" ]]; then
        readable="READABLE (see table above)"
      else
        readable="UNREADABLE - re-run in account $acct"
      fi
      echo "- \`$arn\` - $readable"
    done
  } > "$out_md"

  ok "  Wrote $out_md"
  ok "Phase 3 complete ($oidc_count GitHub OIDC roles in $caller_account)"
  PHASE_OK+=("3")
}

# ─────────────────────────────────────────────────────────────────────────────
# Phase 4 - Fast YAML-only pwn-request pre-scan
# ─────────────────────────────────────────────────────────────────────────────
phase_4() {
  hdr "Phase 4 - pull_request_target pre-scan"

  local out="$AUDIT_DIR/_pwn-request-scan.txt"
  if should_skip "$out"; then
    PHASE_OK+=("4")
    return 0
  fi

  local total prt_files
  total=$(find "$AUDIT_DIR" \( -name "*.yml" -o -name "*.yaml" \) ! -name "_*" 2>/dev/null | wc -l | tr -d ' ')
  prt_files=$(grep -rl "pull_request_target" "$AUDIT_DIR" --include="*.yml" --include="*.yaml" 2>/dev/null || true)

  {
    echo "# pull_request_target pre-scan"
    echo "# Generated: $(date -u +'%Y-%m-%dT%H:%M:%SZ')"
    echo "# Files scanned: $total"
    echo ""

    if [[ -z "$prt_files" ]]; then
      echo "STATUS: CLEAN"
      echo "No pull_request_target found in any workflow."
      ok "  Clean - no pull_request_target in any workflow"
    else
      local vuln=0 review=0
      while IFS= read -r file; do
        [[ -n "$file" ]] || continue
        local repo filename
        repo=${file#"$AUDIT_DIR"/}; repo=${repo%%/*}
        filename=$(basename "$file")

        if grep -qE "ref.*\.head\.|head\.sha|pull_request\.head\.ref" "$file" 2>/dev/null; then
          echo "VULNERABLE: $repo/$filename"
          echo "  pull_request_target + head ref checkout"
          grep -n "pull_request_target\|head\.sha\|head\.ref" "$file" | sed 's/^/  /'
          echo ""
          vuln=$((vuln + 1))
        else
          echo "REVIEW: $repo/$filename"
          echo "  pull_request_target present, no head checkout detected"
          grep -n "pull_request_target" "$file" | sed 's/^/  /'
          echo ""
          review=$((review + 1))
        fi
      done <<< "$prt_files"

      echo ""
      echo "SUMMARY: $vuln vulnerable, $review review-needed"
      ok "  $vuln VULNERABLE, $review REVIEW-NEEDED"
    fi
  } > "$out"

  ok "  Wrote $out"
  PHASE_OK+=("4")
}

# ─────────────────────────────────────────────────────────────────────────────
# Run requested phases
# ─────────────────────────────────────────────────────────────────────────────
for p in 1 2 3 4; do
  if phase_requested "$p"; then
    "phase_$p" || PHASE_FAIL+=("$p")
  else
    log "Skipping phase $p (not in --phases $PHASES)"
  fi
done

# ─────────────────────────────────────────────────────────────────────────────
# Stamp manifest with run metadata
# ─────────────────────────────────────────────────────────────────────────────
hdr "Stamping manifest"
jq \
  --arg context_fetched_at "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" \
  --argjson phases_ok "$(printf '%s\n' "${PHASE_OK[@]:-}" | jq -R . | jq -s '[.[] | select(. != "")]')" \
  --argjson phases_failed "$(printf '%s\n' "${PHASE_FAIL[@]:-}" | jq -R . | jq -s '[.[] | select(. != "")]')" \
  '. + {
    context_fetched_at: $context_fetched_at,
    phases_ok: $phases_ok,
    phases_failed: $phases_failed
  }' "$MANIFEST" > "$MANIFEST.tmp" && mv "$MANIFEST.tmp" "$MANIFEST"

# ─────────────────────────────────────────────────────────────────────────────
# Summary
# ─────────────────────────────────────────────────────────────────────────────
echo ""
echo "════════════════════════════════════════════════════════"
echo "  CONTEXT FETCH COMPLETE"
echo "════════════════════════════════════════════════════════"
echo ""
echo "  Org:               $ORG"
echo "  Audit dir:         $AUDIT_DIR"
echo "  Depth:             $DEPTH"
echo "  Requested phases:  $PHASES"
echo "  Successful:        ${PHASE_OK[*]:-(none)}"
echo "  Failed:            ${PHASE_FAIL[*]:-(none)}"
echo "  Skipped:           ${PHASE_SKIP[*]:-(none)}"
echo ""
echo "  Files written:"
[[ "${PHASE_OK[*]:-}" == *"1"* ]] && echo "    Phase 1: $AUDIT_DIR/_org-context.json + <repo>/_meta.json"
[[ "${PHASE_OK[*]:-}" == *"2"* ]] && echo "    Phase 2: $AUDIT_DIR/_org-final-context.json + <repo>/_final-context.json + _final-summary.json"
[[ "${PHASE_OK[*]:-}" == *"3"* ]] && echo "    Phase 3: $AUDIT_DIR/_oidc-roles.json + _oidc-roles-review.md"
[[ "${PHASE_OK[*]:-}" == *"4"* ]] && echo "    Phase 4: $AUDIT_DIR/_pwn-request-scan.txt"
echo ""
echo "  Next step:"
echo "    Invoke the github-actions-reviewer skill - it expects all the above"
echo "    files at these paths and will degrade gracefully on missing ones."
echo ""

if [[ ${#PHASE_FAIL[@]} -gt 0 ]]; then
  exit 2
fi
exit 0
