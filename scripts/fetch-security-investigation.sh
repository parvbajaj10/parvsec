#!/usr/bin/env bash
# fetch-security-investigation.sh
#
# SIBLING SCRIPT to fetch-ci-audit-context.sh - not part of the github-actions-reviewer
# skill's required input corpus.
#
# This script fetches FORENSIC / RUNTIME / AUDIT-LOG data:
#   - Org audit log (last N days): repository_dispatch events, branch protection
#     changes, secret events, GitHub App installs, push history, force pushes
#   - Per-critical-repo: workflow run actors, signed commit status, deploy keys
#
# Use cases for this script (NOT for routine config audit):
#   - Incident response - "if exploitation occurred, who would the actor be?"
#   - Threat hunting - actor behavior anomalies, force-push history
#   - Post-finding verification - "has this workflow actually been triggered
#     by external users since its introduction?"
#
# Why it's separate from fetch-ci-audit-context.sh:
#   - Requires admin:org token scope (higher privilege than the config audit needs)
#   - Audit log API is paginated and expensive - full run takes 30+ minutes
#   - The github-actions-reviewer skill itself does NOT consume this output;
#     it's for human-investigator review
#   - Mixing forensic + config in one script would slow the common path
#
# Prerequisites:
#   - gh CLI authenticated with admin:org scope (NOT just read:org)
#   - jq installed
#   - <mirror>/_manifest.json must exist (provides org name)
#
# Usage:
#   ./fetch-security-investigation.sh
#   ./fetch-security-investigation.sh --window-days 30
#   ./fetch-security-investigation.sh --org ExampleCorp --output investigation/

set -uo pipefail
IFS=$'\n\t'

# ── Defaults / args ───────────────────────────────────────────────────────────
AUDIT_DIR="${PARVSEC_CI_MIRROR_DIR:-ci-workflow-mirror}"
OUT="investigation"
WINDOW_DAYS=90
ORG=""

# Repos to investigate deeply (deploy keys, signed commits, force pushes).
# EMPTY BY DESIGN - this tool ships with no estate baked in. Supply them:
#   --repos a,b,c          deep-dive these repos
#   --reusable-repo NAME   the shared reusable-workflow repo, if you have one
# Sections needing a value you did not supply are SKIPPED with a note, never
# silently queried against a placeholder.
CRITICAL_REPOS=()
REUSABLE_REPO=""

need_val() { [[ $# -ge 2 ]] || { echo "[ERROR] $1 requires a value" >&2; exit 2; }; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --audit-dir)     need_val "$@"; AUDIT_DIR="$2"; shift 2 ;;
    --output)        need_val "$@"; OUT="$2"; shift 2 ;;
    --window-days)   need_val "$@"
                     [[ "$2" =~ ^[0-9]+$ ]] || { echo "[ERROR] --window-days must be an integer" >&2; exit 2; }
                     WINDOW_DAYS="$2"; shift 2 ;;
    --org)           need_val "$@"; ORG="$2"; shift 2 ;;
    --repos)         need_val "$@"; IFS="," read -r -a CRITICAL_REPOS <<< "$2"; shift 2 ;;
    --reusable-repo) need_val "$@"; REUSABLE_REPO="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,33p' "$0"; exit 0 ;;
    *)
      echo "[ERROR] Unknown option: $1" >&2
      exit 1 ;;
  esac
done

# ── Helpers ───────────────────────────────────────────────────────────────────
log()  { echo "[INFO]  $*"; }
ok()   { echo "[OK]    $*"; }
warn() { echo "[WARN]  $*"; }
err()  { echo "[ERROR] $*" >&2; }
hdr()  { echo ""; echo "━━━ $* ━━━"; echo ""; }

gh_safe() {
  local endpoint="$1" fallback="${2:-[]}"
  local raw
  raw=$(gh api "$endpoint" 2>/dev/null) || { echo "$fallback"; return; }
  if echo "$raw" | jq -e 'type=="object" and has("message")' >/dev/null 2>&1; then
    warn "  $endpoint → $(echo "$raw" | jq -r '.message')"
    echo "$fallback"
  else
    echo "$raw"
  fi
}

# Audit log uses pagination
gh_audit() {
  local phrase="$1" limit="${2:-100}"
  gh api "orgs/$ORG/audit-log?phrase=${phrase}+created:%3E${AUDIT_SINCE}&per_page=100&order=desc" \
    --paginate 2>/dev/null | jq -s 'add // []' | jq ".[0:$limit]" 2>/dev/null || echo "[]"
}

# ── Preflight ─────────────────────────────────────────────────────────────────
hdr "Preflight"

for cmd in gh jq; do
  if ! command -v "$cmd" &>/dev/null; then
    err "'$cmd' not found"; exit 1
  fi
done

if ! gh auth status &>/dev/null; then
  err "gh CLI not authenticated"
  exit 1
fi

# Org name: from arg, or from _manifest.json
if [[ -z "$ORG" ]]; then
  MANIFEST="$AUDIT_DIR/_manifest.json"
  if [[ -f "$MANIFEST" ]]; then
    ORG=$(jq -r '.org // empty' "$MANIFEST")
  fi
fi
if [[ -z "$ORG" ]]; then
  err "Org not specified - pass --org <name> or run from a directory containing $AUDIT_DIR/_manifest.json"
  exit 1
fi

# Check admin:org scope
TOKEN_SCOPES=$(gh api /user --include 2>/dev/null \
  | grep -i '^x-oauth-scopes:' \
  | sed 's/^[Xx]-[Oo]auth-[Ss]copes:[[:space:]]*//' | tr -d '\r' || echo "")
if ! echo "$TOKEN_SCOPES" | grep -q 'admin:org'; then
  warn "Token does not have admin:org scope."
  warn "Audit log queries will likely return 403."
  warn "Fix: gh auth refresh -s admin:org"
fi

# Date window
AUDIT_SINCE=$(date -u -v-${WINDOW_DAYS}d +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null \
  || date -u -d "${WINDOW_DAYS} days ago" +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null)

log "Org              : $ORG"
log "Audit window     : Last ${WINDOW_DAYS} days (since $AUDIT_SINCE)"
log "Output dir       : $OUT"

mkdir -p "$OUT"

# ─────────────────────────────────────────────────────────────────────────────
# Tier 1 - Critical finding verification
# ─────────────────────────────────────────────────────────────────────────────
hdr "Tier 1 - repository_dispatch + branch protection + secret events"

# A placeholder reaching a live query would 404 and be reported as "no
# evidence" rather than "never asked" - refuse instead.
for _r in ${CRITICAL_REPOS[@]+"${CRITICAL_REPOS[@]}"} "$REUSABLE_REPO"; do
  case "$_r" in
    *"<"*|*">"*) echo "[ERROR] repo name '$_r' looks like an unsubstituted placeholder" >&2; exit 1 ;;
  esac
done

log "Fetching workflow run events..."
gh_audit "action:workflows.prepared_workflow_job" 200 > "$OUT/workflow-runs-recent.json"

if [[ -n "$REUSABLE_REPO" ]]; then
log "Fetching $REUSABLE_REPO runs specifically..."
gh_audit "action:workflows.prepared_workflow_job+repo:$ORG/$REUSABLE_REPO" 200 \
  > "$OUT/infra-workflow-runs.json"

# Actor breakdown for the reusable-workflow repo
jq '[.[] | {actor, event, workflow, created_at, repo}]
    | group_by(.actor)
    | map({actor: .[0].actor, run_count: length, events: map(.event) | unique})
    | sort_by(-.run_count)' \
  "$OUT/infra-workflow-runs.json" > "$OUT/infra-workflow-actors.json" 2>/dev/null || echo "[]" > "$OUT/infra-workflow-actors.json"
else
  warn "skipped reusable-workflow-repo analysis - pass --reusable-repo NAME to enable"
  echo "[]" > "$OUT/infra-workflow-runs.json"
  echo "[]" > "$OUT/infra-workflow-actors.json"
fi

log "Fetching branch protection change events..."
gh_audit "action:protected_branch" 200 > "$OUT/branch-protection-changes.json"
if [[ -n "$REUSABLE_REPO" ]]; then
gh_audit "action:protected_branch+repo:$ORG/$REUSABLE_REPO" 100 \
  > "$OUT/infra-branch-protection-history.json"
else
  echo "[]" > "$OUT/infra-branch-protection-history.json"
fi

log "Fetching comment-trigger workflow runs..."
for REPO in ${CRITICAL_REPOS[@]+"${CRITICAL_REPOS[@]}"}; do
  wf_file="$OUT/${REPO}-workflows.json"
  gh api "repos/$ORG/$REPO/actions/workflows" 2>/dev/null \
    | jq '[.workflows[] | {id, name, path, state}]' > "$wf_file" 2>/dev/null \
    || echo "[]" > "$wf_file"
  COMMENT_WF_ID=$(jq -r '.[] | select(.path | contains("comment-trigger")) | .id' \
    "$wf_file" 2>/dev/null | head -1)
  out_file="$OUT/${REPO}-comment-trigger-runs.json"
  if [[ -n "$COMMENT_WF_ID" && "$COMMENT_WF_ID" != "null" ]]; then
    gh api "repos/$ORG/$REPO/actions/workflows/$COMMENT_WF_ID/runs?per_page=50" \
      2>/dev/null | jq '[.workflow_runs[] | {
        id, status, conclusion, created_at, updated_at,
        triggering_actor: .triggering_actor.login,
        event, head_branch
      }]' > "$out_file" 2>/dev/null || echo "[]" > "$out_file"
    ok "  Wrote $(basename "$out_file") (workflow $COMMENT_WF_ID)"
  else
    echo "[]" > "$out_file"
  fi
done

log "Fetching secret events..."
gh_audit "action:secret" 200 > "$OUT/secret-events.json"
jq 'group_by(.action) | map({
  action: .[0].action,
  count: length,
  actors: map(.actor) | unique,
  repos: map(.repo) | unique | .[0:10]
})' "$OUT/secret-events.json" > "$OUT/secret-events-summary.json" 2>/dev/null || true

# ─────────────────────────────────────────────────────────────────────────────
# Tier 1 - Org membership changes
# ─────────────────────────────────────────────────────────────────────────────
hdr "Tier 1 - Org membership and permission events"

gh_audit "action:org.invite_member"     100 > "$OUT/org-member-invites.json"
gh_audit "action:org.remove_member"     100 > "$OUT/org-member-removals.json"
gh_audit "action:org.update_member"     100 > "$OUT/org-permission-changes.json"
gh_audit "action:repo.add_member"       200 > "$OUT/repo-member-additions.json"

# ─────────────────────────────────────────────────────────────────────────────
# Tier 2 - Hygiene checks (Apps, deploy keys, force push, signed commits)
# ─────────────────────────────────────────────────────────────────────────────
hdr "Tier 2 - GitHub Apps + deploy keys + force pushes + signed commits"

log "Fetching GitHub App installations..."
gh_safe "orgs/$ORG/installations" "{}" > "$OUT/github-apps-raw.json"
jq '[.installations[]? | {
  app_id, app_slug, created_at, updated_at,
  permissions, events, repository_selection,
  target_type
}]' "$OUT/github-apps-raw.json" > "$OUT/github-apps.json" 2>/dev/null \
  || echo "[]" > "$OUT/github-apps.json"

gh_audit "action:integration_installation" 100 > "$OUT/github-app-events.json"

log "Checking deploy keys on critical repos..."
# Accumulate compact objects and let jq assemble the array. The hand-rolled
# bracket/comma assembly emitted invalid JSON whenever one repo had >=2 keys,
# so the downstream `jq length` silently reported zero deploy keys.
dk_tmp=$(mktemp)
for REPO in ${CRITICAL_REPOS[@]+"${CRITICAL_REPOS[@]}"}; do
  KEYS=$(gh api "repos/$ORG/$REPO/keys" 2>/dev/null \
    | jq --arg repo "$REPO" '[.[] | {
        repo: $repo, id, title, key: .key[0:40],
        created_at, last_used, read_only
      }]' 2>/dev/null || echo "[]")
  COUNT=$(echo "$KEYS" | jq 'length' 2>/dev/null || echo 0)
  if [[ "${COUNT:-0}" -gt 0 ]]; then
    echo "$KEYS" | jq -c '.[]' >> "$dk_tmp"
    warn "  $REPO: $COUNT deploy key(s)"
  fi
done
jq -s '.' "$dk_tmp" > "$OUT/deploy-keys.json" 2>/dev/null || echo "[]" > "$OUT/deploy-keys.json"
rm -f "$dk_tmp"
gh_audit "action:deploy_key" 100 > "$OUT/deploy-key-events.json"

log "Fetching force push history..."
gh_audit "action:git.push+forced:true" 200 > "$OUT/force-push-events.json"
for REPO in ${CRITICAL_REPOS[@]+"${CRITICAL_REPOS[@]}"}; do
  gh_audit "action:git.push+repo:$ORG/$REPO" 50 > "$OUT/force-push-$REPO.json"
done

log "Checking signed commits on critical repos..."
echo "{" > "$OUT/signed-commits.json"
FIRST=true
for REPO in "${CRITICAL_REPOS[@]}"; do
  COMMITS=$(gh api "repos/$ORG/$REPO/commits?per_page=5" 2>/dev/null \
    | jq --arg repo "$REPO" '[.[] | {
        repo: $repo, sha: .sha[0:8],
        author: .commit.author.name,
        message: .commit.message | split("\n")[0],
        verified: .commit.verification.verified,
        reason: .commit.verification.reason
      }]' 2>/dev/null || echo "[]")
  [[ "$FIRST" == "false" ]] && echo "," >> "$OUT/signed-commits.json"
  echo "\"$REPO\": $COMMITS" >> "$OUT/signed-commits.json"
  FIRST=false
done
echo "}" >> "$OUT/signed-commits.json"

# ─────────────────────────────────────────────────────────────────────────────
# Tier 3 - Actor analysis
# ─────────────────────────────────────────────────────────────────────────────
hdr "Tier 3 - Actor analysis across critical repos"

log "Fetching workflow run actors..."
: > "$OUT/workflow-run-actors-raw.json"
for REPO in "${CRITICAL_REPOS[@]}"; do
  gh api "repos/$ORG/$REPO/actions/runs?per_page=100" 2>/dev/null \
    | jq --arg repo "$REPO" '[.workflow_runs[] | {
        repo: $repo, actor: .triggering_actor.login,
        event: .event, workflow: .name,
        conclusion: .conclusion, created_at: .created_at,
        head_branch: .head_branch
      }]' 2>/dev/null >> "$OUT/workflow-run-actors-raw.json" || true
done

jq -s 'add // [] | group_by(.actor) | map({
  actor: .[0].actor,
  total_runs: length,
  repos: map(.repo) | unique,
  events: map(.event) | unique,
  branches: map(.head_branch) | unique | .[0:10],
  failures: map(select(.conclusion == "failure")) | length
}) | sort_by(-.total_runs)' \
  "$OUT/workflow-run-actors-raw.json" > "$OUT/workflow-actors-summary.json" 2>/dev/null || true

# ─────────────────────────────────────────────────────────────────────────────
# Tier 3 - Token / OAuth / Actions policy / push history
# ─────────────────────────────────────────────────────────────────────────────
hdr "Tier 3 - Token events + Actions policy + push history"

gh_audit "action:oauth_access"               100 > "$OUT/oauth-events.json"
gh_audit "action:personal_access_token"      100 > "$OUT/pat-events.json"
gh_audit "action:org.update_actions_settings" 50 > "$OUT/actions-policy-changes.json"
gh_audit "action:org.runner_group"           100 > "$OUT/runner-group-changes.json"

if [[ -n "$REUSABLE_REPO" ]]; then
gh_audit "action:git.push+repo:$ORG/$REUSABLE_REPO" 100 \
  > "$OUT/infra-push-history.json"
else
  echo "[]" > "$OUT/infra-push-history.json"
fi

jq '[group_by(.actor) | .[] | {
  actor: .[0].actor,
  push_count: length,
  branches: map(.data.ref // "unknown") | unique,
  last_push: map(.created_at) | max
}] | sort_by(-.push_count)' \
  "$OUT/infra-push-history.json" > "$OUT/infra-push-actors.json" 2>/dev/null || true

# ─────────────────────────────────────────────────────────────────────────────
# Write summary
# ─────────────────────────────────────────────────────────────────────────────
hdr "Writing summary.md"

APP_COUNT=$(jq 'length' "$OUT/github-apps.json" 2>/dev/null || echo "0")

{
  echo "# GitHub Security Investigation - $ORG"
  echo ""
  echo "**Run date:** $(date -u +'%Y-%m-%dT%H:%M:%SZ')"
  echo "**Window:** Last ${WINDOW_DAYS} days (since $AUDIT_SINCE)"
  echo ""
  echo "---"
  echo ""

  echo "## Tier 1 - Critical Finding Verification"
  echo ""

  echo "### repository_dispatch - ${REUSABLE_REPO:-(not supplied)}"
  DISPATCH_COUNT=$(jq 'length' "$OUT/infra-workflow-runs.json" 2>/dev/null || echo 0)
  echo ""
  echo "Workflow runs found: $DISPATCH_COUNT"
  echo ""
  echo "| Actor | Run count | Events |"
  echo "|---|---|---|"
  jq -r '.[] | "| `\(.actor)` | \(.run_count) | \(.events | join(", ")) |"' \
    "$OUT/infra-workflow-actors.json" 2>/dev/null || echo "| (no data) | - | - |"
  echo ""

  echo "### Branch protection changes - ${REUSABLE_REPO:-(not supplied)}"
  BP_CHANGES=$(jq 'length' "$OUT/infra-branch-protection-history.json" 2>/dev/null || echo 0)
  echo ""
  echo "Change events: $BP_CHANGES"
  if [[ "$BP_CHANGES" -gt "0" ]]; then
    echo ""
    echo "| Actor | Action | Date |"
    echo "|---|---|---|"
    jq -r '.[] | "| `\(.actor)` | \(.action) | \(.created_at) |"' \
      "$OUT/infra-branch-protection-history.json" 2>/dev/null
  fi
  echo ""

  echo "### Comment-trigger runs"
  for REPO in ${CRITICAL_REPOS[@]+"${CRITICAL_REPOS[@]}"}; do
    ctr="$OUT/${REPO}-comment-trigger-runs.json"
    [[ -f "$ctr" ]] || continue
    COMMENT_RUNS=$(jq 'length' "$ctr" 2>/dev/null || echo 0)
    echo "- ${REPO}: ${COMMENT_RUNS} run(s)"
  done
  echo ""

  echo "### Secret events"
  SECRET_COUNT=$(jq 'length' "$OUT/secret-events.json" 2>/dev/null || echo 0)
  echo ""
  echo "Total events: $SECRET_COUNT"
  echo ""
  echo "| Action | Count | Actors |"
  echo "|---|---|---|"
  jq -r '.[] | "| \(.action) | \(.count) | \(.actors | join(", ")) |"' \
    "$OUT/secret-events-summary.json" 2>/dev/null || echo "| (no data) | - | - |"
  echo ""

  echo "---"
  echo ""
  echo "## Tier 2 - Hygiene Checks"
  echo ""

  echo "### GitHub Apps"
  echo ""
  echo "Installed: $APP_COUNT"
  if [[ "$APP_COUNT" -gt "0" ]]; then
    echo ""
    echo "| App | Repo selection | Permissions |"
    echo "|---|---|---|"
    jq -r '.[] | "| `\(.app_slug)` | \(.repository_selection) | \(.permissions | keys | join(", ")) |"' \
      "$OUT/github-apps.json" 2>/dev/null
  fi
  echo ""

  echo "### Deploy keys on critical repos"
  DEPLOY_COUNT=$(jq 'length' "$OUT/deploy-keys.json" 2>/dev/null || echo 0)
  echo ""
  echo "Count: $DEPLOY_COUNT"
  if [[ "$DEPLOY_COUNT" -gt "0" ]]; then
    echo ""
    jq -r '.[] | "- **\(.repo)**: \(.title) (created: \(.created_at), read_only: \(.read_only))"' \
      "$OUT/deploy-keys.json" 2>/dev/null
  fi
  echo ""

  echo "### Force push history"
  FORCE_COUNT=$(jq 'length' "$OUT/force-push-events.json" 2>/dev/null || echo 0)
  echo ""
  echo "Force pushes org-wide: $FORCE_COUNT"
  if [[ "$FORCE_COUNT" -gt "0" ]]; then
    echo ""
    echo "| Repo | Actor | Branch | Date |"
    echo "|---|---|---|---|"
    jq -r '.[] | "| `\(.repo)` | `\(.actor)` | \(.data.ref // "unknown") | \(.created_at) |"' \
      "$OUT/force-push-events.json" 2>/dev/null | head -20
  fi
  echo ""

  echo "### Signed commits (last 5 per critical repo)"
  echo ""
  echo "| Repo | Signed | Unsigned |"
  echo "|---|---|---|"
  for REPO in "${CRITICAL_REPOS[@]}"; do
    SIGNED=$(jq --arg r "$REPO" '.[$r] // [] | map(select(.verified == true)) | length' \
      "$OUT/signed-commits.json" 2>/dev/null || echo "?")
    UNSIGNED=$(jq --arg r "$REPO" '.[$r] // [] | map(select(.verified == false)) | length' \
      "$OUT/signed-commits.json" 2>/dev/null || echo "?")
    echo "| \`$REPO\` | $SIGNED | $UNSIGNED |"
  done
  echo ""

  echo "---"
  echo ""
  echo "## Tier 3 - Actor Analysis"
  echo ""

  echo "### Top workflow actors across critical repos"
  echo ""
  echo "| Actor | Total runs | Repos | Failures |"
  echo "|---|---|---|---|"
  jq -r '.[] | "| `\(.actor)` | \(.total_runs) | \(.repos | join(", ")) | \(.failures) |"' \
    "$OUT/workflow-actors-summary.json" 2>/dev/null | head -20
  echo ""

  echo "### Push actors on ${REUSABLE_REPO:-(not supplied)}"
  echo ""
  echo "| Actor | Push count | Branches | Last push |"
  echo "|---|---|---|---|"
  jq -r '.[] | "| `\(.actor)` | \(.push_count) | \(.branches | join(", ")) | \(.last_push) |"' \
    "$OUT/infra-push-actors.json" 2>/dev/null
  echo ""

  echo "### Org membership changes"
  INVITES=$(jq 'length' "$OUT/org-member-invites.json" 2>/dev/null || echo 0)
  REMOVALS=$(jq 'length' "$OUT/org-member-removals.json" 2>/dev/null || echo 0)
  PERM_CHANGES=$(jq 'length' "$OUT/org-permission-changes.json" 2>/dev/null || echo 0)
  echo ""
  echo "- Invites: $INVITES"
  echo "- Removals: $REMOVALS"
  echo "- Permission changes: $PERM_CHANGES"
  echo ""

  echo "---"
  echo ""
  echo "## Files generated"
  echo ""
  for f in "$OUT"/*.json; do
  [[ -e "$f" ]] || continue
    COUNT=$(jq 'if type=="array" then length elif type=="object" then keys|length else 1 end' \
      "$f" 2>/dev/null || echo "?")
    echo "- \`$(basename "$f")\` - $COUNT records"
  done
} > "$OUT/summary.md"

ok "Wrote $OUT/summary.md"

echo ""
echo "════════════════════════════════════════════════════════"
echo "  INVESTIGATION COMPLETE"
echo "════════════════════════════════════════════════════════"
echo ""
echo "  Output: $OUT/"
echo "  Start with: $OUT/summary.md"
echo ""
echo "  Note: this data is for human investigator review."
echo "  It is NOT consumed by the github-actions-reviewer skill itself."
echo ""
