# Class 16 - Missing CODEOWNERS on `.github/workflows/`

CWE-732 / CWE-1390 · Severity: Informational (Low when paired with other findings)

## What this is

GitHub CODEOWNERS files declare required reviewers for PRs that touch specific paths. The pattern:

```
# .github/CODEOWNERS
.github/workflows/    @example-org/ci-cd-team
.github/actions/      @example-org/ci-cd-team
```

A PR that modifies any `.github/workflows/*` file requires approval from the `ci-cd-team` group before merge (if branch protection enforces CODEOWNERS).

## The four states

CODEOWNERS findings have four states, only two of which are "not a finding":

| State | CODEOWNERS file? | Covers `.github/workflows/`? | Branch protection `require_code_owner_reviews`? | Severity |
|---|---|---|---|---|
| 1. No CODEOWNERS | No | N/A | N/A | **Informational** (or **Medium** if repo has secrets + write-token workflows) |
| 2. CODEOWNERS exists, doesn't cover workflows | Yes | No | (any) | **Informational** |
| 3. **CODEOWNERS exists but ADVISORY-ONLY** | Yes | Yes | **No** | **Medium** - the file LOOKS like a control but enforces nothing |
| 4. CODEOWNERS enforced | Yes | Yes | Yes | Not a finding (positive control - emit as `verified_secure: true`) |

State 3 is the most pernicious. The file exists, audit tooling that just checks for the file's presence reports "good", but no actual review is required. Repositories in this state are routinely misclassified as protected until
something drills into the branch-protection settings themselves. Prioritise
checking it on the repositories holding the most secrets.

**Additional concern - `enforce_admins: false`.** Even when CODEOWNERS is enforced via branch protection, if `enforce_admins: false`, org/repo admins can bypass code owner review. For repos containing privileged scripts (e.g., `<reusable-workflow-repo>/scripts/vault/`, `scripts/db/`), this admin bypass is the gap to close - combined with Class 20 (downstream script integrity), a single admin merge can push unverified SQL templates or shell scripts into production execution paths.

## Detection signals

The check has two parts: file existence (filesystem) AND branch protection enforcement (`_meta.json`).

```bash
WS="${PARVSEC_WORKSPACE_PATH:-$HOME/code}"
AUDIT="$MIRROR"   # workflow mirror root from the context pack, if supplied

# Per repository in scope
for repo_dir in "$WS"/*-main "$WS"/*-master; do
  [ -d "$repo_dir" ] || continue
  REPO=$(basename "$repo_dir" | sed 's/-main$//;s/-master$//')
  META="$AUDIT/$REPO/_meta.json"

  # 1. File existence
  CO_FILE=""
  for candidate in CODEOWNERS .github/CODEOWNERS docs/CODEOWNERS; do
    if [ -f "$repo_dir/$candidate" ]; then
      CO_FILE="$repo_dir/$candidate"
      break
    fi
  done

  # 2. Coverage of .github/workflows/
  COVERS=0
  if [ -n "$CO_FILE" ]; then
    if grep -qE "^/?\\.github/workflows|^/?\\.github/(\s|@)" "$CO_FILE"; then
      COVERS=1
    fi
  fi

  # 3. Branch protection enforcement (requires _meta.json)
  ENFORCED=null
  if [ -f "$META" ]; then
    ENFORCED=$(jq -r '.branch_protection.required_pull_request_reviews.require_code_owner_reviews // false' "$META")
  fi

  # Classify state
  if [ -z "$CO_FILE" ]; then
    echo "$REPO state-1 no CODEOWNERS"
  elif [ "$COVERS" -eq 0 ]; then
    echo "$REPO state-2 CODEOWNERS exists but no workflows coverage"
  elif [ "$ENFORCED" != "true" ]; then
    echo "$REPO state-3 CODEOWNERS covers workflows but NOT enforced (ADVISORY-ONLY)"
  else
    echo "$REPO state-4 enforced (verified_secure)"
  fi
done
```

Emit `verified_secure` findings for state-4 repositories - that is genuinely
good posture and worth recording. Expect state-3 to be the largest cluster: it
is the easiest to remediate (a single branch-protection setting) and the most
underreported by tooling that only checks whether the file exists.

## False positives

- Repository has no workflows (empty `.github/workflows/`). Not a finding.
- Repository's CODEOWNERS uses a glob that covers workflows indirectly (e.g., `*` line, or `/.github/`). Verify glob effective scope.
- Repository has CODEOWNERS but branch protection rules DON'T require CODEOWNERS approval. The file exists but is advisory. Flag as Low (the file exists; just needs branch-protection toggle).

## Mitigations

**Effective**:

- Add `.github/CODEOWNERS` to every repo with workflows:

  ```
  /.github/                @example-org/ci-cd-team
  /.github/workflows/      @example-org/ci-cd-team @example-org/security-team
  /.github/actions/        @example-org/ci-cd-team
  ```

- Enable "Require approval from Code Owners" in branch protection for the default branch.
- For deployment-critical workflow paths, require approval from more than one
  team by listing multiple owners on the CODEOWNERS line.

**Ineffective**:

- "Our team knows not to modify workflows without review." Trust-based controls aren't security boundaries.
- Tags or PR labels for "needs-review" - workflow that ASSIGNS the label needs CODEOWNERS protection too.

## Severity

| State | Default severity | Elevated if… |
|---|---|---|
| State 1 - no CODEOWNERS | **Informational** | **Medium** if repo has secrets ≥3 OR has write-token workflows |
| State 2 - CODEOWNERS exists but no workflow coverage | **Informational** | **Low** if other Class 16 / Class 19 findings cluster |
| State 3 - CODEOWNERS advisory-only | **Medium** | **High** if repo contains privileged scripts (Class 20 trigger) OR is `<reusable-workflow-repo>`-tier |
| State 4 - enforced | Not a finding - emit `verified_secure: true` | - |
| State 4 enforced + `enforce_admins: false` | **Low** | **Medium** if repo contains privileged scripts |

The severity escalation for state 3 in privileged-script repos (e.g., `<reusable-workflow-repo>`) is important. A single admin can merge unverified SQL or shell into production execution paths if both CODEOWNERS bypass and admin enforcement gaps exist. See Class 20 for the script-integrity side of this.

## Real-world examples

- Comparable open-source repositories that are publicly visible
- OpenSSF Scorecards `Code-Review` check correlates

## Tools reference

- `octoscan` does NOT detect this (out of scope; it's a repo-config check, not a workflow check)
- OpenSSF Scorecards
- Manual `ls` over `~/code/` for the audit
