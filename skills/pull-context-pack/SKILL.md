---
name: pull-context-pack
description: >-
  Clone or pull the org org-context repo into the workspace so downstream
  threat-context-builder and threat-model runs can resolve
  `[ORG-CONFIRMED: ...]` facts instead of surfacing every org-level concern as
  `[ASSUMED]`. Runs read-only against the remote. Writes commit SHA + timestamp
  so downstream skills can warn on stale context. Intended as a one-time or
  quarterly step - not needed before every scan.
argument-hint: "[target-dir]  |  (default: $PARVSEC_WORKSPACE_PATH/context-pack)"
allowed-tools:
  - Read
  - Write
  - Edit
  - Bash(git *)
  - Bash(gh *)
  - Bash(ls *)
  - Bash(cat *)
  - Bash(mkdir *)
  - Bash(rm *)
  - Bash(date *)
  - Bash(echo *)
  - Bash(jq *)
---

# Pull org-context - workspace-level shared threat-model context

The `threat-context-builder` agent and the `/parvsec:threat-model` skill both look for a `context-pack/` directory containing 11 shared files that describe org-wide WAF/Vault, API gateway auth, crown jewels, the applicable regulatory framework scope, cross-repo DFD, and the assumption register. Without it, every org-level concern is surfaced as `[ASSUMED]` per-repo, and downstream Judge/threat-model runs operate in degraded mode.

This skill fetches that directory from the canonical remote git repo and writes it to where the existing search paths already look. **It does not change any existing search path.** The current workspace-root lookup in `threat-context-builder.md:127-131` will resolve the pulled directory on the next scan automatically.

## Usage

```
/parvsec:pull-context-pack                              # default target
/parvsec:pull-context-pack ~/gh_example/context-pack   # explicit target
```

## Steps

### Step 1 - Resolve configuration

- Remote: `$PARVSEC_CONTEXT_PACK_REMOTE` (default `git@github.com:ExampleCorp/context-pack.git`)
- Branch: `$PARVSEC_CONTEXT_PACK_BRANCH` (default `main`)
- Target directory resolution order:
  1. `$ARGUMENTS` if non-empty - use verbatim (absolute or `~`-expanded)
  2. `$PARVSEC_CONTEXT_PACK` if set - use verbatim
  3. Default: `${PARVSEC_WORKSPACE_PATH:-$HOME/code}/context-pack`

Print the resolved values before doing anything so the user can verify.

### Step 2 - Confirm with user (skip in non-interactive mode)

**Skip if `$PARVSEC_NON_INTERACTIVE`, `$CI`, or `$PARVSEC_CI` is truthy.**

Otherwise show:

```
Pull org-context
Remote:  {resolved remote}
Branch:  {resolved branch}
Target:  {resolved target dir} ({new checkout | fast-forward | conflict})

Proceed?
```

The "new checkout | fast-forward | conflict" status comes from Step 3 probe.

### Step 3 - Probe target state

```bash
TARGET="{resolved target dir}"
if [ ! -d "$TARGET" ]; then
  STATE="new-checkout"
elif [ ! -d "$TARGET/.git" ]; then
  STATE="non-git-directory"   # refuse to touch
elif ! git -C "$TARGET" remote get-url origin >/dev/null 2>&1; then
  STATE="no-origin"
else
  CURRENT_REMOTE=$(git -C "$TARGET" remote get-url origin)
  CURRENT_BRANCH=$(git -C "$TARGET" rev-parse --abbrev-ref HEAD)
  if [ "$CURRENT_REMOTE" != "{resolved remote}" ]; then
    STATE="different-remote"   # refuse without --force
  elif git -C "$TARGET" diff --quiet && git -C "$TARGET" diff --cached --quiet; then
    STATE="clean-fast-forward"
  else
    STATE="dirty-tree"         # refuse without --force
  fi
fi
```

Refuse states (`non-git-directory`, `no-origin`, `different-remote`, `dirty-tree`) must abort with a clear message. Never delete or overwrite the user's existing directory without explicit confirmation.

### Step 4 - Clone or pull

```bash
case "$STATE" in
  new-checkout)
    mkdir -p "$(dirname "$TARGET")"
    git clone --branch "{resolved branch}" --depth 1 "{resolved remote}" "$TARGET"
    ;;
  clean-fast-forward)
    git -C "$TARGET" fetch --depth 1 origin "{resolved branch}"
    git -C "$TARGET" reset --hard "origin/{resolved branch}"
    ;;
esac
```

`--depth 1` is deliberate - org-context history isn't needed locally, and shallow clones keep the checkout small.

### Step 5 - Validate the pulled content

Verify the 11 canonical files are present. Missing any is a loud failure - the remote is wrong or the branch doesn't have the expected content.

```bash
REQUIRED=(
  org.md
  compliance.md
  incidents.md
  org-architecture.md
  org-attack-surface.md
  org-controls.md
  org-data-classification.md
  org-gaps.md
  org-identity.md
  cross-repo-dfd.md
  assumption-master.md
)
missing=()
for f in "${REQUIRED[@]}"; do
  [ -f "$TARGET/$f" ] || missing+=("$f")
done
if [ "${#missing[@]}" -gt 0 ]; then
  echo "ERROR: pulled org-context is missing required files: ${missing[*]}"
  echo "Remote: {resolved remote}  Branch: {resolved branch}"
  exit 1
fi
```

### Step 6 - Write pull metadata

```bash
COMMIT=$(git -C "$TARGET" rev-parse HEAD)
PULLED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cat > "$TARGET/.pulled-at.json" <<EOF
{
  "commit": "$COMMIT",
  "branch": "{resolved branch}",
  "remote": "{resolved remote}",
  "pulled_at": "$PULLED_AT",
  "pulled_by": "parvsec:pull-context-pack"
}
EOF
```

This file is consumed by the staleness check (Step 7) and by `threat-context-builder` when it writes the `org_context_loaded` field.

### Step 7 - Staleness check

If the pulled commit is the same as the previously-pulled commit AND `pulled_at` is >90 days old, print a warning pointing at the quarterly refresh:

```
WARN: Org-context has not been updated on the remote in >90 days.
      Expected cadence is quarterly. Ask the security team if a refresh is due
      (usually via /parvsec:synthesise-org-context at the workspace root).
```

Do not fail - a stale org-context is still better than no org-context.

### Step 8 - Terminal summary

Print a terminal-parseable block for CI and a human-readable summary:

```
PARVSEC_PULL_CONTEXT_PACK_COMPLETE
target={resolved target dir}
state={new-checkout | fast-forward | no-op}
commit={resolved commit SHA}
pulled_at={ISO timestamp}
stale={true|false}
files_validated=11
```

Follow with a one-paragraph human summary:

```
Pulled the context pack into {target}.
Commit: {short SHA}  |  Pulled: {ISO}
Downstream scans can now resolve [ORG-CONFIRMED: ...] facts via the existing
workspace-root search path - no additional env var changes needed.
```

## Degraded modes

- **Remote unreachable** - abort with clear message; existing local checkout (if any) is left untouched.
- **`.git` missing in target but directory exists** - refuse. Ask the user to back up or delete the directory before re-running.
- **Different remote already configured** - refuse. The user probably pointed at the wrong target.
- **Dirty worktree** - refuse. Never discard the user's local edits.

## Notes

- This skill does **not** change the threat-context-builder or threat-model search paths. The default target dir (`$PARVSEC_WORKSPACE_PATH/context-pack`) is already one of the paths `threat-context-builder` checks (see `agents/threat-context-builder.md:127-131`).
- If you want to cache org-context inside the plugin data dir (e.g. for CI runners without a populated workspace), set `$PARVSEC_CONTEXT_PACK=${CLAUDE_PLUGIN_DATA}/context-pack` and run this skill. A follow-up skill/plugin change will be needed to add that path to the search list; this skill alone doesn't make plugin-data lookups work.
- Quarterly refresh is owned by the security team via a future `/parvsec:synthesise-org-context` skill that runs at the workspace root. This skill is the **consumer** side - read-only from the perspective of the remote, write-only to the local target.
