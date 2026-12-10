---
name: re-evaluate
description: >-
  Re-run dedup, judge, and report phases on an existing scan without re-running
  reviewers. Use after `/parvsec:sync-history`, after threat-context
  refresh, or when accepted-risk-patterns.md changes. Reviewers are
  deterministic over code-at-commit; this skill recomputes only the layers
  that depend on history, threat-context, and accepted-risk data.
argument-hint: "[security-review-dir]"
allowed-tools:
  - Agent
  - TaskCreate
  - TaskUpdate
  - TaskList
  - TaskOutput
  - Read
  - Write
  - Edit
  - Bash(git *)
  - Bash(ls *)
  - Bash(cat *)
  - Bash(mkdir *)
  - Bash(jq *)
  - Bash(cp *)
  - Bash(date *)
  - Bash(shasum *)
  - Bash(sha256sum *)
  - Bash(stat *)
  - Grep
  - Glob
---

# Re-evaluate - Dedup/Judge/Report-only Re-run

Reuse the output of a prior scan (findings/, security-context.md, threat-context/ bundle) and re-run only the phases that depend on mutable inputs:

- `dedup-correlator` - re-runs against the current Jira cache and accepted-risk patterns
- `finding-judge` - re-runs with the latest threat-context digest and newly-linked live-incident signals
- `report-generator` - produces a fresh `final-report.md`, `engineering-summary.md`, `security-summary.md`, and `findings.json`

Reviewers are NOT re-invoked. Context-builder and threat-context-builder are NOT re-invoked. This is a targeted, cheap re-evaluation - typical cost 100-200k tokens vs. the 400-600k of a full scan.

## Usage

```
/parvsec:re-evaluate                              # uses ./security-review/
/parvsec:re-evaluate ~/code/backend/security-review
/parvsec:re-evaluate ~/code/backend                # resolves to backend/security-review/
```

## When to use

| Trigger | What changed | Re-evaluate effect |
|:--------|:-------------|:-------------------|
| After `/parvsec:sync-history` | Jira cache has new tickets (live incidents, new patterns) | Dedup surfaces new recurring/regression linkages; Judge re-ranks severity with incident context |
| After `/parvsec:build-threat-context --refresh` | Threat-context bundle was regenerated | Judge re-evaluates reachability and business impact |
| After editing `plugins/parvsec/data/accepted-risk-patterns.md` | Accepted-risk register changed | Dedup reclassifies findings newly matching (or no longer matching) accepted risks |
| Nightly cron | Any of the above may have changed upstream | Continuous re-rank of the same scan corpus |

**When NOT to use** - if source code has changed, run `/parvsec:scan-repo` or `/parvsec:scan-pr` instead. Re-evaluate operates on stale review artefacts; it cannot detect new vulnerabilities in modified code.

## Steps

### Step 1: Resolve the security-review directory

Parse `$ARGUMENTS`:
- If the path ends in `security-review` or is an existing dir containing `findings/` and `security-context.md` → use it as-is
- If the path is a repo root (contains `security-review/` as a sub-dir) → append `security-review`
- If empty → use `./security-review/` from the current working directory

Verify the directory has the required inputs (halt with a clear error if missing):

```bash
test -f {dir}/security-context.md || echo "HALT: security-context.md missing - run /parvsec:scan-repo first"
test -d {dir}/findings || echo "HALT: findings/ directory missing - no scan output to re-evaluate"
ls {dir}/findings/*.md {dir}/findings/*.json 2>/dev/null | head -1 || echo "HALT: findings/ is empty"
```

### Step 2: Compute upstream-input fingerprints (cache-invalidation gate)

Before deciding which phases to re-run, compute fingerprints of the three mutable upstream inputs:

```bash
# Jira cache fingerprint
HISTORY_CACHE_DIR="${PARVSEC_HISTORY_CACHE_DIR:-${CLAUDE_PLUGIN_DATA}/history-cache}"
HISTORY_HASH=$(stat -f '%m' "$HISTORY_CACHE_DIR/all-findings.json" 2>/dev/null || echo "missing")

# Accepted-risk register fingerprint
ACCEPTED_RISK_FILE="{plugin-root}/data/accepted-risk-patterns.md"
ACCEPTED_RISK_HASH=$(shasum -a 256 "$ACCEPTED_RISK_FILE" 2>/dev/null | awk '{print $1}' || echo "missing")

# Threat-context fingerprint (latest mtime of any file in the bundle)
THREAT_CTX_HASH=$(find {dir}/threat-context -type f -exec stat -f '%m' {} \; 2>/dev/null | sort -rn | head -1 || echo "missing")
```

Read the prior iteration's fingerprints from `INTAKE.md` (fields `history_cache_hash`, `accepted_risk_hash`, `threat_context_hash`). Compute the **invalidation bitmap**:

| Signal | Changed? | Effect on re-evaluate |
|:-------|:---------|:----------------------|
| Jira cache | hash differs OR previous was missing | dedup must re-run |
| Accepted-risk register | hash differs OR previous was missing | dedup must re-run (classifications may change) |
| Threat-context bundle | hash differs | judge must re-run (reachability reasoning may change) |

**Short-circuit rule**: if ALL three hashes are unchanged since the last iteration, the re-evaluate is a no-op - tell the user nothing upstream has changed and exit without re-running phases. This makes nightly `re-evaluate` crons cheap: if nobody synced Jira or edited accepted-risk, the cron costs ~5k tokens (verification only), not 150-200k.

Record all three hashes in `INTAKE.md` for the next iteration:

```yaml
# Appended to INTAKE.md frontmatter
history_cache_hash: {hash or "missing"}
accepted_risk_hash: {hash or "missing"}
threat_context_hash: {hash or "missing"}
```

### Step 3: Record the re-evaluation iteration in INTAKE.md

Read the existing `INTAKE.md`. Increment (or create) an `iteration` counter and append a `Re-evaluation history` block listing:

- The new iteration number
- The trigger reason (if the caller passed one)
- Which phases will re-run (per the invalidation bitmap from Step 2)
- Timestamp

If `INTAKE.md` doesn't exist (scan was produced by an older version of the plugin), synthesise a minimal one using the current orchestrator INTAKE template - mark fields that can't be backfilled as `unknown`.

### Step 4: Preserve prior artefacts (versioned)

Before overwriting, copy the existing artefacts to a versioned snapshot so the iteration trail is auditable:

```bash
ITER={next iteration number}
cp {dir}/dedupe-results.json     {dir}/dedupe-results-v${ITER}.json  2>/dev/null || true
cp {dir}/judge-verdicts.json     {dir}/judge-verdicts-v${ITER}.json  2>/dev/null || true
cp {dir}/final-report.md         {dir}/final-report-v${ITER}.md      2>/dev/null || true
cp {dir}/findings.json           {dir}/findings-v${ITER}.json        2>/dev/null || true
# Note: judge-summary.json is deprecated and no longer written by finding-judge; nothing to snapshot.
```

Do NOT version the per-finding files under `findings/` - reviewers are deterministic, those files are stable.

### Step 5: Delegate to the parvsec orchestrator in re-evaluation mode

Invoke `parvsec` with a re-evaluation directive AND the invalidation bitmap from Step 2. The orchestrator decides which of dedup/judge/report to actually re-run based on the bitmap:

| Phase | Always-skip in re-evaluate? | Re-run condition |
|:------|:----------------------------|:-----------------|
| 1 - Intake | yes (skill handled it) | n/a |
| 2 - Context | yes (reuse `security-context.md` + `pattern-index.json`) | n/a |
| 2.5 - Threat context | yes (reuse existing bundle) | n/a - threat-context changes trigger judge re-run, not a rebuild |
| 3 - History (load) | always runs (load is cheap) | always |
| 4 - Reviewers | yes (reuse `findings/`) | n/a |
| 5 - Dedup | no | `history_cache_hash` changed OR `accepted_risk_hash` changed |
| 6 - Judge | no | dedup re-ran OR `threat_context_hash` changed |
| 7 - Report | no | dedup OR judge re-ran |

If no phase needs re-running (all three hashes unchanged), emit a no-op summary and exit - no versioned artefacts are produced, the iteration counter is NOT incremented (nothing happened). Only write iteration metadata when something actually ran.

The orchestrator signals re-evaluation mode by setting `REEVALUATE=true` in its internal state AND reads `REEVALUATE_INVALIDATE` as a comma-separated list of phases to re-run (`dedup,judge,report` or a subset). Every skip must be explicitly logged in the orchestrator's status output so the user can see which phases ran.

### Step 6: Present results

Show:
- Total findings by severity
- **Severity deltas from the previous iteration** (per-finding: adjusted, unchanged, newly-matched-to-incident)
- Dedup classification changes (new `fix_regression_detected`, `related_known_issue_new_instance`, etc.)
- Path to the fresh `final-report.md` AND the versioned prior report for comparison

## Notes

- **Re-evaluate is idempotent in the trivial sense** - running it twice with no upstream changes should produce the same output. Any diff means upstream data changed.
- **Use the versioned artefacts** (`final-report-v{N}.md`, `findings-v{N}.json`) for iteration-to-iteration explainability. Productionisation dashboards should track severity drift across iterations per-repo.
- **Nightly cron recipe**:
  ```bash
  export PARVSEC_NON_INTERACTIVE=1
  claude run "/parvsec:sync-history"
  for repo in backend repo-a repo-b admin-ui; do
    claude run "/parvsec:re-evaluate ~/code/$repo/security-review"
  done
  ```
  Cheap (~200k tokens per repo) and surfaces new incident linkages within hours of SEC board updates.

## CI / Headless Use

Same as `/parvsec:scan-repo` - set `PARVSEC_NON_INTERACTIVE=1` to skip prompts. Exit code is non-zero when any confirmed critical finding exists (same gating semantics as a fresh scan).
