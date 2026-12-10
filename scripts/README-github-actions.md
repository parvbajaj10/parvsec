# Scripts - github-actions-reviewer

This directory contains the data-collection scripts the skill expects to find its inputs from. Two scripts, distinct responsibilities:

## Setup

After dropping this directory into your Parvsec data path, ensure the scripts are executable:

```bash
chmod +x scripts/*.sh
```

(The skill package archive may not preserve executable bits depending on how it was unpacked.)

## `fetch-ci-audit-context.sh` - REQUIRED input for the skill

Single orchestrator that produces all the JSON / text files the github-actions-reviewer skill reads from. Runs in 4 phases that can be selected via `--depth` or `--phases`:

| Phase | Produces | Used by |
|---|---|---|
| 1 | `_org-context.json`, `<repo>/_meta.json` | Class 19a-19n (branch protection, GHAS, environments, CodeQL, Dependabot) |
| 2 | `_org-final-context.json`, `<repo>/_final-context.json`, `_final-summary.json` | Class 16 (CODEOWNERS state-3), Class 19o-19v (force-push, webhooks, org secrets, runner groups, rulesets) |
| 3 | `_oidc-roles.json`, `_oidc-roles-review.md` | Class 13h (stale-role detection - Option C) |
| 4 | `_pwn-request-scan.txt` | Class 2 pre-scan (fast YAML grep) |

### Usage

```bash
# Default - full audit (all 4 phases)
./fetch-ci-audit-context.sh

# Quick triage (phases 1 + 4 only, ~30 min)
./fetch-ci-audit-context.sh --depth quick

# Specific phases
./fetch-ci-audit-context.sh --phases 1,2

# Skip phases whose output is <7 days old (resumable mode)
./fetch-ci-audit-context.sh --resume

# Non-default workflow audit directory
./fetch-ci-audit-context.sh --audit-dir my-corpus/
```

### Prerequisites

- `<mirror>/_manifest.json` must already exist (run your workflow-YAML fetcher first)
- `gh` CLI authenticated with scopes: `repo`, `read:org`, `security_events`
- `jq` installed
- `aws` CLI authenticated (Phase 3 only - auto-skipped if missing)

### Resumability

Each phase writes a canary file:
- Phase 1: `_org-context.json`
- Phase 2: `_org-final-context.json`
- Phase 3: `_oidc-roles.json`
- Phase 4: `_pwn-request-scan.txt`

In `--resume` mode, any phase whose canary is <7 days old is skipped. Tune the threshold via `--stale-days N`.

### Phase 3 - AWS cross-account limitations

Phase 3 enumerates IAM roles trusting GitHub OIDC in the **currently-authenticated AWS account only**. For full the target organization coverage:

```bash
# Run once per account (e.g., via aws-vault or SSO profile)
AWS_PROFILE=prod    ./fetch-ci-audit-context.sh --phases 3
AWS_PROFILE=nonprod ./fetch-ci-audit-context.sh --phases 3
AWS_PROFILE=infra   ./fetch-ci-audit-context.sh --phases 3
```

Each run appends to (or overwrites) `_oidc-roles.json`. The output documents which accounts were enumerated; the skill consumes it as Class 13h Option C input. If Phase 3 cannot run (no AWS access from this workstation), the skill falls back to Option B - emits an org-level placeholder finding pointing to the manual procedure documented in `references/13-oidc-misconfig.md`.

---

## `fetch-security-investigation.sh` - SIBLING tool, NOT required by the skill

Forensic / runtime / audit-log data. Used for:

- Incident response: "if exploitation occurred, who would the actor be?"
- Threat hunting: actor anomalies, force-push history, signed-commit drift
- Post-finding verification: "has this dangerous workflow actually been triggered by external users?"

**This is separate from the skill's config-audit pipeline** because:

1. It requires `admin:org` token scope (higher privilege)
2. Audit-log API is paginated and expensive (full run ~30 min)
3. The github-actions-reviewer skill does not consume this output - it's for human investigator review
4. Mixing forensic + config in one script would slow the common path

### Usage

```bash
./fetch-security-investigation.sh
./fetch-security-investigation.sh --window-days 30
./fetch-security-investigation.sh --org ExampleCorp --output investigation/
```

Outputs to `investigation/` by default. Start reading at `investigation/summary.md`.

---

## File map - where the data goes

```
<mirror>/
├── _manifest.json                  ← from upstream workflow-YAML fetcher (NOT this dir)
├── _org-context.json               ← phase 1
├── _org-final-context.json         ← phase 2
├── _final-summary.json             ← phase 2
├── _final-summary-rows.json        ← phase 2
├── _oidc-roles.json                ← phase 3 (Class 13h input)
├── _oidc-roles-review.md           ← phase 3 (human-readable)
├── _pwn-request-scan.txt           ← phase 4
└── <repo>/
    ├── <workflow>.yml              ← from upstream fetcher
    ├── _meta.json                  ← phase 1
    └── _final-context.json         ← phase 2

investigation/                       ← fetch-security-investigation.sh only
├── summary.md
├── infra-workflow-actors.json
├── secret-events.json
├── force-push-events.json
├── signed-commits.json
└── (~20 other JSON files)
```

The skill's pre-flight check looks for `<mirror>/_manifest.json` and complains if any of the phase outputs are missing - but it degrades gracefully and reports which classes were skipped.
