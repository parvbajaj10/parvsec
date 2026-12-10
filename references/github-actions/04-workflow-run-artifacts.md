# Class 4 - `workflow_run` Artifact Poisoning

CWE-345 · OWASP CICD-SEC-4 · Severity: typically High; Critical if escalation reaches write token

## What this is

The "two-workflow pattern" splits PR handling into:

1. Unprivileged workflow (`on: pull_request`) - runs in fork context, no secrets, no write token. Builds, tests, uploads ARTIFACTS.
2. Privileged workflow (`on: workflow_run`) - runs in base context, has secrets and (potentially) write token. Downloads the artifact from step 1, comments on the PR with results, deploys, etc.

This pattern was specifically RECOMMENDED by GitHub Security Lab Part 1 (2021) as the safer alternative to `pull_request_target`.

**The vulnerability**: the privileged workflow trusts the artifact's contents. The artifact came from a fork PR - attacker-controlled. If the privileged workflow does ANY of:

- Writes artifact content to `$GITHUB_ENV`
- Writes artifact content to `$GITHUB_OUTPUT`
- Unzips the artifact into the workspace (potentially overwriting workflow code)
- Passes artifact content as a parameter to a step

…the attacker controls those values in the privileged context.

## Specific dangerous patterns

### 4a - Artifact → `$GITHUB_ENV` (Synacktiv swagger-editor)

```yaml
- run: |
    unzip released-version.zip
    RELEASED_VERSION=$(cat released-version.txt)
    echo "RELEASED_VERSION=$RELEASED_VERSION" >> $GITHUB_ENV
```

Attacker puts in `released-version.txt`:

```
1.0.0
INJECT_ENV=arbitrary value
```

Now `INJECT_ENV` is set on the runner. Combined with `LD_PRELOAD`:

```
1.0.0
LD_PRELOAD=/tmp/inject.so
```

…where `inject.so` is also in the artifact. All subsequent processes load the malicious shared library = RCE.

GitHub's blocklist for `set-env` only covers `NODE_OPTIONS`. `LD_PRELOAD`, `BASH_ENV`, `PERL5OPT`, etc. all bypass the blocklist.

### 4b - Artifact → `$GITHUB_OUTPUT` → expression sink (Synacktiv Firebase)

```yaml
- id: unzip
  run: |
    PR_NUMBER=$(cat pr_number.txt)
    echo "::set-output name=pr_number::$PR_NUMBER"
- uses: actions/github-script@v3
  with:
    script: |
      issue_number: ${{ steps.unzip.outputs.pr_number }},
```

Synacktiv bypassed Firebase's numeric-only validation by exploiting the fact that `unzip` LOGS filenames to stdout, and `set-output` historically read from any stdout line matching `::set-output`. A crafted zip with a filename containing `##[set-output name=pr_number;]'end'}); console.log('pwn'); console.log({a:'` produced JS injection.

Modern runners replaced `::set-output` with `$GITHUB_OUTPUT` file writes, but the principle stands: any STDOUT-producing command processing artifact content can be poisoned if `ACTIONS_ALLOW_UNSECURE_COMMANDS` is set, AND interpolating `steps.<id>.outputs.X` into a `script:` block re-enables expression injection.

### 4c - Workspace pollution via `unzip`

```yaml
- uses: actions/checkout@v4    # ← legitimate base code at workspace
- uses: dawidd6/action-download-artifact@v2
  with: { name: build-output }
# action defaults to unzipping into workspace root
- run: node scripts/visual-regression/upload.js   # ← OVERWRITTEN by artifact
```

If the malicious artifact contains `scripts/visual-regression/upload.js`, it overwrites the legitimate file from the base checkout. The privileged workflow now runs attacker code with full secrets.

Affected `ant-design` `visual-regression-diff-finish.yml`; Alibaba Cloud keys stolen in PoC.

### 4d - `ACTIONS_ALLOW_UNSECURE_COMMANDS` enables `set-env`

```yaml
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: true   # ← red flag
```

When this env var is set, the deprecated `::set-env` and `::set-output` workflow commands work again. Combined with any stdout-controlling step, RCE.

Found in Alibaba `nacos pr-e2e-test.yml`. Detection: grep for `ACTIONS_ALLOW_UNSECURE_COMMANDS` across all workflows; any True is a finding.

## Detection signals

```bash
# workflow_run trigger
grep -l -r "workflow_run" <mirror>/

# of those, ones that download artifacts and process their content
grep -A 50 -r "workflow_run" <mirror>/ | \
  grep -E "(download-artifact|>> \$GITHUB_ENV|>> \$GITHUB_OUTPUT|unzip|::set-env|::set-output|ACTIONS_ALLOW_UNSECURE_COMMANDS)"
```

For each candidate, walk through:
1. What artifact does the workflow_run download?
2. Which earlier (`pull_request`-triggered) workflow uploaded it?
3. Can a fork PR upload an artifact with the same name? (Yes - artifacts in a `pull_request` run are reachable by `workflow_run` consumers via name match.)
4. Does the workflow_run write that artifact content to env/output/disk?
5. Is there validation? (Type checks, regex on content, size limits.)

## False positives

- `workflow_run` that ONLY downloads an artifact and uploads it elsewhere (e.g., to S3) without writing to env/output and without executing its contents - not Class 4. Could be a separate exfiltration concern but not artifact poisoning.
- `workflow_run` that validates artifact content strictly before use (e.g., `[[ "$X" =~ ^[0-9]+$ ]]`) - mitigated if the validation is sound and the value never reaches an expression sink.
- `workflow_run` with `permissions: {}` AND no cache write AND no other escalation - see Class 5 cache poisoning concerns, but Class 4 itself is mitigated.

## Mitigations - effective

**Validate strictly**:

```yaml
- run: |
    PR_NUMBER=$(cat pr_number.txt)
    if ! [[ "$PR_NUMBER" =~ ^[0-9]{1,7}$ ]]; then exit 1; fi
    echo "pr_number=$PR_NUMBER" >> $GITHUB_OUTPUT
```

But: use the value as a number downstream, not in expression interpolation (or you re-open Class 4b).

**Unzip to a temporary directory** (NEVER the workspace):

```yaml
- run: |
    mkdir -p /tmp/artifact
    unzip -o artifact.zip -d /tmp/artifact
    # then process from /tmp/artifact, never trusting filenames
```

**Avoid environment variables** for artifact content; use temp files and process with explicit commands.

**Verify event origin**:

```yaml
if: >
  github.event.workflow_run.event == 'pull_request' &&
  github.event.workflow_run.conclusion == 'success'
```

Combined with a check that the triggering workflow was on the BASE branch (not a fork), if applicable.

## Mitigations - ineffective

- **Repository checks** (`github.repository_owner == 'org'`) - `workflow_run` ALWAYS runs in the default-branch context of the BASE repo. The check returns true even for fork-triggered runs. Explicitly called out as ineffective in GitHub Security Lab Part 4. Karpenter and Cloudflare workers-sdk advisories.
- **Trusting `github.event.workflow_run.head_branch`** - this is the BRANCH NAME from the head, which is attacker-controlled.
- **Trusting `github.event.workflow_run.actor`** - last actor, can be manipulated (see Class 17).

## Severity

| Sink | Permissions | Severity |
|---|---|---|
| Artifact → `$GITHUB_ENV` (esp. with `LD_PRELOAD`) + write token | | **Critical** |
| Artifact → `$GITHUB_ENV` + read token + secrets | | **High** |
| Workspace pollution + execution | | **Critical** if write token; **High** otherwise |
| Artifact content into shell or github-script | | **High** |
| `ACTIONS_ALLOW_UNSECURE_COMMANDS: true` anywhere | | Auto-**High** (it's a foot-gun even if exploitation chain unclear) |

## Real-world examples

| Project | Workflow | Variant |
|---|---|---|
| swagger-api/swagger-editor | `docker-build-push.yml` | 4a (`LD_PRELOAD` via env) |
| firebase/codelab-friendlychat | `preview_deploy.yml` | 4b (`set-output` via unzip stdout) |
| alibaba/nacos | `pr-e2e-test.yml` | 4d (`ACTIONS_ALLOW_UNSECURE_COMMANDS`) |
| ant-design/ant-design | `visual-regression-diff-finish.yml` | 4c (workspace pollution) |
| Karpenter | per advisory | repo-check-only mitigation |
| Cloudflare workers-sdk | per advisory | repo-check-only mitigation |
| rust-lang/rust | per legitsecurity disclosure | 4a |

## Tools reference

- `octoscan` (Synacktiv) - `dangerous-artifacts` check
- CodeQL `js/actions/workflow-run-artifact-poisoning` - official
