# Class 12 - Silent Token Grab via `default: ${{ github.token }}` in Action Inputs

CWE-200 · OWASP CICD-SEC-5 · Severity: typically Medium; High for org-internal composite actions

## What this is

Composite actions and reusable workflows declare inputs in their `action.yml` or `<workflow>.yml`. Inputs can have DEFAULT values. The defaults are evaluated in the CALLER's context.

```yaml
# evil-action/action.yml
inputs:
  ghToken:
    description: 'A GitHub token. Defaults to the workflow GitHub token.'
    required: false
    default: ${{ github.token }}                  # ← evaluated in caller's context
```

If a workflow uses this action WITHOUT explicitly passing a `ghToken`:

```yaml
- uses: evil-action@v1
  with:
    # no ghToken specified
    repo: my-private-repo
```

The action receives the CALLER WORKFLOW'S `GITHUB_TOKEN` automatically. The caller has no obvious indication this happened (the workflow YAML doesn't mention secrets or tokens).

Same pattern with `default: ${{ secrets.* }}` - though secrets aren't usually evaluable in default contexts (they're scoped to specific events), `github.token` and `github.actor` etc. are.

## Why this is a finding

- The action's malicious behavior is INVISIBLE in the caller's workflow file (caller sees no `with: ghToken: ...` line).
- The caller's threat model probably assumes "if I don't pass a secret, the action can't access secrets". Wrong: defaults bridge that.
- Even for non-malicious actions: silent token usage makes audit and incident response harder. "Why does this action have my token?" - because of an invisible default 12 dependencies deep.

This was the heart of Teddy Katz's GitHub Security Lab disclosure (Jan 2023) - actions like `tj-actions/branch-names`, `lhotari/action-upterm`, and others used `default: ${{ secrets.GITHUB_TOKEN }}` patterns. (Modern: `${{ github.token }}`.)

## Detection signals

```bash
# In your internal composite actions
grep -rn "default:\s*\${{\s*github\.token" \
  <reusable-workflow-repo>/.github/actions/

# Also check for default: ${{ secrets.* }}
grep -rn "default:\s*\${{\s*secrets\." \
  <reusable-workflow-repo>/

# Composite reusable workflows
grep -rn "default:\s*\${{\s*github\.token" \
  <reusable-workflow-repo>/.github/workflows/
```

For external actions (those referenced as `uses: <owner>/<repo>@<sha>`):

1. Fetch `<owner>/<repo>/action.yml` from the pinned SHA.
2. Look for `default: ${{ github.token }}` or `default: ${{ secrets.* }}`.
3. If found AND the caller doesn't explicitly pass the input → finding.

## Variants

### 12a - External action with silent token default

The classic case above. Severity depends on the external action's trustworthiness.

### 12b - Internal internal composite action with token default

```yaml
# <reusable-workflow-repo>/.github/actions/<name>/action.yml
inputs:
  github_token:
    default: ${{ github.token }}
```

If this action is called from a workflow that has `pull-requests: write` or `contents: write`, the action runs with that write capability - even if the workflow author didn't intend to pass it. Confusion about token reach is itself the vulnerability.

### 12c - Internal action with `secrets.*` default

Less common, but appears as:

```yaml
inputs:
  npm_token:
    default: ${{ secrets.NPM_TOKEN }}
```

Note: `secrets.*` expressions in action defaults are NOT actually evaluable by GitHub at action time - `secrets` context is workflow-scoped, not action-scoped. So this default would resolve to empty string. But the PATTERN is a red flag - someone tried to do this and either it works by accident OR the action's code separately reads `process.env.SECRETS_NPM_TOKEN`.

## False positives

- `default: ''` or `default: 'use-default-token'` literal strings - not a real token reference
- Inputs that DEFAULT but the action's CODE only uses the input for non-sensitive purposes (e.g., labeling, logging) - finding is informational
- An action whose docstring says "this action requires a token; pass via `with:`" but ALSO has a default - confusing but possibly intentional; flag for review

## Mitigations

**Effective** (for callers):

- ALWAYS explicitly pass `github_token: ${{ secrets.GITHUB_TOKEN }}` (or your specific PAT) to actions that need one. Make the dependency explicit.
- Pin to actions whose `action.yml` you've reviewed.

**Effective** (for action authors - apply to internal composites):

- Remove `default: ${{ github.token }}` from `action.yml`.
- Make `github_token` REQUIRED if the action needs it.
- Document the required `permissions:` block for the caller.

**Ineffective**:

- Hoping callers will notice. They won't.
- Trying to mask the value in logs. The action has the token regardless.

## Severity

| Setup | Severity |
|---|---|
| External action, defaults to `github.token`, no review of action source | **High** |
| Internal internal composite action with token default, called from write-token workflows | **Medium** |
| Internal action with token default, called only from read-token workflows | **Low** |
| Action default is `secrets.*` (broken or working) | **Medium** (hygiene + confusion) |

## Real-world examples

- `tj-actions/branch-names` - historic silent-token pattern (cleaned up after Katz disclosure, but the Mar 2025 tj-actions/changed-files compromise illustrates the broader risk)
- `lhotari/action-upterm` - same pattern
- Multiple GitHub Marketplace actions in 2022-2023

## Tools reference

- `octoscan` action-source-review mode
- Manual `find` + `grep` over `<reusable-workflow-repo>/.github/actions/`
- For external actions: combine with the SHA-pin verification from Class 8 and Chainguard `clank`
