# Class 14 - Secret/Token Handling

CWE-522 / CWE-532 · OWASP CICD-SEC-6 · Severity: varies; usually Medium

## What this is

A grab-bag of patterns where secrets reach contexts they shouldn't, or where redaction fails. Each sub-class is its own finding type.

## Sub-classes

### 14a - Secrets in `env:` block of `pull_request_target` workflows

```yaml
on: pull_request_target

jobs:
  test:
    env:
      AWS_KEY: ${{ secrets.AWS_KEY }}              # ← in scope for the whole job
      DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm install                            # ← runs attacker code with env populated
```

`env:` at job level makes secrets available to ALL steps in the job, including any step running attacker code. Even if the legitimate step doesn't use them, attacker code can `echo "$AWS_KEY"` or post it elsewhere.

**Fix**: scope secrets to specific steps only:

```yaml
jobs:
  test:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm install                            # no secrets in env
      - run: ./deploy.sh
        env:
          AWS_KEY: ${{ secrets.AWS_KEY }}           # only this step sees it
          DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
```

Better: split into Class 4-style unprivileged+workflow_run pattern, with deploy in the privileged half only.

### 14b - `actions/cache` key built from secrets

```yaml
- uses: actions/cache@v4
  with:
    path: ~/.npm
    key: ${{ runner.os }}-${{ secrets.NPM_TOKEN }}-${{ hashFiles('package-lock.json') }}
```

The cache key is stored in GitHub's cache index in clear text - visible in run logs, visible via the cache list API. Secret leaks.

Detection:

```bash
grep -rE "key:.*\$\{\{\s*secrets\." <mirror>/
```

Any hit is a finding (Medium severity - the secret is at least in metadata, possibly logs).

### 14c - `secrets: inherit` on a reusable workflow with weaker trigger

```yaml
# caller (workflow_dispatch only - privileged, maintainer-triggered)
jobs:
  call-reusable:
    uses: ./.github/workflows/reusable.yml
    secrets: inherit
```

If the REUSABLE workflow has `on: workflow_call` (correct, callable only from other workflows), this is fine. But if a maintainer copy-pastes it later to a `pull_request_target` workflow, `inherit` brings ALL the caller's secrets - including ones the reusable doesn't need.

Detection: any `secrets: inherit` should be reviewed for least-privilege. Prefer explicit `secrets: { NAME: ${{ secrets.NAME }} }`.

### 14d - `add-mask` misuse

`::add-mask::VALUE` causes VALUE to be redacted in subsequent log output. Often misused:

```yaml
- run: |
    echo "::add-mask::$SOMETHING"
    echo "$SOMETHING"             # redacted in logs
- run: |
    echo "$SOMETHING"             # ALSO redacted (mask persists)
```

But:
- The value is still in env vars, in artifacts, in cache keys.
- The mask only works for EXACT-MATCH substrings. Modifications (uppercase, encoding) bypass redaction.
- Structured-data secrets (JSON, YAML blobs) break redaction because the matcher doesn't tolerate whitespace variations. GitHub's own docs explicitly warn against using JSON blobs as secrets.

This is NOT a security boundary - it's a UX feature to reduce accidental log exposure.

Detection: workflows that rely on `add-mask` for sensitive data. Flag the pattern; recommend storing as actual secret + only using in env/args.

### 14e - Secrets passed as CLI args

```yaml
- run: ./deploy.sh --token "${{ secrets.DEPLOY_TOKEN }}"
```

CLI args are visible via `ps`:
- `ps x -w` on the same runner shows the args
- On a non-ephemeral self-hosted runner with concurrent jobs, OTHER jobs can `ps x -w` and harvest the secret

This is GitHub's documented case: "Some jobs will use secrets as command-line arguments which can be seen by another job running on the same runner, such as `ps x -w`."

**Fix**: pass via env:

```yaml
- run: ./deploy.sh
  env:
    DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
```

Then have `deploy.sh` read from `$DEPLOY_TOKEN`. Env vars are not in `ps` output.

### 14f - `~/.docker/config.json` cached

```yaml
- uses: actions/cache@v4
  with:
    path: |
      ~/.docker/config.json
      ~/.npmrc
      ~/.pypirc
    key: docker-config-${{ github.sha }}
```

After `docker login`, `~/.docker/config.json` contains a session token (or base64'd basic-auth) for the registry. Caching the file persists the token to GitHub's cache. Cache contents are visible via the cache API to ANY user with read access to the repo.

Similar for `.npmrc` (npm auth token), `.pypirc` (PyPI), `.netrc` (curl creds), `.gradle/gradle.properties` (often has signing keys).

Detection:

```bash
grep -rE "actions/cache.*(\\.docker|\\.npmrc|\\.pypirc|\\.netrc|gradle\\.properties)" <mirror>/
```

Or more reliably, parse cache `path:` lists for any of those filenames.

### 14g - Structured-data secrets

Secret value is a JSON/YAML/XML blob:

```yaml
# secrets.SERVICE_ACCOUNT contains the entire JSON of a GCP service account
- run: |
    echo '${{ secrets.SERVICE_ACCOUNT }}' > /tmp/sa.json
    gcloud auth ...
```

Problems:
- Redaction breaks. The mask matches the exact string; if the JSON gets reformatted (jq, python's `json.dumps`), the reformatted version isn't redacted.
- Inner fields (like `private_key` containing newlines) are LARGER than the visible logs allow; they appear in run logs.
- Sub-secrets within the blob (e.g., the `client_email`) might be useful to leak independently.

GitHub's recommendation: use individual secrets, not blobs.

Detection: hard to detect from YAML alone - requires knowing the secret VALUES. Heuristic: if the secret name suggests JSON (`*_JSON`, `*_CONFIG`, `*_CREDS`, `*_SA`), flag for review.

### 14h - Cross-job secret leak via `ps x -w` on shared self-hosted runners

GitHub docs: "Some jobs will use secrets as command-line arguments which can be seen by another job running on the same runner, such as `ps x -w`."

This is the multi-tenant variant of 14e - even if YOUR workflow uses env vars correctly, another workflow on the same shared self-hosted runner that passes secrets as CLI args leaks them to YOU.

Mitigation: use ephemeral self-hosted runners (one job per runner instance). This is the same hardening as Class 7a - ephemeral runners fix multiple classes at once.

## Detection signals (full sweep)

```bash
# 14a - secrets in env on pull_request_target
for f in $(grep -l "pull_request_target" <mirror>/); do
  awk '/^on:/{trig=1} /pull_request_target/{ptt=1} /^jobs:/{trig=0} ptt && /env:/{print FILENAME":"NR; ptt=0}' "$f"
done

# 14b - secret in cache key
grep -rnE "key:.*\$\{\{\s*secrets\." <mirror>/

# 14c - secrets: inherit
grep -rn "secrets:\s*inherit" <mirror>/

# 14d - add-mask
grep -rn "add-mask" <mirror>/

# 14e - secrets in run args (with quotes around the expression)
grep -rnE "run:.*\$\{\{\s*secrets\.[A-Z_]+\s*\}\}" <mirror>/

# 14f - credential files in cache paths
grep -rE "path:.*(\\.docker|\\.npmrc|\\.pypirc|\\.netrc|gradle\\.properties)" <mirror>/

# 14g - JSON-like secret names
grep -rnE "secrets\.[A-Z_]*_(JSON|CONFIG|CREDS|SA|KEYFILE)" <mirror>/
```

## False positives

- 14a: a workflow with `permissions: read-all` AND `pull_request` (not target) - no actual fork-PR risk; flag as informational
- 14b: cache key includes a HASH of a secret (`hashFiles('secret.json')`) - that's fine, hash is one-way
- 14c: `secrets: inherit` on workflow-only-callable (no fork-reachable trigger) reusable - fine
- 14e: secret in a command argument where the command runs ONLY on a known-clean ephemeral GitHub-hosted runner with no parallel jobs - moderately fine; still recommend env-var pattern

## Severity

| Sub-class | Severity |
|---|---|
| 14a - secrets in job env on fork-reachable trigger | **High** |
| 14b - secret in cache key | **Medium** |
| 14c - `secrets: inherit` on weaker-trigger consumer | **Medium** |
| 14d - `add-mask` misuse alone | **Low** |
| 14e - secrets as CLI args (without 14h context) | **Low-Medium** |
| 14f - credentials cached | **High** |
| 14g - structured-data secrets | **Medium** |
| 14h - same as 14e but on shared self-hosted | **High** |

## Real-world examples

- Numerous Tinder/GitGuardian write-ups
- GitHub Security Lab's own docs on secret handling
- Karim Rahal's "Leaking GitHub Actions Secrets" series

## Tools reference

- `octoscan` - secrets-in-env and secret-cache-key
- TruffleHog - runtime log scan for leaked secrets
- GitHub-native secret scanning - alerts on leaked secrets in commits, run logs
