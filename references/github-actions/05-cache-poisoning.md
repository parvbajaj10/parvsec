# Class 5 - Cache Poisoning via Untrusted PR

CWE-345 · NEW 2025 (GitHub Security Lab Part 4, Adnan Khan May 2024) · Severity: High

## What this is

`actions/cache` (and `actions/setup-node`'s built-in cache, etc.) writes to a GitHub-hosted cache scoped to the repository. The cache is keyed by an explicit key field (often `runner.os + hashFiles('**/package-lock.json')`).

The seemingly-airtight pattern:

```yaml
on: pull_request_target
permissions: {}                      # ← zero permissions, "safe"
jobs:
  test:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: actions/cache@v4
        with:
          path: node_modules
          key: ${{ runner.os }}-node-${{ hashFiles('package-lock.json') }}
      - run: npm install
      - run: npm test
```

The thinking: "no permissions, attacker can't do anything dangerous." Wrong:

1. `permissions: {}` strips API write tokens. It does NOT affect cache write access - cache writes use a different SCOPE token.
2. The PR runs untrusted code (`npm test`) which can modify `node_modules` AND write arbitrary content into the cache.
3. Cache writes are scoped to the repo + key. Other workflows in the SAME repo (including privileged ones, including those that run on `push` to default branch) that match the same key will RESTORE the poisoned cache.
4. Now the privileged workflow runs attacker-poisoned binaries.

Adnan Khan demonstrated this against the `actions/runner-images` repo cache; GitHub Security Lab Part 4 (Jan 2025) documented it as a class.

## Vulnerable pattern indicators

```yaml
on: pull_request_target              # or pull_request from same-repo branches
# ... no permissions block, or permissions: {}
# ...
- uses: actions/cache@v4              # or actions/setup-node with cache: true
  with:
    path: <directory that gets WRITTEN by untrusted code>
    key: <key pattern that matches privileged workflows>
- run: <command that executes untrusted PR code, e.g. npm install, npm test, pip install>
```

## Key questions for confirmation

1. Does the workflow run untrusted PR code? (Same checks as Class 2.)
2. Does the workflow write to a cache? (`actions/cache`, or any `setup-*` action with `cache: true`.)
3. Is the cache key SHARED with privileged workflows? (Look for other workflows in the repo using the same key pattern.)
4. Do those privileged workflows have `cache: true` / `actions/cache/restore@v4`?

If yes to all four → Critical-adjacent finding. If 1+2+3 but the privileged workflow doesn't read the cache, lower severity.

## Less obvious variants

**5a - `pull_request` (not target) cache poisoning across branches**

`pull_request` from a same-repo feature branch CAN write to the cache (different scope rules apply than fork PRs). A compromised same-repo PR poisons caches used by default-branch workflows.

**5b - `setup-*` actions with `cache: true`**

```yaml
- uses: actions/setup-node@v4
  with:
    node-version: 20
    cache: 'npm'                   # ← writes ~/.npm cache
```

If the workflow runs untrusted code that modifies `~/.npm`, the cache propagates.

**5c - Docker layer cache poisoning**

`docker/build-push-action` with `cache-to: type=gha` writes to GHA cache. Build context controlled by attacker = cached layers controlled by attacker.

## Detection signals

```bash
# workflows with cache writes AND fork-reachable triggers
grep -l -A 30 -r "pull_request_target\|on: pull_request" <mirror>/ | \
  xargs grep -l "actions/cache\|cache:\s*true\|cache-to:"
```

For each candidate:
1. Confirm the trigger is fork-reachable (any `pull_request_target`, or `pull_request` from forks if not restricted).
2. Confirm untrusted code execution happens BEFORE the cache save.
3. Find OTHER workflows in the same repo using the same cache key - those are the downstream victims.

## False positives

- `actions/cache/restore@v4` only (no save) - read-only cache use; doesn't poison
- Cache key includes unique-per-run components (e.g., `${{ github.sha }}`) - poisoning is per-PR-SHA, doesn't propagate to default branch
- Workflow doesn't execute untrusted code (passive PR analysis) - no poisoning vector
- Cache is private to a step that's gated on `head.repo.full_name == github.repository` - restricted to same-repo

## Mitigations

**Effective**:

- For untrusted-PR workflows, use `actions/cache/restore@v4` (read-only) instead of `actions/cache@v4` (read+write):

```yaml
- uses: actions/cache/restore@v4
  with:
    path: node_modules
    key: ${{ runner.os }}-node-${{ hashFiles('package-lock.json') }}
```

This lets the workflow benefit from the cache without writing to it.

- Or split: read cache in untrusted workflow, recompute and write cache only from default-branch workflow.

- Or include the trigger source in the cache key:

```yaml
key: ${{ runner.os }}-${{ github.event_name }}-${{ hashFiles('...') }}
```

Then `pull_request` and `push` runs use DIFFERENT cache namespaces.

**Ineffective**:

- `permissions: {}` (the original misconception)
- `if: github.repository_owner == 'org'` checks (same as Class 4)

## Severity

| Setup | Severity |
|---|---|
| Untrusted PR + cache write + key shared with default-branch privileged workflow | **High** |
| Untrusted PR + cache write + no known privileged consumer | **Medium** (latent) |
| Read-only cache use (restore only) | Not a finding |

## Real-world examples

- Adnan Khan "The Monsters in Your Build Cache" (May 2024)
- GitHub Security Lab Part 4 (Jan 2025)

## Tools reference

- No mature scanner specifically for Class 5 yet
- Manual grep + key-pattern cross-referencing across workflows in the same repo
