# Class 9 - Repo-Jacking

CWE-829 · OWASP CICD-SEC-3 · Severity: Critical when exploited; default High

## What this is

GitHub allows a user/org to RENAME or DELETE its account, which frees up the namespace. The old `<oldname>/<repo>` URL returns 404, but anyone can then register `<oldname>` (as a new user or org) and recreate `<oldname>/<repo>`.

Workflows pinned to the OLD reference (e.g., `uses: oldname/checkout-action@v1`) will pull from the NEW account - which the attacker now controls.

GitHub partially mitigates this with redirects: when `<oldname>` is renamed to `<newname>`, requests to `<oldname>/<repo>` are auto-redirected (for a while). But:

- If the original owner DELETES instead of renames, no redirect - namespace is open.
- After a name change, anyone can register the OLD username freely.
- GitHub keeps redirects only as long as the source account exists.

## Vulnerable pattern

```yaml
- uses: dead-but-popular-author/handy-action@v1
```

If `dead-but-popular-author` deleted their account, the `uses:` line is a time-bomb. Any attacker can register that username and publish a malicious `handy-action` repo.

## Detection signals

For every `uses: <owner>/<repo>@<ref>` in the corpus:

1. Hit `GET https://api.github.com/users/<owner>` (or `/orgs/<owner>`).
2. If 404 → `<owner>` does not exist → REPO-JACKING CANDIDATE. The original owner is gone; attacker can claim the namespace.
3. If 200 but the account is a different user/org type than expected (e.g., user when you expected org) → suspicious; verify history.
4. If 200 and the repository exists → check for recent ownership transfer via `git log` on the action repo (look for sudden author-affiliation changes).

Note: GitHub historical username changes are NOT visible in the API. To check whether `<owner>` was renamed, you'd need to monitor changes over time or use third-party tools.

## Heuristics for detecting probable repo-jacking risk

- The action repository has < 50 stars AND was last updated > 2 years ago.
- The owner has only that one public repository.
- The owner's account was created within the last 12 months but the action claims to be from 5+ years ago (mismatch).
- The action's contents radically changed between two tags (look for `git diff` of e.g. `v1.0.0..v1.0.1`).

## False positives

- A 404 owner because of an INTERNAL repo URL (e.g., `uses: private-org/...` where the user doesn't have access to that org from your scan environment). Try fetching with a different token, or accept the finding has limited evidence.
- A redirect-active rename. If you fetch via the API and get a redirect, the workflow still works - but mark as "fragile; will break on full account deletion".

## Mitigations

**Effective**:

- Pin every external action to a full SHA. Even if the namespace is hijacked, the new owner can't produce a commit at the old SHA (would require SHA-1 collision).
- Vendor critical actions into the org's own GitHub: fork `actions/checkout` to `example-org/checkout-action`, pin to example-org's SHA. No external namespace dependency.
- Use the "Verified Creator" or "Allow specific actions only" org policy to limit which `<owner>` namespaces can be referenced.

**Ineffective**:

- Tag pinning (Class 8b) - same problem, attacker creates a tag.
- Trusting `<owner>`'s past reputation - they might be gone or the account compromised.

## Severity

| Setup | Severity |
|---|---|
| Action with `<owner>` 404'd, used in deploy/release workflow | **Critical** |
| Action with `<owner>` 404'd, used in PR check workflow with secrets | **High** |
| Action used in PR check, no secrets, no write token | **Medium** |
| Suspicious pattern (low-stars, abandoned, ownership transfer) without confirmed 404 | **Informational** (hardening recommendation) |

## Real-world examples

- Many small-action ecosystem cases documented by Aqua Nautilus 2023 - "70k+ repositories vulnerable to RepoJacking"
- Synacktiv covered this in the "Building Blocks" Part 3 series

## Tools reference

- Aqua Nautilus `repo-jacking-scanner`
- Manual: a few `curl https://api.github.com/users/<owner> -I` calls suffice for the the corpus, given limited external `uses:` surface
- For automated periodic scanning: integrate into the workflow-audit sync script
