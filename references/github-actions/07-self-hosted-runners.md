# Class 7 - Self-Hosted Runner Exposure

CWE-732 / CWE-269 · OWASP CICD-SEC-7 · Severity: typically Critical for non-ephemeral on public repos; High-Critical for org-level shared runners

## What this is

Self-hosted runners are build agents the org runs on its own infrastructure. Unlike GitHub-hosted runners (clean ephemeral VMs in Azure that GitHub destroys after each job), self-hosted runners are organization-owned and persist between jobs by default.

GitHub's official position (from docs):

> We recommend that you only use self-hosted runners with private repositories. This is because forks of your public repository can potentially run dangerous code on your self-hosted runner machine.

Untrusted code on a self-hosted runner = full access to that runner's filesystem, network, secrets in scope, and any subsequent workflow's secrets that land on the same runner.

## The base attack model

1. Attacker submits a fork PR with a workflow modified to set `runs-on:` to the self-hosted label.
2. GitHub's default fork-PR approval is "first-time contributor" - one trivial typo-fix PR makes them a contributor.
3. From the second PR onward, attacker's workflow runs on the self-hosted runner with no approval gate.
4. Once on the runner: backdoor it (non-ephemeral runners persist processes), wait for a privileged workflow, harvest its `GITHUB_TOKEN` from `.git/config`, harvest its secrets from process memory or `_temp/` script files.

Real-world: TensorFlow, PyTorch, actions/runner-images itself (Adnan Khan), Microsoft DeepSpeed, Chia Networks.

## Sub-classes

### 7a - Non-ephemeral runner

Default configuration. The runner process keeps running; background processes survive; filesystem changes persist.

**Detection heuristics:**

1. `actions/checkout` step in the log emits "Cleaning the repository" message → non-ephemeral (the step is doing the cleanup because the runner didn't get a fresh filesystem).
2. Runner name appears multiple times across jobs (`runner-name`, `runner-6`, etc.) - non-ephemeral. Ephemeral runners have randomized per-job names.
3. The org's runner registration script doesn't include `--ephemeral`.
4. Absence of ARC (Actions Runner Controller) for that label.

For our scan: we don't have access to run logs, so we operate from YAML signals:
- Any `runs-on:` label that is not a documented GitHub-hosted runner (the
  context pack may supply an explicit self-hosted inventory)
- That label's entry in the pattern records its ephemerality status

### 7b - Internal network access

Self-hosted runners on the corporate network can reach internal services that GitHub-hosted runners cannot. Compromise of the runner = pivot point into internal AWS/Azure environments, internal Slack/Jira, on-prem DBs, etc.

Detection: any workflow on a self-hosted runner that includes `curl`, `ssh`, or service calls to internal hostnames (`*.internal.example`, `*.local`, RFC1918 IPs). The runner CAN reach those; an attacker on the runner CAN reach them.

### 7c - Sudoers misconfiguration

Some runners are configured with `(ALL) NOPASSWD: ALL` for the runner user. RCE = instant root.

Detection: not visible from YAML alone. This is something to flag in the runner-labels pattern if we know the host config.

### 7d - Shared workspace `GITHUB_TOKEN` harvest

When a privileged workflow runs on a non-ephemeral runner that was previously compromised, its `GITHUB_TOKEN` lands in `<runner_home>/_work/<repo>/<repo>/.git/config` (via `actions/checkout` with `persist-credentials: true` - the default).

The famous one-liner (Praetorian TensorFlow):

```bash
find /home/*/actions-runner/_work -type f -name config | xargs cat | grep AUTHORIZATION
```

Decoded base64 of the `extraheader` value yields the `ghs_…` token. Valid for the duration of THAT workflow's run.

Also: secrets used in `run:` blocks get written to `_work/_temp/*.sh` temp script files. Reading those after the privileged workflow has started but before it finishes harvests the secrets.

### 7e - Public repo + self-hosted runner

GitHub's documented anti-recommendation. The combination implies the org accepts risk of code from anyone.

Detection:
- Repo visibility = public (via `gh repo view`)
- ANY `runs-on:` references a self-hosted label

If every in-scope repo is private this sub-class should not apply. Flag any
public repo using self-hosted runners.

### 7f - Runner hijacking via rogue registration (Synacktiv)

If an attacker obtains an org-level runner-registration token (via leaked secret, compromise of a GitHub App, RCE on an existing runner), they can register a fake self-hosted runner with the LABEL `ubuntu-latest`:

```bash
gh-hijack-runner.py --registration-token TOKEN --url https://github.com/ORG --labels ubuntu-latest
```

Workflows that use `runs-on: ubuntu-latest` (the most common config) may now be scheduled to the rogue runner. Result: every secret, every token, every artifact of every workflow in the org streams to the attacker until the runner is unregistered.

Mitigation: organization owners should AUDIT registered runners regularly. Any runner with a "GitHub-hosted-looking" label (`ubuntu-latest`, `ubuntu-22.04`, etc.) is suspicious.

Files to exfiltrate from an existing compromised runner (to assume its identity):
- `.credentials` - encrypted auth blob
- `.credentials_rsaparams` - RSA keypair
- `.runner` - runner config

The Synacktiv `gh-hijack-runner` tool re-uses these to impersonate the runner.

### 7g - Cryptomining abuse (Trend Micro)

Lower severity but pervasive. Public repos with GHA enabled get fork PRs that run xmrig, monerod, etc. on GitHub's hosted runners - or on self-hosted runners with worse impact (network, persistence).

Detection signals (greppable in workflow scripts):
- `xmrig`, `xmr-stak`, `cpuminer`, `minerd`, `monerod`
- `pool.supportxmr.com`, `xmr-eu1.nanopool.org`, `randomxmonero`
- High `cpu-priority` or `priority` numeric configs
- `--threads $(nproc)` in obfuscated form

GitHub blocks known mining pool domains via `/etc/hosts` on its hosted runners; this is irrelevant for self-hosted runners.

## Detection signals

```bash
# All non-standard runners-on labels (potential self-hosted)
grep -rh "runs-on:" <mirror>/ | sort -u | \
  grep -vE "ubuntu-latest|ubuntu-22\.04|ubuntu-20\.04|windows-latest|macos-latest|macos-14|macos-13"

# Workflows on self-hosted (case-insensitive)
grep -B 5 -i -r "runs-on:.*self-hosted" <mirror>/

# Fork-reachable trigger + self-hosted
for f in $(grep -l -r "pull_request" <mirror>/); do
  grep -q "self-hosted\|repo-b-buildimage\|flydeck\|www-self\|<repo>" "$f" && echo "$f"
done
```

For each candidate:
1. What label?
2. What does the runner-labels pattern say about that label? (Ephemeral? Internal network? Secrets in scope?)
3. What triggers can reach this workflow? (`pull_request` is fork-reachable; `workflow_dispatch` is contributor-only.)
4. What does the workflow do that would be valuable to an attacker on the runner? (Build with secrets, deploy with creds, SSH to internal hosts.)

## False positives

- Self-hosted runner used ONLY by `push` to default branch (not fork-reachable) - much lower risk; flag as Low.
- ARC ephemeral self-hosted (e.g., AKS-backed scale set) - equivalent to GitHub-hosted from a single-job perspective; downgrade severity.
- A self-hosted runner that only runs trivial, no-secret jobs (e.g., a `comment-only` runner with `permissions: {}`) - Low severity.

## Mitigations

**Effective**:

- Use only ephemeral runners (`--ephemeral` registration flag, or ARC). Each runner takes one job then dies.
- For public repos: change default approval from "first-time contributor" to "all outside collaborators" in repo settings.
- Move self-hosted runners to an organization runner group restricted to specific repos AND specific workflows.
- Use environment-based approval gates for any step that touches secrets on a self-hosted runner.

**Ineffective**:

- "First-time contributor" approval - bypassed by one typo PR.
- Network firewall on the runner - RCE happens from inside; firewall is for incoming traffic.
- File-system access controls - runner user IS the user that has access to the data.

## Severity

| Setup | Severity |
|---|---|
| Non-ephemeral self-hosted runner reachable from fork PR | **Critical** |
| Ephemeral self-hosted runner reachable from fork PR with secrets | **High** |
| Self-hosted runner, only `push` triggered, with internal network access | **High** (insider risk) |
| ARC ephemeral, no internal network, no secrets | **Medium** |
| Runner hijacking PoC (7f) | **Critical** (org-wide impact) |
| Cryptomining (7g) | **Low** unless persistence or pivot |

## Real-world examples

| Project | Repo | Notes |
|---|---|---|
| TensorFlow | `arm-ci-extended-cpp.yml` | Praetorian - `arm-cd.yml` token + PyPI cred |
| PyTorch | various | Adnan Khan/John Stawinski |
| actions/runner-images | `linter.yml` | $20k bug bounty, Adnan Khan |
| Microsoft DeepSpeed | various | Adnan Khan |
| Chia Networks | various | Adnan Khan |
| Scroll zkevm-circuits | `ProverBenchFromHalo2.yml` | Synacktiv - `pse-runner` label |
| haskell-language-server | `release.yaml` | Synacktiv - `linux-space` label, container mount |
| sharp (lovell/sharp) | various | Synacktiv |
| WasmEdge, Akash Network | various | Synacktiv |

## Tools reference

- `gato` (Praetorian) - runner enumeration via run logs
- `gh-hijack-runner` (Synacktiv) - runner hijack PoC
- `octoscan` - flags `runs-on:` self-hosted labels combined with risky triggers
- Sysdig 2026 - backdoored runner detection patterns (systemd-based persistence)

A target-specific runner inventory and per-label risk profile, when one exists,
belongs in the context pack's `ci-audit-layout.md`.
