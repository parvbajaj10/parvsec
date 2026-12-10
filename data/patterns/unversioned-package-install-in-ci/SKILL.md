---
name: unversioned-package-install-in-ci
description: >-
  Detects CI steps that install packages without a pinned version - pip install
  <pkg>, npm i -g <pkg>, gem install, apt-get install, go install @latest,
  curl | sh - so the bytes executed in the pipeline are whatever the registry
  serves that day. A compromised or typosquatted release lands directly in a job
  that usually holds secrets and write permissions.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "dependency-reviewer"
cwe: ["CWE-1357","CWE-829","CWE-494"]
applicable_languages: ["yaml","shell"]
language_agnostic: true   # CI supply-chain defect, not syntax-bound
applicable_frameworks: ["github-actions","gitlab-ci","jenkins","circleci","buildkite"]
applicable_repos: ["all"]
---

# Unversioned package install in CI

## What This Checks

A CI step that resolves a dependency at run time with no version constraint and
no integrity check:

- `pip install <pkg>` (no `==`, no `-r` with pinned requirements, no hashes)
- `npm install -g <pkg>` / `npx <pkg>` without `@version`
- `gem install <pkg>`, `cargo install <pkg>`, `go install ...@latest`
- `apt-get install <pkg>` without a version, in a build that produces artefacts
- `curl ... | sh` / `wget -O- ... | bash` installers
- `uv pip install <pkg>`, `poetry add <pkg>` inside a workflow step
- Action inputs that themselves install unpinned tooling

Companion to `unpinned-github-action-ref`: that pattern covers the *actions* a
workflow calls, this one covers the *packages* those actions and scripts pull.
A repo can be perfectly SHA-pinned on actions and still execute arbitrary
upstream code through one `pip install`.

## Detection Pattern

```bash
# unpinned python / node / ruby / rust / go installs in CI
grep -rnE '(pip3?|uv pip) install [^-=]' .github/workflows/ .gitlab-ci.yml 2>/dev/null \
  | grep -vE '==|-r |--require-hashes|requirements'
grep -rnE 'npm (i|install) (-g )?[a-z@]' .github/workflows/ 2>/dev/null | grep -v '@[0-9]'
grep -rnE 'gem install|cargo install|go install .*@latest' .github/workflows/ 2>/dev/null
# piped installers
grep -rnE '(curl|wget)[^|]*\|\s*(ba)?sh' .github/workflows/ 2>/dev/null
```

Then, for each hit, establish what the job holds - this is what sets severity.

## Heuristics

- **Severity follows the job's blast radius, not the package.** The same
  `pip install pyyaml` is Low in a read-only lint job and High in a job with
  `contents: write` and a PAT in scope. Read the job's `permissions:` and `env:`
  before rating.
- **Scheduled and unattended jobs are worse than PR jobs.** A cron workflow
  compromised on a Monday runs with nobody watching until the next run.
- A job that installs unpinned tooling *and* commits back to the repo is a
  self-propagating path - call that out explicitly.
- `apt-get install` in a Dockerfile that produces a released image carries the
  same problem one layer down; check for a pinned base image and a lockfile.
- A pinned version with no hash still trusts the registry to serve the same
  bytes for that version. Hashes (`--require-hashes`, `npm ci` with a lockfile)
  are the stronger control - note the difference rather than treating pinned as
  solved.
- Typosquats matter most here: an unpinned install of a *misspelled* name will
  happily resolve to an attacker's package. Cross-check unusual names.

## False Positive Guidance

- `pip install -r requirements.txt` where that file pins versions is fine - the
  pin moved, it did not disappear. Read the file before flagging.
- `npm ci` against a committed lockfile is the correct pattern, not a finding.
- Installing the repo's own package (`pip install -e .`) is not this pattern.
- Ephemeral jobs with no secrets, no write permissions, and no artefact output
  are Low or informational - say so rather than inflating the count.
- Tooling installed from an internal, authenticated registry is lower risk, but
  only if that registry is actually enforced (check the config, not the intent).

## Remediation Template

Pin every CI install to an exact version, and prefer a hash-verified lockfile:
`pip install -r requirements.txt --require-hashes`, `npm ci`, `gem install -v`.
Keep those pins in a committed file so Dependabot/Renovate can raise reviewable
bumps rather than the pipeline silently drifting. Replace `curl | sh`
installers with a pinned release artefact plus a checksum verification step.
Where a job needs neither secrets nor write access, drop its permissions so an
unpinned install cannot become a credential leak.

## References

- CWE-1357: Reliance on Insufficiently Trustworthy Component
- CWE-829: Inclusion of Functionality from Untrusted Control Sphere
- OWASP CI/CD Top 10: CICD-SEC-3 (Dependency Chain Abuse)
- pip `--require-hashes`; `npm ci` lockfile semantics
