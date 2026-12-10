# Changelog

## 1.0.0 - first public release

Public edition of a multi-lane security agent for Claude Code, built and tested as a personal
project. Published with a clean history; engagement-specific context packs are not included
(only the blank `contexts/_template/`).

### Lanes
- **code** - source review across Java/Kotlin, TypeScript/React, Python, Ruby, PHP, C#,
  Terraform, GitHub Actions, plus cross-cutting API/authz, secrets/crypto, dependencies and
  messaging reviewers. Findings are `file:line` with a traced source to sink and a dedup +
  judge + verify pipeline to cut false positives.
- **blackbox** - authorized live-target recon and web/API testing; evidence is captured HTTP
  request/response pairs. Hard-gated on authorization recorded in the context pack.
- **ctf** - autonomous CTFd/rCTF solving: platform fingerprinting, auth, challenge discovery,
  per-challenge step budgets, and flag submission with verification.
- **hybrid** - blackbox then code, correlating each observed finding to the source that serves it.

### Engine
- Swappable per-engagement **context pack** so one engine serves many targets without baking in
  any org-specific detail.
- 58 vulnerability **patterns** (all generic), each a small skill with detection guidance and a
  test; a pattern-wiring check keeps them consistent in CI.
- **Prior-art retrieval** over a locally built corpus of public CTF and disclosed-report
  write-ups, fetched on demand (not vendored).
- Runs entirely inside Claude Code on a Claude subscription: sub-agents execute in-session, so
  there is no API key and no per-token billing. Budgets are measured in solver steps.
- `self-check.py` and `check-pattern-wiring.py` audit the whole plugin in CI.

Third-party material is credited in [NOTICE](NOTICE).
