---
name: python-assert-for-security-control
description: >-
  Detects Python assert statements used to enforce a security decision.
  Assertions are removed entirely when the interpreter runs with -O or
  PYTHONOPTIMIZE, so the check silently disappears in any optimised
  deployment.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "python-reviewer"
cwe: ["CWE-617","CWE-703"]
applicable_languages: ["python"]
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# `assert` used as a security control in Python

## What This Checks

An `assert` that enforces something security-relevant:

- `assert user.is_admin`
- `assert resource.owner_id == current_user.id`
- `assert token_valid(t)`
- `assert amount <= limit`
- `assert path.is_relative_to(base)`

Python removes every `assert` under `-O` / `PYTHONOPTIMIZE=1`. The control does
not fail - it ceases to exist, and the code proceeds as if the check passed.

## Detection Pattern

```bash
grep -rnE '^\s*assert\b' --include='*.py' . \
  | grep -viE '(^|/)tests?/|_test\.py|conftest\.py'
```

Then classify each hit: is it an internal invariant, or is it standing between a
caller and an action?

Also check how the app is actually launched:

```bash
grep -rniE 'python.*-O|PYTHONOPTIMIZE' Dockerfile* docker-compose* deploy/ .github/ 2>/dev/null
```

Finding `-O` in a Dockerfile turns this from latent to live - cite it.

## Heuristics

- Ownership and role checks are the highest-value hits; a bare
  `assert obj.owner == user` is an authorization bypass under `-O`.
- Pydantic validators and `assert` inside them are a common instance - Pydantic
  v1 documented `assert` in validators, and those vanish under `-O` too.
- Distinguish invariants from controls. `assert isinstance(x, int)` guarding a
  developer mistake is Low. `assert x.owner == me` is not.
- Absence of `-O` today is a compensating control, not a fix: the check is one
  Dockerfile edit away from disappearing, with no test failure to warn anyone.

## False Positive Guidance

- Tests, fixtures, and `conftest.py` are out of scope.
- Genuine internal invariants that can only fail on a programming error, where
  the consequence of removal is a later exception rather than an authorization
  bypass, are informational.
- Debug-only code paths not reachable in production are Low.

## Remediation Template

Replace the assertion with an explicit conditional that raises the appropriate
error - `raise PermissionError`, an HTTP 403, or a domain exception - so the
control survives optimisation and produces a correct response. Keep `assert` for
invariants only, and add a test asserting the deny path returns the expected
status.

## References

- CWE-617: Reachable Assertion; CWE-703: Improper Check for Unusual Conditions
- Python docs: `assert` and the effect of `-O`
