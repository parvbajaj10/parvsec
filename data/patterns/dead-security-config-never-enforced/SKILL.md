---
name: dead-security-config-never-enforced
description: >-
  Detects configuration options that read like security controls -
  require_approval, enforce_x, max_y, strict_mode - which are parsed and
  validated at startup but never consumed by any enforcement path. Operators
  tune them believing they change behaviour, and reviewers credit them as
  compensating controls.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "api-authz-reviewer"
cwe: ["CWE-693"]
applicable_languages: ["*"]
language_agnostic: true   # logic defect, not syntax-bound
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# Security config parsed but never enforced

## What This Checks

A config field that:

- is declared in a settings class / schema / env parser, **and**
- is named like a security control (`require_*`, `enforce_*`, `strict_*`,
  `max_*`, `allow_*`, `*_enabled`, `verify_*`), **and**
- has **no read site** anywhere outside the settings module itself

This is a silent no-op with a security-shaped name. Its real cost is that it
gets counted as a control during review and during incident response.

## Detection Pattern

For every security-shaped setting, count reads outside the config module:

```bash
SETTING=require_preview_before_write
grep -rn "$SETTING" --include='*.py' --include='*.kt' --include='*.ts' . \
  | grep -v -E '(settings|config|schema|\.env|test)'
```

Zero lines out means dead config. Repeat per setting; do not sample.

## Heuristics

- Include the config default in the finding. A dead setting that defaults
  *closed* is less alarming than one defaulting open, but both mislead.
- Distinguish three states, and say which you found:
  1. **Never read** - dead. This pattern.
  2. **Read but result discarded** - worse, because a code reader sees usage.
  3. **Read and enforced** - not a finding.
- Check documentation and Helm/Terraform values. A dead setting that is also
  *documented* as protective, or set to a non-default value in a production
  values file, means someone has already relied on it.
- The same shape appears as an unused decorator, an annotation nothing scans
  for, and a policy object constructed and never consulted.

## False Positive Guidance

- Settings consumed reflectively, via dependency injection, or by name from a
  dict may have no literal grep hit. Look for dynamic access
  (`getattr`, `config[...]`, `@ConfigurationProperties`) before concluding.

  **You must cite the dynamic read site to dismiss on this basis.** Quote the
  file:line that performs it. If you cannot point at one, zero read sites
  outside the config module IS the finding - do not reason that a read "probably
  exists somewhere". This escape hatch is the single most common way a real
  instance of this pattern gets missed: the reviewer finds the field declared
  and parsed, sees plausible-looking machinery nearby, and concludes it must be
  wired. Parsing is not enforcement. Grep for the name, exclude the config
  module, and count.
- Genuinely forward-looking config, clearly marked unimplemented in the same
  file, is informational - but only if the marking is where an operator will
  see it.
- Test-only or debug-only settings are out of scope.

## Remediation Template

Either enforce it or delete it. If it must stay as a placeholder, fail closed at
startup when it is set to anything other than its default, so an operator who
tries to rely on it gets an error instead of false assurance.

## References

- CWE-693: Protection Mechanism Failure
