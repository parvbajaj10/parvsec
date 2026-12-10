---
name: ruby-unsafe-deserialization
description: >-
  Unsafe deserialization in Ruby on attacker-influenced input - Marshal.load,
  YAML.load / YAML.unsafe_load (Psych < 4), Oj.load in object mode, and
  JSON.load - any of which can instantiate arbitrary objects and reach RCE
  gadget chains.
version: "1.0.0"
status: "active"
reviewer_lane: "ruby-reviewer"
cwe: ["CWE-502"]
applicable_languages: ["ruby"]
applicable_frameworks: ["rails", "sinatra"]
applicable_repos: ["all"]
provenance: "generic"
---

# Unsafe deserialization in Ruby

## What This Checks

Deserializers that instantiate arbitrary objects from bytes an attacker can
influence (request body, upload, cookie/session, cache, queue payload):

- `Marshal.load` / `Marshal.restore`
- `YAML.load(x)` / `YAML.unsafe_load(x)` - on Psych < 4 (Rails ≤ 6) `YAML.load`
  is unsafe; `Psych.load` likewise.
- `Oj.load(x)` in default or `:object` mode (only `mode: :strict`/`:compat` is safe)
- `JSON.load(x)` (creates objects via `create_additions`) - not `JSON.parse`
- Cookie/session stores using `Marshal` when `secret_key_base` may be known.

## Detection Pattern

```bash
grep -rnE 'Marshal\.(load|restore)|YAML\.(load|unsafe_load)|Psych\.(load|unsafe_load)' --include='*.rb' app lib config
grep -rnE 'Oj\.load\(|JSON\.load\(' --include='*.rb' app lib
```

## Heuristics
- Trace the argument: bundled config read from a fixed path at boot is usually
  safe; request/upload/cookie/cache-derived bytes are the finding.
- `YAML.safe_load(x)` and `YAML.load` on Psych ≥ 4 default to safe - check the
  Ruby/Psych version in `Gemfile.lock`.
- `Oj.load(x, mode: :strict)` and `JSON.parse` are safe.

## False Positive Guidance
- Trusted, first-party, non-user-writable input (a config the app ships).
- Explicit safe loader / strict mode / `permitted_classes:` allowlist in use.

## Remediation Template
Never `Marshal.load` untrusted bytes - use JSON with `JSON.parse`. For YAML use
`YAML.safe_load(x, permitted_classes: [...])`. For Oj use `mode: :strict`. Rotate
`secret_key_base` if a Marshal-backed cookie store may have leaked it.

## References
- CWE-502: Deserialization of Untrusted Data
- CVE-2013-0156 / CVE-2022-32224 (Rails YAML); Brakeman `UnsafeReflection`/`Deserialize`
