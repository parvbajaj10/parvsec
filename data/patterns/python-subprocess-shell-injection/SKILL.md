---
name: python-subprocess-shell-injection
description: >-
  Detects OS command construction from untrusted input in Python: subprocess
  with shell=True, os.system, os.popen, or a command list built by string
  interpolation. Reaching a shell metacharacter turns a feature into arbitrary
  command execution.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "python-reviewer"
cwe: ["CWE-78","CWE-77"]
applicable_languages: ["python"]
applicable_frameworks: ["flask","fastapi","django","starlette","click","typer"]
applicable_repos: ["all"]
---

# Shell / command injection in Python

## What This Checks

- `subprocess.run|call|check_output|check_call|Popen(..., shell=True)`
- `os.system`, `os.popen`, `os.spawn*`, `commands.getoutput`
- `subprocess` with a **string** command rather than an argument list
- Argument lists whose elements are f-strings or `%`/`.format()` built from input
- `shlex.quote` used on only *some* interpolated values

## Detection Pattern

```bash
grep -rnE 'shell\s*=\s*True' --include='*.py' .
grep -rnE '\bos\.(system|popen|spawn)' --include='*.py' .
grep -rnE 'subprocess\.(run|call|check_output|check_call|Popen)\(\s*f["\']' --include='*.py' .
```

Trace each interpolated value to a source. High-yield features: file
conversion, image/PDF rendering, archive extraction, DNS/ping tools, git
operations, backup/restore, and "export" endpoints.

## Heuristics

- `shell=True` with **any** non-literal component is the finding; do not require
  a proven metacharacter payload to report it.
- A filename is attacker-controlled input. `;`, `|`, `&&`, `$()`, backticks and
  newlines all survive naive validation.
- An allowlist check that runs *before* string building but not on the final
  command is not a control - verify what actually reaches the sink.
- Look for the second-order case: the value is written to a config file or DB
  now and interpolated into a shell command elsewhere.

## False Positive Guidance

- Fully literal commands with no interpolation are safe.
- `shell=False` with a list where every element is a literal or a validated
  enum member is safe.
- A value constrained to an integer or a strict enum before reaching the sink
  is Low at most - but confirm the constraint is server-side.

## Remediation Template

Drop `shell=True` and pass an argument list. Where a shell is genuinely
required, validate against an allowlist of exact values rather than escaping,
and prefer a library call over shelling out at all (`shutil`, `zipfile`,
`Pillow`, a git binding). If interpolation is unavoidable, `shlex.quote` every
interpolated element without exception.

## References

- CWE-78: OS Command Injection
- Python `subprocess` security considerations
