---
name: python-path-traversal-file-access
description: >-
  Detects Python file reads, writes, sends or archive extractions whose path
  derives from user input, including os.path.join with an absolute or dot-
  segment component, send_file/FileResponse, and tarfile/zipfile extraction
  without member validation.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "python-reviewer"
cwe: ["CWE-22","CWE-23"]
applicable_languages: ["python"]
applicable_frameworks: ["flask","fastapi","django","starlette"]
applicable_repos: ["all"]
---

# Path traversal in Python file access

## What This Checks

- `open()`, `Path(...)`, `shutil.copy`, `os.remove` on a user-influenced path
- `send_file` / `send_from_directory` / `FileResponse` / `StreamingResponse`
- `os.path.join(base, user_input)` - an **absolute** second argument discards
  `base` entirely, and `..` segments escape it
- `tarfile.extractall` / `zipfile.extractall` without validating members
  (Zip-Slip), and symlink members in archives
- Template or static file lookup by user-supplied name

## Detection Pattern

```bash
grep -rnE 'open\(|send_file|send_from_directory|FileResponse|StreamingResponse' --include='*.py' .
grep -rnE 'os\.path\.join\(|Path\(.*\)\s*/' --include='*.py' .
grep -rnE 'extractall\(' --include='*.py' .
```

## Heuristics

- `os.path.join("/safe", "/etc/passwd")` returns `/etc/passwd`. An absolute
  component is as dangerous as `../` and is missed by dot-segment filters.
- Validate **after** resolution, not before: compare
  `Path(base, user).resolve()` against `Path(base).resolve()` using
  `is_relative_to`. Checks on the raw string are bypassable via encoding,
  Unicode normalisation, and symlinks.
- A single `..` strip is not idempotent - `....//` and double-encoded forms
  survive one pass.
- Upload paths matter as much as read paths: a write traversal that lands a file
  in a template or static directory can become code execution.
- Archive extraction needs per-member checks; `extractall` trusts the archive.

## False Positive Guidance

- Paths built entirely from server-side constants or a strict enum are safe.
- A filename passed through a UUID-mapping table (user never supplies the real
  path) is safe - cite the mapping.
- If a resolved-path containment check is present and correct, this is not a
  finding.

## Remediation Template

Map user input to an identifier, not a path: store an id → real path mapping and
look it up. Where a path must be constructed, resolve it and assert containment
with `is_relative_to` before opening. For archives, iterate members and reject
absolute paths, `..` segments, and symlinks before extracting.

## References

- CWE-22: Path Traversal; CWE-23: Relative Path Traversal
- Python `tarfile` extraction security warning (Zip-Slip)
