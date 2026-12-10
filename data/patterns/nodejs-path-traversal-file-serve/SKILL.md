---
name: nodejs-path-traversal-file-serve
description: >-
  Detects Node file reads, static serving, and archive extraction where the
  path derives from input: path.join/resolve with a request value,
  res.sendFile, express.static with a user-built root, and zip/tar extraction
  without per-entry validation. On a platform that serves user-uploaded files
  this is the primary cross-tenant read and overwrite path.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "typescript-react-reviewer"
cwe: ["CWE-22","CWE-23"]
applicable_languages: ["javascript","typescript"]
applicable_frameworks: ["express","hono","fastify","koa","next"]
applicable_repos: ["all"]
---

# Path traversal in Node file serving and extraction

## What This Checks

- `fs.readFile`/`createReadStream`/`fs.writeFile` on a path built from input
- `res.sendFile(...)`, `ctx.file(...)`, `reply.sendFile(...)`
- `express.static(userDerivedRoot)` or a static mount whose root is computed
- `path.join(base, userInput)` / `path.resolve(base, userInput)`
- archive extraction: `unzipper`, `tar`, `adm-zip`, `yauzl` without validating
  each entry name (Zip-Slip), and symlink entries
- upload handlers taking the client-supplied `filename` as the storage key

## Detection Pattern

```bash
grep -rnE 'path\.(join|resolve)\(' --include='*.[jt]s' . | grep -vE 'test|spec'
grep -rnE 'sendFile|createReadStream|readFileSync?\(|writeFileSync?\(' --include='*.[jt]s' .
grep -rnE 'unzipper|adm-zip|yauzl|tar\.(x|extract)' --include='*.[jt]s' .
grep -rnE 'multer|busboy|formidable|parseBody' --include='*.[jt]s' .
```

## Heuristics

- `path.join("/safe", "../../etc/passwd")` normalises **out** of the base;
  `path.resolve` with an absolute second argument discards the base entirely.
  Neither is contained by construction.
- Validate after normalisation, not before: compute
  `const p = path.resolve(base, input)` then require
  `p.startsWith(base + path.sep)`. A `startsWith` check on the *raw* input is
  bypassable via encoding, and on the resolved path without the trailing
  separator lets `/safe-evil` pass as `/safe`.
- URL-decoding happens before your handler sees the value, and some routers
  decode twice - test `%252e%252e`.
- **Write** traversal is usually worse than read: landing a file in a served
  directory, a template dir, or over another tenant's asset converts traversal
  into stored XSS or takeover.
- Symlinks inside an uploaded archive read arbitrary host files on extraction
  even when every entry *name* looks safe.
- On multi-tenant storage, the containment root must include the tenant
  identifier, and that identifier must come from the session - never from the
  request body.

## False Positive Guidance

- Paths built only from server constants or a strict enum are safe.
- A UUID/content-hash storage key with a database mapping (client filename kept
  only as display metadata) is the correct design, not a finding.
- If a verified resolved-path containment check exists, cite it and move on.
- Object-storage keys are not filesystem paths, but `../` can still escape a
  key prefix in some SDK/bucket-policy combinations - check rather than assume.

## Remediation Template

Store uploads under a generated key and keep the client filename as metadata
only. Where a path must be derived, resolve then assert containment including
the trailing separator. For archives, iterate entries and reject absolute
paths, any `..` segment, and symlinks before writing. Serve user content from a
separate origin so a traversal cannot reach application code.

## References

- CWE-22: Path Traversal
- Snyk: Zip-Slip vulnerability
- Node.js `path` documentation on `resolve` and absolute arguments
