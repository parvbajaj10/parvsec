---
name: js-unsafe-dynamic-code-execution
description: >-
  Detects dynamic code execution reachable from input: eval, new Function, the
  vm/vm2 modules, string-valued setTimeout/setInterval, dynamic require/import
  of a computed path, and build-time transforms such as Babel or a JSX
  compiler applied to user-supplied source. vm is an isolation boundary only
  for accidents, never for hostile code.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "typescript-react-reviewer"
cwe: ["CWE-94","CWE-95"]
applicable_languages: ["javascript","typescript"]
applicable_frameworks: ["node","express","hono","react","next","babel"]
applicable_repos: ["all"]
---

# Unsafe dynamic code execution in JavaScript

## What This Checks

- `eval(...)`, `new Function(...)`, `Function(...)` with a non-literal argument
- `setTimeout("...")` / `setInterval("...")` with a string body
- `vm.runInNewContext`, `vm.runInThisContext`, `vm2` (unmaintained, with known
  sandbox escapes)
- `require(variable)` / dynamic `import(variable)` with a computed specifier
- `child_process.exec`/`execSync` with an interpolated command
- **transform pipelines**: `@babel/core` `transform`, `esbuild`, `swc`, or a JSX
  compiler invoked on source the user supplied. Compiling untrusted source is
  not itself execution, but plugins, macros and the surrounding runtime usually
  make it equivalent.
- template engines with code-capable syntax on user templates (`ejs`, `pug`,
  `handlebars` with helpers, `lodash.template`)

## Detection Pattern

```bash
grep -rnE '\beval\(|new Function\(|Function\(["\x27]' --include='*.[jt]s' .
grep -rnE "set(Timeout|Interval)\(\s*[\"\x27]" --include='*.[jt]s' .
grep -rnE "require\([^'")]|vm2?\.|runInNewContext|runInThisContext" --include='*.[jt]s' .
grep -rnE '@babel/core|transformSync|esbuild\.|lodash\.template|ejs\.render' --include='*.[jt]s' .
```

## Heuristics

- **`vm` is not a security boundary.** Node's own docs say so. `vm2` is
  archived with published escapes. Real isolation needs a separate process with
  dropped privileges, a container, or a WASM/V8 isolate - verify which one is
  actually in use before crediting a sandbox.
- On a platform that deliberately runs user code, the finding is never "user
  code executes" - it is the **blast radius**: same process as the control
  plane? shared credentials or instance metadata reachable? shared filesystem?
  network egress? another tenant's data? Enumerate what the executed code can
  reach and rate that.
- Compiling user JSX in-process gives the compiler's plugin resolution and the
  host's module graph to the attacker; check whether the transform runs in the
  request process.
- `require(userInput)` reaches any file on disk, including uploaded ones, and
  executes it.
- An allowlist of module names is a real control; an allowlist checked before a
  string is further concatenated is not.

## False Positive Guidance

- `eval` on a literal, or on a value from a trusted build-time constant, is not
  a finding.
- JSON parsing via `JSON.parse` is safe; only `eval`-based parsing is not.
- Compilation of first-party source at build time, with no request path, is out
  of scope.
- If execution genuinely happens in an isolated process/container with no
  credentials, no egress, and no shared mounts, this is contained - cite the
  isolation and rate on what remains reachable.

## Remediation Template

Remove dynamic execution where possible: parse data as data, dispatch through a
lookup table rather than a computed `require`. Where running user code is the
product, run it out-of-process in a container with no credentials, no instance
metadata access, no egress by default, a read-only root, memory/CPU limits, and
a separate origin for anything served back. Keep the compiler out of the
request process.

## References

- CWE-94: Improper Control of Generation of Code
- Node.js `vm` documentation: "not a security mechanism"
- vm2 archival notice and sandbox-escape advisories
