---
name: js-regex-and-parser-dos
description: >-
  Detects denial of service reachable from a single request in Node's single-
  threaded model: catastrophic regex backtracking on user input, a regex built
  from user input, unbounded body or upload size, and synchronous CPU-heavy
  work on the event loop. One request can stall every concurrent user.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "typescript-react-reviewer"
cwe: ["CWE-1333","CWE-400"]
applicable_languages: ["javascript","typescript"]
applicable_frameworks: ["express","hono","fastify","next","node"]
applicable_repos: ["all"]
---

# Regex and parser denial of service in Node

## What This Checks

- regex with nested quantifiers or overlapping alternation applied to user
  input: `(a+)+`, `(\s*,)*`, `(.*a){10}`, `(\w+\s?)*$`
- `new RegExp(userInput)` - the attacker supplies the pattern itself
- validation regexes on unbounded-length input (email, URL, semver)
- body/upload with no size limit (`express.json()` default is 100kb, but a raw
  stream handler often has none)
- synchronous heavy work in a handler: `JSON.parse` of an unbounded body,
  `zlib.*Sync`, `crypto.pbkdf2Sync`, image or archive processing inline
- unbounded recursion or `while` over an attacker-sized collection

## Detection Pattern

```bash
grep -rnE 'new RegExp\(' --include='*.[jt]s' . | grep -vE 'test|spec'
grep -rnE '\([^)]*[+*]\)[+*]|\)\{[0-9]+,\}' --include='*.[jt]s' .
grep -rnE 'express\.json\(|bodyParser|limit\s*:' --include='*.[jt]s' .
grep -rnE '[A-Za-z]+Sync\(' --include='*.[jt]s' . | grep -vE 'readFileSync|existsSync|test|spec'
```

## Heuristics

- Node is single-threaded: unlike a thread-per-request server, one stalled
  handler blocks **all** concurrent requests, so severity is higher than the
  same bug elsewhere. Say this explicitly when rating.
- Look for the input-length bound. A catastrophic regex on a field capped at 32
  characters is not exploitable; the same regex on an unbounded body is.
- Two guards matter and are often both missing: a body-size limit *and* a
  per-field length check before the regex.
- `new RegExp(userInput)` is worse than a bad static regex - it is
  attacker-chosen and also leaks into ReDoS-as-a-service on any endpoint that
  stores and later applies the pattern.
- Check middleware order: a size limit registered after the parsing route does
  not protect it.
- A request timeout limits damage per request but not aggregate CPU exhaustion.

## False Positive Guidance

- Linear-time regexes (no nested quantifier, no ambiguous alternation) are safe
  regardless of input size.
- Build-time or CLI-only regexes with no request path are out of scope.
- Input already bounded to a short fixed length before the regex is Low.
- Node 20+ and modern V8 have not adopted a linear-time engine, so do not
  dismiss on runtime version; RE2-backed libraries are a real mitigation if
  actually used.

## Remediation Template

Bound input length before validating, and set explicit body and upload size
limits at the outermost middleware. Replace ambiguous patterns with anchored,
non-backtracking equivalents, or use a linear-time engine (`re2`). Never build a
regex from user input. Move CPU-heavy work off the event loop into a worker
thread or queue, and set request timeouts.

## References

- CWE-1333: Inefficient Regular Expression Complexity
- OWASP: Regular Expression Denial of Service (ReDoS)
- Node.js guide: "Don't block the event loop"
