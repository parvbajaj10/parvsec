---
name: js-cors-and-postmessage-trust
description: >-
  Detects cross-origin trust failures in JS: a reflected Origin header
  returned with Access-Control-Allow-Credentials, a wildcard or null origin
  accepted, an origin allowlist matched by substring, and window.postMessage
  handlers that never check event.origin.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "typescript-react-reviewer"
cwe: ["CWE-346","CWE-942"]
applicable_languages: ["javascript","typescript"]
applicable_frameworks: ["express","hono","fastify","next","react"]
applicable_repos: ["all"]
---

# CORS and postMessage origin trust

## What This Checks

### CORS
- `Access-Control-Allow-Origin` set from `req.headers.origin` while
  `Access-Control-Allow-Credentials: true`
- `origin: true` / `origin: '*'` in a cors middleware config on a
  credentialed API
- `Origin: null` accepted (sandboxed iframes and some redirects send it)
- allowlist matched with `includes`/`startsWith`/`endsWith` or a loose regex, so
  `evil-example.com` or `example.com.evil.tld` passes
- `Access-Control-Allow-Headers` echoing the request value

### postMessage
- `window.addEventListener('message', handler)` where the handler never checks
  `event.origin`
- `postMessage(data, '*')` sending sensitive data to any embedder
- trusting `event.source` identity without an origin check

## Detection Pattern

```bash
grep -rnE 'Access-Control-Allow-(Origin|Credentials)|cors\(' --include='*.[jt]s' .
grep -rnE 'headers\.origin|req\.get\(["\x27]origin' --include='*.[jt]s' .
grep -rnE "addEventListener\(\s*[\"']message|postMessage\(" --include='*.[jt]s' --include='*.[jt]sx' .
grep -rnE 'event\.origin|e\.origin' --include='*.[jt]s' --include='*.[jt]sx' .
```

The second postMessage grep is the important one: find the handlers, then check
which of them lack an origin comparison.

## Heuristics

- Reflected origin + credentials is equivalent to no same-origin policy: any
  site can read authenticated responses. Rate it on what the API returns.
- `origin: true` in the popular `cors` package **reflects** the request origin;
  it does not mean "same origin".
- Substring matching is the recurring bug. Compare against an exact allowlist of
  full origins including scheme and port.
- `event.origin` must be compared to an exact expected origin, not
  `indexOf(...) > -1`.
- On a platform hosting user-authored apps, a permissive postMessage handler in
  the parent frame is the bridge from tenant app to control plane - trace
  whether a hosted app can reach the parent's handler.
- Wildcard ACAO without credentials is much less severe; say which case you
  found.

## False Positive Guidance

- `Access-Control-Allow-Origin: *` on a genuinely public, unauthenticated,
  non-sensitive endpoint is acceptable.
- An exact-match allowlist, or a same-origin-only API with no CORS headers, is
  correct.
- A postMessage handler that ignores the payload, or only accepts values from a
  same-origin iframe it created and verified, is fine.
- Development configuration behind an environment guard that cannot hold in
  production is Low.

## Remediation Template

Maintain an exact allowlist of permitted origins and compare full strings; never
reflect the Origin header when credentials are allowed, and reject `null`. In
postMessage handlers, check `event.origin` against an exact expected value
before touching the payload, and send with a specific target origin rather than
`'*'`.

## References

- CWE-346: Origin Validation Error
- OWASP HTML5 Security Cheat Sheet (CORS, postMessage)
- MDN: `Window.postMessage` security considerations
