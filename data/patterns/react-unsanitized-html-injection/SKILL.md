---
name: react-unsanitized-html-injection
description: >-
  Detects HTML injected into the DOM without sanitisation in front-end code:
  dangerouslySetInnerHTML, v-html, innerHTML/outerHTML, insertAdjacentHTML,
  document.write, and Angular bypassSecurityTrustHtml. React escapes text by
  default, so every one of these is a deliberate opt-out of that protection.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "typescript-react-reviewer"
cwe: ["CWE-79","CWE-80"]
applicable_languages: ["javascript","typescript","jsx","tsx"]
applicable_frameworks: ["react","vue","angular","svelte","next"]
applicable_repos: ["all"]
---

# Unsanitized HTML injection in front-end code

## What This Checks

The specific escape hatches that bypass a framework's default escaping:

- React: `dangerouslySetInnerHTML={{__html: x}}`
- Vue: `v-html="x"`
- Angular: `bypassSecurityTrustHtml`, `bypassSecurityTrustScript`, `[innerHTML]`
- Svelte: `{@html x}`
- Vanilla: `.innerHTML =`, `.outerHTML =`, `insertAdjacentHTML`, `document.write`
- `$(el).html(x)` in jQuery-era code

## Detection Pattern

```bash
grep -rnE 'dangerouslySetInnerHTML|v-html|\{@html|bypassSecurityTrust' --include='*.[jt]s' --include='*.[jt]sx' --include='*.vue' --include='*.svelte' .
grep -rnE '\.(inner|outer)HTML\s*=|insertAdjacentHTML|document\.write\(' --include='*.[jt]s' --include='*.[jt]sx' .
```

Then trace the value backwards. Sources that matter: `location.*`,
`URLSearchParams`, `document.referrer`, `postMessage` data, `localStorage`,
a `fetch` response, route params, and anything rendered from a database field
another user can write.

## Heuristics

- **A sanitiser must run on the value that reaches the sink.** Check the order:
  `DOMPurify.sanitize(x)` assigned to a variable that is then concatenated with
  more untrusted input is not sanitised.
- `DOMPurify` with `ALLOWED_ATTR` including `href`/`src`, or with
  `ADD_TAGS: ['style']`, re-opens injection. Read the config, not just the call.
- Markdown renderers are a common indirect sink: `marked`/`markdown-it` with
  `html: true` or without `sanitize` feeds straight into `innerHTML`.
- Stored XSS on a platform where users publish content to each other is more
  severe than reflected, because it fires in a victim's authenticated session.
- On a platform that intentionally hosts user-authored HTML/JS, XSS *within* an
  app is by design - the finding is whether it escapes into the **parent**
  origin, the control plane, or another tenant's app. Check the origin/sandbox
  boundary before rating.

## False Positive Guidance

- A literal string constant, or content built entirely from server-side
  constants, is safe.
- Values passed through a real sanitiser with a restrictive config, verified at
  the sink, are safe - cite the config.
- Framework-escaped interpolation (`{x}` in JSX, `{{x}}` in Vue) is NOT this
  pattern; it escapes by default.
- Content rendered inside a sandboxed iframe with a distinct origin and no
  `allow-same-origin` is contained; note it as a compensating control.

## Remediation Template

Prefer rendering as text. Where HTML is genuinely required, sanitise with
DOMPurify at the sink with a restrictive allowlist, and add a CSP that does not
include `unsafe-inline`. For user-published content, isolate it in a sandboxed
iframe on a separate origin so a compromise cannot reach the control plane.

## References

- CWE-79: Cross-site Scripting
- React docs: `dangerouslySetInnerHTML`
- OWASP DOM-based XSS Prevention Cheat Sheet
