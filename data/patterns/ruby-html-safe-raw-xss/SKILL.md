---
name: ruby-html-safe-raw-xss
description: >-
  XSS in Rails from opting out of ERB auto-escaping - raw, html_safe, <%== %>,
  over-broad sanitize allowlists, and render inline/text on user input - letting
  attacker HTML/JS reach the page unescaped.
version: "1.0.0"
status: "active"
reviewer_lane: "ruby-reviewer"
cwe: ["CWE-79"]
applicable_languages: ["ruby"]
applicable_frameworks: ["rails"]
applicable_repos: ["all"]
provenance: "generic"
---

# XSS via raw / html_safe in Rails

## What This Checks

Rails escapes `<%= %>` by default; XSS comes from bypassing it:

- `raw(user_value)`, `user_value.html_safe`, `<%== user_value %>`
- `sanitize(user_value, tags: [...], attributes: [...])` with an over-broad
  allowlist (permitting `script`, `style`, `iframe`, event handlers, or `href`
  without scheme filtering)
- `content_tag(:div, user_value, {}, false)` (escaping disabled)
- `render inline: params[...]` / `render html: raw(...)` / `render text:`
- `link_to name, user_url` where `user_url` may be `javascript:`
- Concatenations marked `.html_safe` that splice in user input

## Detection Pattern

```bash
grep -rnE '\braw\(|\.html_safe\b|<%==' --include='*.erb' --include='*.rb' app
grep -rnE 'render\s+(inline|html|text):' --include='*.rb' app
grep -rnE 'content_tag\([^)]*,\s*false\s*\)' --include='*.rb' app
```

## Heuristics
- Trace whether the `raw`/`html_safe` value derives from `params`, a DB field
  originally set by a user, or a model attribute - vs a hardcoded/i18n string.
- `sanitize` with the default Rails allowlist is generally safe; a custom
  `tags:`/`attributes:` that adds risky tags/attrs is the finding.
- `render inline:` on user input is template injection (RCE), not just XSS -
  escalate.

## False Positive Guidance
- `raw`/`html_safe` on a constant, i18n key, or already-sanitised value is safe.
- Markdown/HTML that passes through a strict sanitiser before `html_safe`.

## Remediation Template
Prefer default `<%= %>` escaping. If HTML is required, `sanitize` with a tight
allowlist (no `script`/`style`/event attrs; scheme-filter `href`/`src`). Never
`render inline:`/`render` a user-supplied template. Validate `link_to` URLs
against `http(s)`.

## References
- CWE-79: Cross-site Scripting
- Rails Security Guide - XSS; Brakeman `CrossSiteScripting`
