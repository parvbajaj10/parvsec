---
name: ruby-dynamic-render-constantize
description: >-
  Remote code / template injection and unsafe reflection in Rails from
  user-driven dynamic dispatch - render inline/file/template on params,
  constantize/safe_constantize on params, send/public_send with a param method
  name, and Object.const_get - any of which turn a request value into code or a
  class the attacker chose.
version: "1.0.0"
status: "active"
reviewer_lane: "ruby-reviewer"
cwe: ["CWE-94", "CWE-470", "CWE-1336"]
applicable_languages: ["ruby"]
applicable_frameworks: ["rails"]
applicable_repos: ["all"]
provenance: "generic"
---

# Dynamic render / constantize / send - RCE and unsafe reflection

## What This Checks

Request values that choose *what code runs* or *what class is instantiated*:

- `render inline: params[...]` / `render template: params[...]` /
  `render file: params[...]` / `render params[:view]` - the ERB/template is
  attacker-chosen → template injection → RCE.
- `params[:x].constantize` / `params[:x].safe_constantize` (then `.new`/`.find`)
  - attacker picks the class; gadget classes lead to RCE or data access.
- `Object.const_get(params[:x])`, `x.classify.constantize`.
- `send(params[:m])` / `public_send(params[:m])` / `__send__(params[:m])` -
  attacker picks the method (call arbitrary internal methods).
- `eval` / `instance_eval` / `class_eval` / `binding.eval` on request data.

## Detection Pattern

```bash
grep -rnE 'render\s+(inline|template|file):' --include='*.rb' app
grep -rnE '\.(safe_constantize|constantize)\b|const_get\(' --include='*.rb' app lib
grep -rnE '\b(public_send|send|__send__)\(\s*params' --include='*.rb' app
grep -rnE '\b(eval|instance_eval|class_eval)\b' --include='*.rb' app lib
```

## Heuristics
- Trace whether the class/method/template name derives from `params`, a header,
  or a DB value originally set by a user. A value from a fixed allowlist/case is safe.
- `constantize` then `.find`/`.where` is object-injection into ActiveRecord (pick
  any model); `constantize` then `.new`/`.call` widens to gadget RCE.
- `send` with a param method name can reach private/internal methods - even
  without args it is unsafe reflection.

## False Positive Guidance
- Dispatch/render name resolved through an explicit allowlist hash or `case`.
- `constantize` on a value constrained to a known set (e.g. an enum column with
  DB-level validation) - cite the constraint.
- `render` of a fixed template path with only locals interpolated.

## Remediation Template
Never render or constantize raw user input. Map the input through an explicit
allowlist (`{"pdf" => PdfReport}.fetch(params[:type])`), dispatch through a
`case`/allowlist of permitted methods, and render only fixed template paths.
Replace `eval` with a parser/allowlist.

## References
- CWE-94: Code Injection; CWE-470: Unsafe Reflection; CWE-1336: Template Injection
- Brakeman `Remote Code Execution` / `Dangerous Send` / `Render`
