---
name: missing-csrf-protection-on-state-change
description: >-
  State-changing endpoints (password/email change, money movement, role change,
  settings, delete) reachable with no anti-CSRF defense - no synchronizer token,
  no double-submit cookie, no SameSite=Lax/Strict on the session cookie, and no
  custom-header/CORS gate. A cross-site form or fetch then performs the action as
  the victim. Language-agnostic; found by reading the route + its framework's CSRF
  posture.
version: "1.0.0"
status: "active"
cwe: ["CWE-352"]
reviewer_lane: "api-authz-reviewer"
applicable_languages: ["*"]
language_agnostic: true
applicable_frameworks: ["*"]
applicable_repos: ["all"]
provenance: "generic"
---

# Missing CSRF protection on a state-changing endpoint

## What This Checks

A route that mutates server state and that a browser will send with the victim's
ambient session cookie, with NONE of the standard CSRF defenses:

- no per-request **synchronizer token** validated server-side;
- no **double-submit cookie** / custom header the JS client must set (which a
  cross-site request cannot forge under CORS);
- the session cookie lacks **`SameSite=Lax`/`Strict`**;
- the framework's built-in CSRF protection is **disabled or bypassed** for the route.

State-changing over `GET` is the worst case (a plain `<img>`/link fires it).

## Framework-specific tells (disabled/absent protection)
- **Rails**: `protect_from_forgery` removed / `with: :null_session`, or
  `skip_before_action :verify_authenticity_token` on a mutating action.
- **Django**: `@csrf_exempt`, or `CsrfViewMiddleware` removed.
- **ASP.NET**: no `[ValidateAntiForgeryToken]` / global `AutoValidateAntiforgeryToken`
  on a POST; `[IgnoreAntiforgeryToken]`.
- **Spring**: `http.csrf().disable()`.
- **Express/Node**: no `csurf`/equivalent on state-changing routes; cookie session
  without `sameSite`.
- **PHP / bespoke**: a form POST/GET that mutates state with no hidden token check,
  no `hash_equals` token compare, and a session cookie set without `SameSite`.
- **Laravel/Symfony**: `VerifyCsrfToken` `$except` covering a sensitive route.

## Detection Pattern
```bash
grep -rniE 'skip_before_action.*verify_authenticity|protect_from_forgery.*null_session|csrf_exempt|IgnoreAntiforgery|csrf\(\)\.disable|VerifyCsrfToken' .
# find state-changing handlers, then check each for a token/SameSite/header gate:
grep -rniE 'password|email|role|transfer|withdraw|payout|delete|update.*(user|account|settings)' --include='*.rb' --include='*.py' --include='*.cs' --include='*.php' --include='*.java' --include='*.js' --include='*.ts'
```

## Heuristics
- Only flag endpoints that (a) change state and (b) authenticate via an **ambient
  cookie**. A Bearer/Authorization-header API (token not auto-sent by the browser)
  is not CSRF-able - not a finding.
- `SameSite=Lax` mitigates most CSRF for non-GET; `SameSite=Strict` more so. If the
  session cookie has it, downgrade unless the action is a top-level-navigation GET.
- A JSON-only endpoint that rejects non-JSON `Content-Type` and requires a custom
  header has an implicit CSRF gate (simple cross-site requests can't set it).

## False Positive Guidance
- Framework CSRF is on and the route is not exempted → not a finding.
- Auth is a non-cookie Bearer token → not CSRF.
- Session cookie is `SameSite=Strict` and the action isn't a GET → low/none.
- The action is not state-changing (read-only) → not CSRF.

## Remediation Template
Enforce the framework's CSRF protection on every state-changing route (do not
exempt); set the session cookie `SameSite=Lax` (or `Strict`); for APIs, require a
custom header + strict `Content-Type` and rely on CORS; never mutate state on `GET`.

## References
- CWE-352: Cross-Site Request Forgery; OWASP CSRF Prevention Cheat Sheet
