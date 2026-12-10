---
name: oauth-flow-abuse
description: >-
  OAuth 2.0 / OIDC authorization-code and implicit flow abuse: redirect_uri
  validation bypass (prefix/substring/subdomain/open-redirect chaining that
  exfiltrates the code), missing or replayable state (login CSRF / code
  injection), missing PKCE on a public client, implicit flow leaking tokens in
  the URL fragment, authorization-code reuse, and scope escalation. The tokens
  and codes are the crown jewels; the flow's parameter validation is the gate.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "blackbox-web-reviewer"
also_lanes: ["typescript-react-reviewer", "python-reviewer", "java-kotlin-reviewer"]
language_agnostic: true
cwe: ["CWE-287", "CWE-1275"]
applicable_languages: ["*"]
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# OAuth / OIDC flow abuse

## What This Checks

An OAuth 2.0 / OIDC flow whose parameter handling lets an attacker steal an
authorization code or token, or ride a victim's session. Sub-classes:

1. **redirect_uri validation bypass.** The authorization server matches
   `redirect_uri` by prefix, substring, or registered-domain rather than exact
   string, so `https://app.example.com.attacker.com`, `.../legit/../attacker`,
   `https://app.example.com@attacker.com`, an open redirect ON the app, or a
   loosely-registered wildcard sends the `code`/token to the attacker.
2. **Missing / replayable `state`.** No `state`, a predictable/static one, or one
   the callback never checks - login CSRF (attacker forces victim to log in as the
   attacker) and code injection (attacker's code planted in victim's session).
3. **Missing PKCE.** A public client (SPA, mobile) runs the code flow without
   `code_challenge`/`code_verifier`, so an intercepted code is directly redeemable.
4. **Implicit flow.** `response_type=token` returns the access token in the URL
   fragment (history, Referer, logs) with no client secret and no PKCE.
5. **Authorization-code reuse.** The token endpoint issues tokens more than once
   for the same `code` (RFC says single-use + revoke the tokens on reuse).
6. **Scope escalation.** The client requests or is granted scopes beyond what the
   user consented to, or the token endpoint does not bind the granted scope to the
   code.

## How To Test

```
# redirect_uri: walk the exact-match boundary on the /authorize endpoint
curl -sSi "https://idp/authorize?client_id=$CID&response_type=code&scope=openid&\
redirect_uri=https://app.example.com.attacker.com/cb&state=x" | grep -i location
#   Try: registered@attacker.com, /cb/../../evil, %2e%2e, extra path/query,
#   http vs https, a trailing slash, an app-hosted open redirect as the target.
# state: complete a flow, drop or reuse state on the callback; does it still log in?
# PKCE: start a code flow WITHOUT code_challenge; if /authorize accepts it and the
#   token endpoint redeems the code with no verifier, PKCE is not enforced.
# code reuse: redeem one code at /token twice; second success = reuse allowed.
# implicit: response_type=token -> token in #fragment = implicit enabled.
```

## The differential that proves it

```
redirect_uri: only the exact registered URI should 302 with a code; any variant
              that also returns a code to an attacker-controlled host is the bug.
state:        a callback accepted with a wrong/absent state that still authenticates
              the victim = CSRF/code-injection.
PKCE:         a code redeemable with no code_verifier on a public client = missing PKCE.
code reuse:   two 200s from /token for one code = reuse (should be 400 + revoke).
```
A real finding needs the code/token to actually reach the attacker OR the flow to
complete under attacker control. Use your own test accounts only.

## Detection Pattern

```bash
# code review: find the OAuth client/server config and the callback handler
grep -rniE 'redirect_uri|redirectUri|response_type|code_challenge|pkce|code_verifier|state' \
  --include='*.js' --include='*.ts' --include='*.py' --include='*.java' --include='*.kt' \
  --include='*.rb' --include='*.go' --include='*.json' --include='*.yaml' .
# loose redirect matching (prefix/startsWith/contains instead of ==)
grep -rniE 'startsWith|startswith|indexOf|contains|includes|regex.*redirect|host ?==' \
  --include='*.js' --include='*.ts' --include='*.py' --include='*.java' --include='*.kt' .
# callback that reads code but never validates state, or implicit flow
grep -rniE 'response_type=token|grant_type=implicit|callback|\?code=|access_token=' .
```

## Heuristics

- redirect_uri MUST be an EXACT string match against a pre-registered value. Any
  `startsWith` / `endsWith` / `contains` / domain-suffix / wildcard is the finding;
  chain it with any open redirect on the legit app to reach an arbitrary host.
- `state` is the CSRF token of OAuth. Missing, static, or unchecked-on-callback all
  fail the same way. A `nonce` (OIDC) protects the id_token, not the callback CSRF -
  they are not interchangeable.
- Public clients (browser SPA, mobile app - no confidential secret) REQUIRE PKCE.
  Confidential server clients with a secret are lower risk but still want PKCE.
- Implicit flow (`response_type=token`) is deprecated; treat token-in-fragment as a
  finding on its own (leaks via Referer/history), and higher if combined with a
  loose redirect_uri.
- Severity is driven by what the stolen code/token grants: full account takeover on
  a first-party app is critical; a low-scope read token is lower.

## False Positive Guidance

- redirect_uri is compared with strict equality to an exact allowlist entry (no
  wildcard, no normalization gap) - not bypassable.
- `state` is random per-request and verified on the callback before establishing
  the session - CSRF-safe.
- PKCE `S256` is enforced for public clients and the token endpoint rejects a
  missing/incorrect verifier - not the missing-PKCE finding.
- The `code` is single-use and reuse both fails AND revokes the issued tokens - not
  code reuse.
- A confidential client using the code flow with a server-side secret and exact
  redirect match is the correct pattern, not a finding.

## Remediation Template

Match `redirect_uri` by exact string against pre-registered values; forbid
wildcards and post-match normalization. Require and verify a cryptographically
random `state` on every callback. Enforce PKCE (`S256`) for all clients, mandatory
for public ones. Disable implicit flow; use authorization code + PKCE. Make
authorization codes single-use, short-lived, and revoke issued tokens on reuse.
Bind granted scope to the code and re-check consent server-side.

## References

- CWE-287: Improper Authentication; CWE-1275: Sensitive Cookie with Improper SameSite (login-CSRF context)
- RFC 6749 (OAuth 2.0), RFC 7636 (PKCE), OAuth 2.0 Security BCP (RFC 9700)
- PortSwigger OAuth 2.0 vulnerabilities; OWASP WSTG-ATHN / OAuth
