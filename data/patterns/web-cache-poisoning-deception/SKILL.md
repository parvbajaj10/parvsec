---
name: web-cache-poisoning-deception
description: >-
  Web cache poisoning and cache deception on a live target. Poisoning: an unkeyed
  input (a header like X-Forwarded-Host / X-Forwarded-Scheme / X-Original-URL, a
  cookie, or a query param the cache ignores) is reflected into a cached response,
  so one attacker request poisons the shared copy served to every later victim.
  Deception: path confusion (/account.php/nonexistent.css, ;.css, //, encoded
  extensions) tricks the cache into storing an authenticated, per-user page under
  a static-looking key an attacker can then fetch.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "blackbox-web-reviewer"
language_agnostic: true
cwe: ["CWE-524", "CWE-444"]
applicable_languages: ["*"]
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# Web cache poisoning + cache deception

## What This Checks

A caching layer (CDN, reverse proxy, framework cache) serves a stored response to
many users keyed on a subset of the request. Two failure modes:

1. **Cache poisoning.** An input the cache does NOT include in its key (an unkeyed
   header, cookie, or param) still changes the response - e.g. `X-Forwarded-Host`
   reflected into an absolute URL, a script `src`, an open redirect, or an XSS
   sink. One attacker request writes a malicious response into the shared cache;
   every subsequent victim on that key gets it. Also: cache-key normalization
   flaws (`?utm=` stripped from the key but used in the body) and fat-GET
   (body-influenced GET that is cached by URL alone).
2. **Cache deception.** The cache stores a response it should never cache because
   the URL LOOKS static. `GET /account?x=1` is dynamic and per-user, but
   `GET /account/foo.css`, `/account.php/x.css`, `/account;.css`, `/account%2f..%2f`
   or a double-slash makes the origin serve the account page while the cache,
   keyed on the `.css` suffix, stores it. The attacker then loads the same static
   URL and reads the victim's cached authenticated page.

## How To Test

```
# --- Poisoning ---
# 1. Find unkeyed inputs: send an odd header and look for reflection in a
#    CACHEABLE response (200 with Cache-Control public/max-age, or a CDN HIT).
curl -sS -D- -o/dev/null "https://target/page" -H 'X-Forwarded-Host: evil.example'
#    Look for evil.example reflected in Location, <base href>, a script src, a
#    canonical link, or the body. Try X-Forwarded-Scheme, X-Forwarded-Port,
#    X-Original-URL, X-Rewrite-URL, X-Host, a random ?cb= cache-buster to isolate.
# 2. Confirm it PERSISTS: repeat the same URL WITHOUT the header; if the poisoned
#    value comes back and X-Cache: HIT, the shared copy is poisoned.
# Always poison with a unique cache-buster param so real users are not affected.
#
# --- Deception ---
curl -sS -D- "https://target/account/nonexistent.css" -b "$VICTIM_COOKIE"   # served the account page?
curl -sS -D- "https://target/account/nonexistent.css"                        # now fetch with NO cookie
#    If the second (unauthenticated) request returns the victim's account data
#    from cache (X-Cache: HIT), deception is confirmed. Try .css .js .png ico
#    .php/x.css  ;.css  //  %2e%2e  and encoded separators.
```

## The differential that proves it

```
poisoning:   attacker req w/ unkeyed header -> value stored -> victim's clean req -> value served (HIT)
deception:   authed req to /x/foo.css -> per-user body cached -> anon req to /x/foo.css -> that body served
```
A real finding needs the malicious/authenticated response to actually be SERVED
FROM CACHE to a different request. A one-off reflection with `X-Cache: MISS` and
`Cache-Control: no-store` is not poisoning.

## Detection Pattern

```bash
# In config / code review, find caching rules keyed loosely and headers trusted
grep -rniE 'Cache-Control|s-maxage|X-Cache|Vary:|proxy_cache|cdn|surrogate-key' \
  --include='*.conf' --include='*.yaml' --include='*.yml' --include='*.tf' .
# unkeyed inputs reflected into responses
grep -rniE 'X-Forwarded-Host|X-Forwarded-Scheme|X-Original-URL|X-Rewrite-URL|Host header|req\.headers\[' .
# cache rules that key on file extension / static path (deception risk)
grep -rniE '\\.(css|js|png|jpg|ico|woff2?)\$|location ~.*\\.|static|cacheEverything' \
  --include='*.conf' --include='*.yaml' .
```

## Heuristics

- The ONLY thing that makes reflection dangerous here is that it lands in a
  CACHEABLE response. Always check `Cache-Control`, `Age`, and the CDN `X-Cache`/
  `CF-Cache-Status` header before rating - reflection in a `no-store` page is a
  plain reflected-input bug, not poisoning.
- `Vary:` is the intended defence for keyed variance; a missing `Vary` on a
  response that changes with a header is the poisoning tell.
- Deception hinges on the cache and origin disagreeing about the "real" path -
  same root cause family as request smuggling (CWE-444), which is why it is dual-
  tagged. Path normalization mismatch (`/`, `;`, `%2f`, `..`, extension) is the key.
- Poison with a benign unique key (a cache-buster param) so you never serve a
  poisoned page to real users. Note the blast radius (per-URL vs site-wide).

## False Positive Guidance

- Response is `Cache-Control: private/no-store` or `X-Cache: MISS` on the second
  request - not shared, not a finding.
- The header IS in the cache key (visible in `Vary` or a documented CDN key
  config) - variance is isolated, not poisoning.
- The deception URL returns the static asset / a 404, not the authenticated page -
  the origin did not mis-serve, so nothing sensitive was cached.
- Reflection that is HTML-escaped / not a live sink and cannot redirect or execute
  is informational even if cached.

## Remediation Template

Include every request input that affects the response in the cache key, or strip
it before the origin. Do not reflect `Host`/`X-Forwarded-*` into absolute URLs;
derive them server-side. For deception, make the cache decision on the ORIGIN's
Content-Type and Cache-Control, not the URL suffix; normalize the path
identically at cache and origin; never cache responses to authenticated,
per-user endpoints (`Cache-Control: private, no-store`). Add `Vary` for any
legitimately keyed header.

## References

- CWE-524: Use of Cache Containing Sensitive Information
- CWE-444: Inconsistent Interpretation of HTTP Requests (path-confusion class)
- PortSwigger Web Cache Poisoning / Web Cache Deception; OWASP WSTG-ATHZ / caching
