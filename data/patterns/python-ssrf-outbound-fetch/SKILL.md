---
name: python-ssrf-outbound-fetch
description: >-
  Detects server-side request forgery in Python: requests, httpx, urllib, or
  aiohttp fetching a URL, host, or path derived from user input. In a cloud
  environment the first target is the instance metadata service, and the
  second is any unauthenticated internal service.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "python-reviewer"
cwe: ["CWE-918"]
applicable_languages: ["python"]
applicable_frameworks: ["flask","fastapi","django","starlette","httpx","requests","aiohttp"]
applicable_repos: ["all"]
---

# SSRF in Python outbound fetches

## What This Checks

An outbound HTTP/network call whose destination is influenced by input:

- `requests.get|post|request(url)` / `httpx.get|post|AsyncClient.request`
- `urllib.request.urlopen`, `urllib3`, `aiohttp.ClientSession.get`
- `ftplib`, `smtplib`, `socket.connect` with a user-supplied host
- Any of the above where only the **path** is user-controlled but joined
  unsafely, letting `//evil.com` or `../` change the host or escape the prefix

## Detection Pattern

```bash
grep -rnE '(requests|httpx)\.(get|post|put|delete|head|request)\(' --include='*.py' .
grep -rnE 'urlopen\(|aiohttp\.[A-Za-z]*\.get\(|ClientSession\(' --include='*.py' .
```

Then find the feature. The recurring shapes: webhook registration,
avatar/image-by-URL, "import from link", PDF/screenshot rendering, OIDC/JWKS
discovery, RSS/feed readers, link previews, and health-check probes that accept
a target.

## Heuristics

- `urljoin(base, user_input)` does **not** keep you on `base`: an absolute URL
  or a protocol-relative `//host` in the second argument replaces the host.
- A scheme allowlist alone is insufficient - `http://169.254.169.254/`,
  `http://[::ffff:169.254.169.254]`, `http://127.0.0.1`, DNS names resolving to
  RFC1918, and redirect chains all pass a scheme check.
- `allow_redirects` defaults to True. A validated first hop can redirect to
  metadata; validation must happen per-hop or redirects must be disabled.
- DNS rebinding defeats validate-then-fetch. The check and the connection must
  resolve the same address.

## False Positive Guidance

- A hardcoded base URL with only a path segment appended from a strict enum is
  safe.
- A fetch confined to an allowlist of exact hosts, enforced after resolution, is
  Low.
- Egress-restricted environments (no route to metadata or internal ranges)
  reduce severity - but verify the restriction exists rather than assuming it,
  and record it as a compensating control, not a fix.

## Remediation Template

Resolve the hostname first, reject non-public addresses (including IPv6-mapped
and link-local), then connect to the resolved IP with the `Host` header pinned.
Disable redirects or re-validate every hop. Prefer an allowlist of exact hosts.
On the cloud side, require IMDSv2 and drop egress the service does not need.

## References

- CWE-918: Server-Side Request Forgery
- OWASP SSRF Prevention Cheat Sheet
- AWS IMDSv2 documentation
