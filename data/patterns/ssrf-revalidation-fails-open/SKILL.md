---
name: ssrf-revalidation-fails-open
description: >-
  An SSRF defense that validates the URL up front but whose AFTER-connection
  re-check (the part that actually stops redirects and DNS rebinding) silently
  fails open: the peer-IP check is wrapped in a bare except that swallows the
  introspection error, or it depends on connection/stream state that is not
  guaranteed, or only the original URL is validated while redirects are followed.
  The pre-check alone is bypassable by a public host that 30x-redirects (or
  rebinds DNS) to an internal address. Distilled from a real finding in a
  production Django app whose non-streaming callers got no post-validation.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "python-reviewer"
also_lanes: ["typescript-react-reviewer"]
language_agnostic: true
cwe: ["CWE-918","CWE-703","CWE-670"]
applicable_languages: ["python","javascript","typescript","go","ruby","java"]
applicable_frameworks: ["requests","urllib3","httpx","aiohttp","axios","node-fetch","got","net/http"]
applicable_repos: ["all"]
---

# SSRF re-validation that fails open

A common SSRF control validates the target URL, makes the request, then re-checks
the ACTUAL connected IP to catch redirects and DNS rebinding. The re-check is the
load-bearing half - and it is easy to write so that it silently does nothing,
leaving only the bypassable pre-check.

## What This Checks

A URL/IP allowlist or private-range block exists, BUT the post-connection re-check
is defeated by one of:
1. **Swallowed introspection error.** The peer-IP read is wrapped in a bare/broad
   except that catches the very error thrown when the socket is not reachable, then
   `pass`es (fails open):
   ```python
   try:
       ip = response.raw._connection.sock.getpeername()[0]
       validate_ip(ip)
   except (AttributeError, TypeError, ValueError):
       pass          # <-- redirect/rebinding now unchecked
   ```
   For a NON-streaming request the client reads the body inside the call and
   RELEASES the connection, so `response.raw._connection` is `None` and the check
   never runs. It only works with `stream=True`.
2. **Only the original URL is validated; redirects are followed.** The pre-check
   runs on the user URL, but `allow_redirects=True` (the default) lets a 302/307 to
   `http://169.254.169.254/` or an internal host through, and nothing re-validates
   the redirect target.
3. **TOCTOU / DNS rebinding.** DNS is resolved once for validation and again for
   the connection; a low-TTL attacker record returns a public IP to the validator
   and an internal IP to the socket.
4. **Post-check gated on state the happy path does not preserve** (stream flag,
   an adapter that exposes the socket, HTTP/2 pooling).

## Detection Pattern

```bash
# a pre-request URL/IP validator paired with a redirect-following client
grep -rnE 'validate_url_for_ssrf|is_private|ip_address\(|gethostbyname|resolve\(' --include='*.py' --include='*.[jt]s' .
# a post-request peer-IP re-check wrapped in a swallowing except / try
grep -rnE 'getpeername|getpeercert|remote_ip|sock\.|_connection|raw\._' --include='*.py' .
grep -rnE 'except[^:]*:\s*$|except[^:]*:\s*pass|catch\s*\{\s*\}' --include='*.py' --include='*.[jt]s' .
# clients that follow redirects by default without an explicit per-hop check
grep -rnE 'requests\.(get|post|request)|httpx\.|axios\(|fetch\(|allow_redirects' --include='*.py' --include='*.[jt]s' .
```

## Heuristics
- Find the SSRF validator, then find EVERY caller. The bug is per-caller: one that
  streams (or sets an explicit per-hop check) is safe; a sibling that does not is
  the finding. The asymmetry between two callers of the same wrapper is the tell.
- A post-connection re-check inside `try/except ...: pass` is fail-open. It should
  fail CLOSED (block the response) when it cannot read the peer IP.
- If redirects are followed and only the first URL is validated, it is bypassable
  regardless of the re-check - trace `allow_redirects`/`max_redirects`.
- Rate impact by what the sink returns: a readable body is exfil (high); a blind
  request with only a success/failure oracle is lower but still a real control gap.

## False Positive Guidance
- Safe if the client is pinned to the validated IP (custom adapter / resolver that
  connects only to the pre-resolved, checked address), or redirects are disabled
  (`allow_redirects=False`) AND each hop is re-validated.
- Safe if the post-check fails CLOSED (raises/blocks) when the peer IP is
  unavailable, rather than `pass`.
- A validator used only on trusted, non-user URLs is not reachable SSRF.
