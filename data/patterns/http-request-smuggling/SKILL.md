---
name: http-request-smuggling
description: >-
  HTTP request smuggling (desync) at a proxy+origin boundary: a front-end and a
  back-end disagree on where one request ends and the next begins, so an attacker
  can prepend a hidden prefix to another user's request. Covers CL.TE, TE.CL,
  TE.TE (obfuscated Transfer-Encoding), and H2.CL / H2.TE HTTP/2 downgrade
  desync. Ambiguous Content-Length vs Transfer-Encoding handling, duplicate
  headers, or CRLF injection in an HTTP/2->HTTP/1.1 rewrite are the roots.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "blackbox-web-reviewer"
language_agnostic: true
cwe: ["CWE-444"]
applicable_languages: ["*"]
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# HTTP request smuggling (desync)

## What This Checks

Two HTTP processors in the chain (CDN/WAF/load-balancer/reverse-proxy in front,
application origin behind) parse the SAME request bytes into DIFFERENT request
boundaries. The attacker crafts a body the front-end treats as one request and
the back-end treats as one-and-a-bit, leaving a smuggled prefix that gets glued
onto the FRONT of the next connection user's request. Impact: request hijacking,
cache poisoning, WAF/authz bypass on the smuggled path, credential capture.

Variants:
1. **CL.TE** - front-end uses `Content-Length`, back-end uses `Transfer-Encoding`.
2. **TE.CL** - front-end uses `Transfer-Encoding`, back-end uses `Content-Length`.
3. **TE.TE** - both support TE but one is fooled by an obfuscated header
   (`Transfer-Encoding: chunked` with a space/tab, duplicate TE, `Transfer-Encoding
   : chunked`, `x: y\nTransfer-Encoding: chunked`) so one processor ignores it.
4. **H2.CL / H2.TE** - front-end speaks HTTP/2, downgrades to HTTP/1.1 for the
   origin, and forwards an attacker `content-length`/`transfer-encoding` pseudo/
   header or a CRLF-injected value that the rewrite does not strip.

## How To Test

```
# Requires a shared front-end+back-end. Test on an authorized target only.
# CL.TE probe: front-end reads CL=6 (the "0\r\n\r\nG"), back-end reads chunked and
# blocks on the dangling "G" -> observable timeout differential.
printf 'POST / HTTP/1.1\r\nHost: target\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG' \
  | openssl s_client -quiet -connect target:443
# TE.CL probe: back-end honours CL, front-end honours TE. A large declared chunk
# leaves the rest as a smuggled request.
# TE.TE obfuscation to try one at a time:
#   Transfer-Encoding:[tab]chunked   |  Transfer-Encoding : chunked
#   duplicate: two Transfer-Encoding headers, one "chunked" one "cow"
# H2 desync: send an HTTP/2 request with an injected header value containing \r\n
# or an explicit content-length; see if the HTTP/1.1 origin splits it.
```

## The differential that proves it

```
normal request                          -> fast, clean 200
smuggling payload alone                 -> the front-end 200s, back-end socket
                                           stalls waiting for the "next" bytes
                                           (timing differential), OR
second victim request on same conn      -> gets the attacker's smuggled prefix
                                           (404/redirect/poisoned response it did
                                           not ask for)
```
A real finding needs the smuggled prefix to actually reach a second request or
produce the response-queue poisoning oracle. Take minimum proof; never smuggle a
real other-user request without explicit authorization.

## Detection Pattern

```bash
# In a codebase / config review, find where CL and TE are both trusted, or a
# custom HTTP parser / proxy rewrite handles chunked framing by hand.
grep -rniE 'transfer-encoding|content-length|chunked' --include='*.conf' \
  --include='*.lua' --include='*.js' --include='*.go' --include='*.py' .
# proxies / rewrites in front of an origin - the boundary that matters
grep -rniE 'proxy_pass|proxyPass|upstream|X-Forwarded|http2|h2c|downgrade|rewrite' \
  --include='*.conf' --include='*.yaml' --include='*.yml' .
# hand-rolled request parsing (the classic source of ambiguous framing)
grep -rniE 'readline|recv\(|parseRequest|splitHeaders|content_length|te_chunked' .
```

## Heuristics

- The bug is a DISAGREEMENT, not a single misconfig. You need two processors:
  identify the front-end (CDN/WAF/LB) and the origin, and how each frames a body.
- Presence of BOTH `Content-Length` and `Transfer-Encoding` on one request that
  the stack forwards rather than rejects is the smell. RFC 7230 says TE wins and
  a proxy should strip CL, but many do not.
- HTTP/2 front-ends are the modern high-yield case: any header value the origin
  rewrite does not sanitize for CRLF, or an attacker-set `content-length`, enables
  H2.CL/H2.TE. Look for h2c and HTTP/2->1.1 downgrade paths specifically.
- Severity follows what the smuggled prefix can reach: an unauth path that then
  runs authenticated (session/cred capture, cache poison of a shared page) is
  high/critical; a self-desync with no cross-user effect is lower.
- A single-server deployment (no separate front-end) is usually not smuggleable
  by CL/TE alone - confirm there really are two processors.

## False Positive Guidance

- The stack REJECTS requests carrying both CL and TE (400) or strips one before
  forwarding - not smugglable via that vector. Verify by sending both and reading
  the status, don't assume.
- A timing delay alone can be an unrelated slow backend. It is only evidence when
  it correlates with the framing manipulation and disappears without it.
- Modern origins that speak HTTP/2 end-to-end with no HTTP/1.1 downgrade remove
  the H2.x class - confirm the downgrade actually happens.
- WAF "TE normalization" that rewrites to a single canonical framing before the
  origin closes the gap - confirm it is enabled on the tested route, not just
  documented.

## Remediation Template

Make the whole chain frame requests identically: reject any request with both
`Content-Length` and `Transfer-Encoding`, or with duplicate/obfuscated TE, at the
edge (return 400, do not forward). Prefer HTTP/2 end-to-end; where an HTTP/1.1
downgrade is unavoidable, strip attacker `content-length`/`transfer-encoding` and
validate every rewritten header for CRLF. Disable connection reuse between the
front-end and back-end for untrusted traffic if normalization cannot be guaranteed.

## References

- CWE-444: Inconsistent Interpretation of HTTP Requests (HTTP Request Smuggling)
- RFC 7230 3.3.3 (message body length precedence); PortSwigger HTTP Desync / Request Smuggling
- OWASP WSTG-INPV-15 (HTTP Splitting/Smuggling)
