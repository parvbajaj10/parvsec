---
name: ssrf-server-side-url-fetch
description: >-
  Server-Side Request Forgery on a live target. An endpoint fetches a URL,
  hostname, or resource the client supplies - webhook registration, URL preview,
  image/PDF import, avatar-by-URL, import-from-link - and the server makes that
  request from inside its own network. Tested with a controlled collaborator
  host and with internal/metadata targets, observing the server-originated
  request or a differential in the response.
version: "1.0.0"
status: "active"
cwe: ["CWE-918"]
reviewer_lane: "blackbox-web-reviewer"
applicable_languages: ["*"]
language_agnostic: true
applicable_frameworks: ["*"]
applicable_repos: ["all"]
provenance: "generic"
---

# SSRF - server fetches a client-controlled URL

## What This Checks

Any feature where the server dereferences a client-supplied location: a webhook
URL, a "fetch preview of this link", an image/document import-by-URL, an avatar
URL, an SSO metadata URL, a PDF-render-from-HTML that loads remote resources.
If the server will connect to an arbitrary destination, an attacker points it at
internal services, cloud metadata endpoints, or link-local addresses the app can
reach but the attacker cannot.

## How To Test

You need a **collaborator** you control (a request-logging host / OOB service you
own and are authorized to use) so out-of-band SSRF is observable even with no
response body.

```
# 1. Out-of-band confirmation - does the server call OUT to a host you control?
curl -sS -X POST -H "Authorization: Bearer $PARVSEC_CRED_USER_A" \
  -H 'Content-Type: application/json' \
  -d '{"imageUrl":"http://YOUR-COLLABORATOR.example/probe-1"}' \
  https://app.example.com/api/v1/profile/avatar-from-url
#    → a hit in YOUR collaborator log, sourced from the server's egress IP = SSRF

# 2. Internal / metadata targets (do this ONLY if the pack's scope + PoC depth
#    permit reaching internal ranges; otherwise stop at step 1):
#    169.254.169.254 (cloud metadata), 127.0.0.1, 10.x / 172.16.x / 192.168.x,
#    and internal service DNS names discovered by recon-mapper.
```

Bypass tactics when a naive allow/deny list is present (each is a distinct
finding if it works): alternate encodings, decimal/octal/IPv6 IP forms,
`http://` redirect chains from an allowed host, DNS-rebinding, `[::1]`,
`0.0.0.0`, and enclosed-alphanumeric look-alikes.

## The differential that proves it

- **OOB:** a request arrives at your collaborator from the target's egress IP,
  correlated by a unique path/token you planted - the server made the call, not you.
- **In-band:** the response for an internal target differs from the response for a
  dead external one (different status, timing, error body, or reflected content) -
  e.g. `http://127.0.0.1:8080` returns a service banner where a random host times out.

Do **not** exfiltrate internal data volume; one correlated OOB hit, or one
differential proving internal reachability, is the finding. Redact anything the
internal response reveals.

## Heuristics

- A `WAF`/`403` block is inconclusive - it is not "secure", it is "one payload
  blocked". Try an encoding/redirect variant before concluding.
- Blind SSRF (no response echoed) is still high-impact - the collaborator hit is
  the proof; you do not need the body.
- Metadata-endpoint SSRF (cloud IMDS) that returns credentials is critical - stop
  at the minimum proof that IMDS is reachable; **do not** retrieve real credentials.
- Redirect-based SSRF: an allowed host that 302s to `169.254.169.254` bypasses a
  destination allowlist that only checks the first URL.

## False Positive Guidance

- The server resolves and fetches only from a strict allowlist you cannot escape
  after trying encoding/redirect variants - correct control.
- The "fetch" happens client-side (in the browser), not server-side - no SSRF;
  confirm the request originates from the server's IP, not yours.
- The endpoint validates and pins the destination to a specific vetted domain.

## Remediation Template

Do not fetch arbitrary client URLs. Where a fetch is required: enforce a strict
destination allowlist, resolve the hostname and re-validate the resolved IP
against a deny list (RFC1918, link-local `169.254.0.0/16`, loopback, IPv6
equivalents) *after* DNS resolution, disable redirects or re-validate each hop,
block the cloud metadata endpoint at the network layer, and use IMDSv2. Isolate
the fetcher's egress.

## Evidence & scope

`evidence_type: http`, including the collaborator log line (source IP + planted
token) or the internal-vs-external differential. The collaborator host must be
one you are authorized to use. Reaching internal ranges / metadata may exceed
`observe-only` PoC depth - respect pack §3 and stop at the least-invasive proof.
Volumetric internal scanning is prohibited.

## References

- CWE-918: Server-Side Request Forgery (SSRF)
- OWASP API Security Top 10 - API7:2023 Server Side Request Forgery
- OWASP SSRF Prevention Cheat Sheet
