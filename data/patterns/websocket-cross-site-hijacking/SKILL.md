---
name: websocket-cross-site-hijacking
description: >-
  Cross-Site WebSocket Hijacking (CSWSH) and unauthenticated WebSocket endpoints
  on a live target: the WS handshake authenticates via cookies alone and does NOT
  validate the Origin header, so an attacker page can open a cross-origin socket
  as the victim and read/drive their session. Tested by replaying the handshake
  with a foreign Origin.
version: "1.0.0"
status: "active"
cwe: ["CWE-346", "CWE-1385", "CWE-306"]
reviewer_lane: "blackbox-web-reviewer"
applicable_languages: ["*"]
language_agnostic: true
applicable_frameworks: ["*"]
applicable_repos: ["all"]
provenance: "generic"
---

# Cross-Site WebSocket Hijacking (CSWSH) + unauthenticated WS

## What This Checks

A `ws://`/`wss://` endpoint whose handshake is authenticated only by the
browser-sent session cookie and that does NOT check the `Origin` header. Because
WebSocket handshakes are NOT subject to the same-origin policy the way XHR is (no
CORS on the upgrade), any attacker-controlled page can open a socket to the
target, the browser attaches the victim's cookies, and - with no Origin check -
the server accepts it. The attacker then reads every message the victim would and
sends messages as them. This is CSRF for WebSockets.

Also covers: WS endpoints with **no authentication at all**, and tokens passed in
the WS URL query string (logged/refererable).

## How To Test

```
# 1. Find the WS endpoint (mine the JS bundle for new WebSocket("wss://..."),
#    socket.io, /ws, /socket, /cable, /graphql over ws).
# 2. Baseline: open the handshake WITH the victim session cookie and a legit Origin.
# 3. CSWSH probe: replay the SAME handshake with a FOREIGN Origin header:
curl -sS -i --http1.1 \
  -H "Connection: Upgrade" -H "Upgrade: websocket" \
  -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: $(openssl rand -base64 16)" \
  -H "Origin: https://attacker.example" \
  -b "$AUTHED_COOKIE" "https://target.example/ws"
# 101 Switching Protocols with the attacker Origin = CSWSH (no origin enforcement).
# 4. No-auth probe: open it with NO cookie - if it still upgrades and serves data,
#    the endpoint is unauthenticated.
```

## The differential that proves it
```
legit Origin + cookie  → 101 Switching Protocols (works)
attacker Origin + cookie → 101 Switching Protocols   ← CSWSH (should be 403/close)
no cookie              → 101 + data                  ← unauthenticated
```
A real finding needs the cross-origin (or no-auth) handshake to actually succeed
AND the socket to carry session-scoped data. Take minimum proof; redact PII.

## Heuristics
- Socket.io's default CORS is permissive on older versions - check the handshake, not the docs.
- A token in the WS URL (`?token=...`) is a separate leak (URL logging / Referer).
- If the first WS message must carry an app-level auth token the server validates,
  cookie-only CSWSH may not apply - confirm the auth model.

## False Positive Guidance
- The handshake enforces `Origin` (rejects the foreign origin) - not CSWSH.
- The socket requires an app-level auth message before serving data, and that
  token is not obtainable cross-origin.
- The endpoint is public/broadcast-only with no session-scoped or sensitive data.

## Remediation Template
Validate the `Origin` header on the WS upgrade against an allowlist and reject
mismatches; require an explicit app-level auth token (not just the ambient cookie)
as the first message; never put tokens in the WS URL; set a per-connection CSRF-style
nonce. For socket.io, pin `cors.origin` to the exact front-end origin(s).

## References
- CWE-346: Origin Validation Error; CWE-1385: Missing Origin Validation in WebSockets
- OWASP WSTG-CLNT-10 (Testing WebSockets); PortSwigger CSWSH
