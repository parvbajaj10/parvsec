---
name: websocket-server-missing-origin-auth
description: >-
  WebSocket SERVER code that accepts connections without validating Origin or
  authenticating the client, and/or trusts the message payload as a source of
  truth (routing/DB/DOM sinks). Covers Node ws/socket.io, Python
  websockets/channels/Flask-SocketIO, Rails ActionCable, Go gorilla/websocket, and
  PHP Ratchet/Swoole/Workerman.
version: "1.0.0"
status: "active"
cwe: ["CWE-346", "CWE-306", "CWE-345"]
reviewer_lane: "typescript-react-reviewer"
also_lanes: ["php-reviewer", "python-reviewer", "ruby-reviewer", "java-kotlin-reviewer", "csharp-reviewer"]
applicable_languages: ["*"]
language_agnostic: true
applicable_frameworks: ["*"]
applicable_repos: ["all"]
provenance: "generic"
---

# WebSocket server - missing origin/auth + payload trust

## What This Checks

The server side of the CSWSH / WS-auth problem, in code:

1. **No Origin check on upgrade** - the WS server accepts the handshake without
   comparing `Origin`/`Sec-WebSocket-Origin` to an allowlist.
   - Node `ws`: `new WebSocket.Server({ server })` with no `verifyClient`/origin check.
   - `socket.io`: `cors: { origin: "*" }` or `origin: true`.
   - Python `websockets.serve(...)` / Flask-SocketIO `cors_allowed_origins="*"`.
   - Rails ActionCable: no `allowed_request_origins` (or `.*` regexp).
   - Go gorilla: `Upgrader{ CheckOrigin: func(*http.Request) bool { return true } }`.
2. **No authentication** on connect - the handler serves session/user data without
   verifying identity beyond an ambient cookie (enables CSWSH), or with no auth at all.
3. **Message-payload trust** - a field from an inbound WS message (`msg.userId`,
   `msg.room`, `msg.query`) drives a state-changing DB write, an authorization
   decision, or an HTML/DOM sink, without validating the sender owns it (the WS
   analogue of message-queue payload trust and IDOR).

## Detection Pattern
```bash
grep -rniE 'new (WebSocket\.Server|WebSocketServer)\(|require\(.ws.\)|socket\.io|SocketIO\(|websockets\.serve|ActionCable|gorilla/websocket|CheckOrigin|WsServer|IoServer::factory|Ratchet.WebSocket|Swoole.WebSocket|Workerman' --include='*.js' --include='*.ts' --include='*.py' --include='*.rb' --include='*.go' --include='*.php'
grep -rniE 'CheckOrigin[^}]*return true|cors[^,]*origin[^,]*[*]|cors_allowed_origins\s*=\s*["'"'"']\*|allowedOrigins\s*=>\s*.\*.|allowed_?origins?.{0,20}[*]|verifyClient' -r .
grep -rniE 'on\(.?message|onmessage|on_message|def on_message|receive\(' -r . | head
```

## Heuristics
- The `verifyClient`/`CheckOrigin`/`allowed_request_origins` hook EXISTING and
  returning an allowlist decision is the control; its absence or a `return true` is the bug.
- Trace each inbound-message field to its sink exactly like an HTTP param: to a DB
  query (SQLi/NoSQLi), to `innerHTML` (DOM XSS), to a room/user id used for authz (IDOR).
- Auth done ONCE at connect must still be re-checked per message for authorization
  (a valid connection is not authorization for every action).

## False Positive Guidance
- Origin allowlist / `verifyClient` present and correct → not a finding.
- An explicit per-connection auth (token validated on connect) AND per-message
  ownership checks → safe.
- Truly public broadcast socket with no sensitive/session data and read-only.

## Remediation Template
Validate `Origin` against an allowlist on upgrade; authenticate the connection with
an explicit token (not just the cookie); re-authorize every message against the
authenticated identity; validate/parameterise any message field that reaches a DB,
authz, or DOM sink.

## References
- CWE-346 / CWE-306 / CWE-345
- OWASP WSTG-CLNT-10; ws/socket.io/ActionCable/gorilla origin-check docs
