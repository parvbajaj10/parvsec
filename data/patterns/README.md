# Shipped patterns

Reusable vulnerability patterns applied by the code-lane reviewers as **additive
guidance**. They never override a reviewer's lane ownership or the mandatory
evidence-verification gate.

## How patterns are discovered

Reviewers do **not** carry hardcoded pattern lists. Each reviewer globs for
patterns whose frontmatter `reviewer_lane` equals its own agent name, from two
roots, unioned:

1. `${PARVSEC_CONTEXT_PACK}/patterns/` - the active engagement's own patterns
2. `${CLAUDE_PLUGIN_ROOT}/data/patterns/` - this directory

A pattern loads when `status: active`, its `reviewer_lane` matches, and its
`applicable_languages` / `applicable_frameworks` intersect the detected stack.
On a name collision the pack wins, which is how an engagement overrides a
shipped pattern.

`-fast` reviewer variants resolve their **parent** lane, never a `-fast` lane.

`scripts/check-pattern-wiring.py` enforces the frontmatter contract in CI and
fails if any reviewer prompt reintroduces a hardcoded pattern name.

## Adding a pattern

Create `<name>/SKILL.md` with this frontmatter:

```yaml
name: my-pattern            # MUST equal the directory name
reviewer_lane: api-authz-reviewer
status: active              # active | draft | retired
cwe: ["CWE-639"]
applicable_languages: ["java", "kotlin"]
applicable_frameworks: ["spring-boot"]
provenance: generic        # generic (shipped) | pack (engagement-specific)
```

No prompt edits are required - discovery picks it up.

Engagement-specific patterns belong in the context pack, not here. Keep this
directory to patterns that generalize across targets.

## Catalog

The catalog below is generated from the pattern frontmatter on disk by
`scripts/gen-pattern-catalog.py`. Do not hand-edit it - add a pattern by
dropping a `<name>/SKILL.md` in this directory and re-running the generator
(`gen-pattern-catalog.py --check` fails CI if it is stale).

<!-- BEGIN GENERATED CATALOG -->

### `api-authz-reviewer`

- **`api-gateway-header-strip-audit`** - Detects endpoints that authenticate by trusting a client-supplied identity header which an edge gateway is expected to strip or re-derive.
  <br>CWE: ["CWE-290", "CWE-807"]
- **`approval-gate-implemented-but-not-wired`** - Detects a human-approval, step-up or out-of-band confirmation flow that exists in the codebase but is never reachable from the caller that performs the sensitive action - while documentation, tool metadata or an API response advertises the gate as enforced.
  <br>CWE: ["CWE-841","CWE-863"]
- **`bfla-privileged-function-access`** - Broken Function Level Authorization (BFLA).
  <br>CWE: ["CWE-285", "CWE-862", "CWE-863"]
- **`bola-object-id-enumeration`** - Broken Object Level Authorization (BOLA / IDOR).
  <br>CWE: ["CWE-639", "CWE-284", "CWE-566"]
- **`business-logic-parameter-tampering`** - Live business-logic abuse where the request is syntactically valid but semantically illegitimate: negative or fractional quantities, client-supplied prices/discounts, currency or step skipping in a multi-step flow, coupon and referral stacking, and race conditions on limited resources.
  <br>CWE: ["CWE-840", "CWE-799", "CWE-841", "CWE-472"]
- **`check-then-act-race-on-limit`** - Detects non-atomic check-then-act on a spend cap, quota, balance, coupon, stock count or rate limit, where the enforcing read and the recording write are separated by an await, I/O call or lock-free gap.
  <br>CWE: ["CWE-362","CWE-367"]
- **`dead-security-config-never-enforced`** - Detects configuration options that read like security controls - require_approval, enforce_x, max_y, strict_mode - which are parsed and validated at startup but never consumed by any enforcement path.
  <br>CWE: ["CWE-693"]
- **`graphql-resolver-authz-and-abuse`** - Code-review counterpart to the blackbox GraphQL pattern, for scanning graphene/ ariadne/strawberry/apollo/graphql-ruby SOURCE.
  <br>CWE: ["CWE-639","CWE-863","CWE-862","CWE-770","CWE-799","CWE-200","CWE-347"]
- **`internal-endpoint-header-equality-auth`** - Detects internal or admin endpoints whose sole authentication is a string-equality check on a single request header (e.g.
  <br>CWE: ["CWE-290", "CWE-345", "CWE-807", "CWE-306"]
- **`mass-assignment-property-injection`** - Broken Object Property Level Authorization (BOPLA / mass assignment).
  <br>CWE: ["CWE-915", "CWE-639"]
- **`missing-csrf-protection-on-state-change`** - State-changing endpoints (password/email change, money movement, role change, settings, delete) reachable with no anti-CSRF defense - no synchronizer token, no double-submit cookie, no SameSite=Lax/Strict on the session cookie, and no custom-header/CORS gate.
  <br>CWE: ["CWE-352"]
- **`predictable-user-identifier-with-role-bypass`** - Detects the multi-hop account-takeover chain where (1) a user is created with a deterministic email/identifier derived from another user's input, (2) the new user is marked `emailVerified = true` programmatically, and (3) the role assigned to the new user has a flow that skips OTP / step-up auth in the password-reset path.
  <br>CWE: ["CWE-640", "CWE-1390", "CWE-287"]
- **`step-up-auth-on-money-movement`** - Detects Spring controller methods that mutate money-movement state (withdraw, transfer, payout, refund, disburse, settle) without the the step-up authentication annotation (`@UserVerificationAnnotation`).
  <br>CWE: ["CWE-306", "CWE-862", "CWE-308"]
- **`vendor-webhook-auth-audit`** - Detects insecure external vendor webhook endpoints in Kotlin/Spring Boot services that sit under a blanket permitAll() URL prefix, covering four concrete sub-patterns commonly observed: (A) no authentication at all (literal TODO left in committed code, CWE-287), (B) timing-unsafe string comparison of shared secrets via Kotlin == / != (CWE-208), (C) request payload or headers logged before authentication completes (CWE-532), and (D) blanket /api/vendor/external/** permitAll that bypasses the repo-wide denyAll() safety net, making each handler solely responsible for DIY auth with no fallback (CWE-1220).
  <br>CWE: ["CWE-287"]

### `blackbox-api-reviewer`

- **`bfla-privileged-function-access`** - Broken Function Level Authorization (BFLA).
  <br>CWE: ["CWE-285", "CWE-862", "CWE-863"]
- **`bola-object-id-enumeration`** - Broken Object Level Authorization (BOLA / IDOR).
  <br>CWE: ["CWE-639", "CWE-284", "CWE-566"]
- **`graphql-introspection-and-field-authz`** - Live GraphQL endpoints that expose the full schema via introspection and then enforce authorization inconsistently across fields, mutations, and batched operations.
  <br>CWE: ["CWE-639", "CWE-863", "CWE-200", "CWE-770"]
- **`mass-assignment-property-injection`** - Broken Object Property Level Authorization (BOPLA / mass assignment).
  <br>CWE: ["CWE-915", "CWE-639"]

### `blackbox-web-reviewer`

- **`auth-session-fixation-weak-invalidation`** - Live authentication/session weaknesses that need no injection to exploit: a session identifier not rotated on privilege change (fixation), logout or password-change that does not invalidate existing sessions/tokens server-side, and access tokens with no usable expiry or revocation.
  <br>CWE: ["CWE-384", "CWE-613", "CWE-565"]
- **`business-logic-parameter-tampering`** - Live business-logic abuse where the request is syntactically valid but semantically illegitimate: negative or fractional quantities, client-supplied prices/discounts, currency or step skipping in a multi-step flow, coupon and referral stacking, and race conditions on limited resources.
  <br>CWE: ["CWE-840", "CWE-799", "CWE-841", "CWE-472"]
- **`http-request-smuggling`** - HTTP request smuggling (desync) at a proxy+origin boundary: a front-end and a back-end disagree on where one request ends and the next begins, so an attacker can prepend a hidden prefix to another user's request.
  <br>CWE: ["CWE-444"]
- **`jwt-algorithm-confusion`** - Runtime JWT verification bypass on a live target (the blackbox counterpart to the js- code pattern): the server honours an attacker-chosen `alg`.
  <br>CWE: ["CWE-347"]
- **`oauth-flow-abuse`** - OAuth 2.0 / OIDC authorization-code and implicit flow abuse: redirect_uri validation bypass (prefix/substring/subdomain/open-redirect chaining that exfiltrates the code), missing or replayable state (login CSRF / code injection), missing PKCE on a public client, implicit flow leaking tokens in the URL fragment, authorization-code reuse, and scope escalation.
  <br>CWE: ["CWE-287", "CWE-1275"]
- **`saml-assertion-bypass`** - SAML SSO assertion-forgery and bypass on a live target: the Service Provider accepts an assertion whose signature is not actually verified, is verified over the wrong element (XML Signature Wrapping / XSW), is broken by comment-truncation in the NameID (XSW comment attack), or is a replayed IdP-initiated assertion.
  <br>CWE: ["CWE-347"]
- **`ssrf-server-side-url-fetch`** - Server-Side Request Forgery on a live target.
  <br>CWE: ["CWE-918"]
- **`web-cache-poisoning-deception`** - Web cache poisoning and cache deception on a live target.
  <br>CWE: ["CWE-524", "CWE-444"]
- **`websocket-cross-site-hijacking`** - Cross-Site WebSocket Hijacking (CSWSH) and unauthenticated WebSocket endpoints on a live target: the WS handshake authenticates via cookies alone and does NOT validate the Origin header, so an attacker page can open a cross-origin socket as the victim and read/drive their session.
  <br>CWE: ["CWE-346", "CWE-1385", "CWE-306"]

### `cross-service-reviewer`

- **`cross-service-auth-downgrade`** - Detects endpoints that use strong auth for external callers but weak or no auth for internal service-to-service calls.
  <br>CWE: ["CWE-306", "CWE-290"]
- **`cross-service-shared-db-bypass`** - Detects when two or more services share a database but have different authorization models.
  <br>CWE: ["CWE-863", "CWE-284"]

### `csharp-reviewer`

- **`websocket-server-missing-origin-auth`** - WebSocket SERVER code that accepts connections without validating Origin or authenticating the client, and/or trusts the message payload as a source of truth (routing/DB/DOM sinks).
  <br>CWE: ["CWE-346", "CWE-306", "CWE-345"]

### `dependency-reviewer`

- **`dependency-confusion`** - Dependency confusion / substitution: an internal package name is also resolvable from a PUBLIC registry, so an attacker who publishes that name publicly (often at a higher version) gets their code installed instead of the private one.
  <br>CWE: ["CWE-1357", "CWE-427"]
- **`pull-request-target-secrets-checkout`** - Detects the canonical GitHub Actions privileged-checkout-of-attacker-code pattern: a workflow triggered on `pull_request_target` (which runs with secrets in scope) that ALSO checks out the PR head (attacker code) via `actions/checkout` with an explicit `ref:` referring to the PR ref/HEAD, then executes that attacker code in the privileged context.
  <br>CWE: ["CWE-1357", "CWE-829", "CWE-269"]
- **`self-hosted-runner-for-pr-workflows`** - Detects GitHub Actions workflows that schedule jobs on a self-hosted runner (`runs-on: self-hosted` or a self-hosted-labelled runner) inside a `pull_request` (or `pull_request_target`) trigger.
  <br>CWE: ["CWE-1357", "CWE-269", "CWE-829"]
- **`unpinned-github-action-ref`** - Detects GitHub Actions `uses:` directives that reference an upstream action by a mutable ref (`@main`, `@master`, `@v1`, `@v2`, named branches, semver-style major-version tags) instead of a 40-char SHA pin.
  <br>CWE: ["CWE-1357", "CWE-829", "CWE-494"]
- **`unversioned-package-install-in-ci`** - Detects CI steps that install packages without a pinned version - pip install <pkg>, npm i -g <pkg>, gem install, apt-get install, go install @latest, curl | sh - so the bytes executed in the pipeline are whatever the registry serves that day.
  <br>CWE: ["CWE-1357","CWE-829","CWE-494"]

### `java-kotlin-reviewer`

- **`disable-resource-annotation-audit`** - Audits every @DisableResourceAnnotation usage in the backend for two specific defects: (1) envs list includes PROD or UAT but omits Environment.PERF, leaving mock/test endpoints active in the PERF (production_perf) environment; (2) the DisableResourceInterceptor hasSameElements() equality logic silently fails to block UAT-disabled endpoints when spring.profiles.active is 'uat' alone (omitting 'default').
  <br>CWE: ["CWE-284"]
- **`java-deserialization-gadget-chain`** - Java native deserialization of untrusted input reaching a gadget chain: ObjectInputStream.readObject / readUnshared (or a framework that wraps it - RMI, JMX, JMS/ActiveMQ, a Serializable HTTP/session/cookie payload) fed attacker bytes while a known gadget library (commons-collections, spring-core, groovy, commons-beanutils, ROME, c3p0) is on the classpath.
  <br>CWE: ["CWE-502"]
- **`oauth-flow-abuse`** - OAuth 2.0 / OIDC authorization-code and implicit flow abuse: redirect_uri validation bypass (prefix/substring/subdomain/open-redirect chaining that exfiltrates the code), missing or replayable state (login CSRF / code injection), missing PKCE on a public client, implicit flow leaking tokens in the URL fragment, authorization-code reuse, and scope escalation.
  <br>CWE: ["CWE-287", "CWE-1275"]
- **`second-order-injection`** - Stored/second-order injection: an attacker value is written to a store by endpoint A (a profile field, a name, a saved search, a filename, an imported row) where it looks inert, then READ BACK by endpoint B and concatenated into a dangerous sink (SQL, OS command, LDAP, a log/search query, a template).
  <br>CWE: ["CWE-89"]
- **`spring-controller-no-security-filter-chain`** - Detects Spring @Controller or @RestController classes that serve HTML dashboards, admin tools, or mutation endpoints without any SecurityFilterChain, @PreAuthorize annotation, or equivalent programmatic auth guard.
  <br>CWE: ["CWE-306"]
- **`websocket-server-missing-origin-auth`** - WebSocket SERVER code that accepts connections without validating Origin or authenticating the client, and/or trusts the message payload as a source of truth (routing/DB/DOM sinks).
  <br>CWE: ["CWE-346", "CWE-306", "CWE-345"]

### `messaging-reviewer`

- **`kafka-consumer-payload-trust`** - Detects Kafka (and SQS / RabbitMQ / EventBridge) consumers where the payload's transactionId, accountNumber, userId, or amount drives state-changing DB operations without producer authentication, envelope signature, state-machine validation, or idempotency.
  <br>CWE: ["CWE-345", "CWE-441", "CWE-841"]

### `php-reviewer`

- **`websocket-server-missing-origin-auth`** - WebSocket SERVER code that accepts connections without validating Origin or authenticating the client, and/or trusts the message payload as a source of truth (routing/DB/DOM sinks).
  <br>CWE: ["CWE-346", "CWE-306", "CWE-345"]

### `python-reviewer`

- **`oauth-flow-abuse`** - OAuth 2.0 / OIDC authorization-code and implicit flow abuse: redirect_uri validation bypass (prefix/substring/subdomain/open-redirect chaining that exfiltrates the code), missing or replayable state (login CSRF / code injection), missing PKCE on a public client, implicit flow leaking tokens in the URL fragment, authorization-code reuse, and scope escalation.
  <br>CWE: ["CWE-287", "CWE-1275"]
- **`python-assert-for-security-control`** - Detects Python assert statements used to enforce a security decision.
  <br>CWE: ["CWE-617","CWE-703"]
- **`python-path-traversal-file-access`** - Detects Python file reads, writes, sends or archive extractions whose path derives from user input, including os.path.join with an absolute or dot- segment component, send_file/FileResponse, and tarfile/zipfile extraction without member validation.
  <br>CWE: ["CWE-22","CWE-23"]
- **`python-sql-string-interpolation`** - Detects SQL built by string interpolation in Python rather than parameter binding: f-strings or concatenation into cursor.execute, SQLAlchemy text(), Django raw()/extra(), or asyncpg.
  <br>CWE: ["CWE-89"]
- **`python-ssrf-outbound-fetch`** - Detects server-side request forgery in Python: requests, httpx, urllib, or aiohttp fetching a URL, host, or path derived from user input.
  <br>CWE: ["CWE-918"]
- **`python-subprocess-shell-injection`** - Detects OS command construction from untrusted input in Python: subprocess with shell=True, os.system, os.popen, or a command list built by string interpolation.
  <br>CWE: ["CWE-78","CWE-77"]
- **`python-unsafe-deserialization`** - Detects Python deserialization of untrusted data via pickle, marshal, dill, shelve, or yaml.load without SafeLoader.
  <br>CWE: ["CWE-502"]
- **`python-web-route-missing-authz`** - Detects Python web routes that perform sensitive reads or state changes without an authentication or authorization dependency, and routes whose authz decorator is present but ineffective.
  <br>CWE: ["CWE-862","CWE-306"]
- **`second-order-injection`** - Stored/second-order injection: an attacker value is written to a store by endpoint A (a profile field, a name, a saved search, a filename, an imported row) where it looks inert, then READ BACK by endpoint B and concatenated into a dangerous sink (SQL, OS command, LDAP, a log/search query, a template).
  <br>CWE: ["CWE-89"]
- **`ssrf-revalidation-fails-open`** - An SSRF defense that validates the URL up front but whose AFTER-connection re-check (the part that actually stops redirects and DNS rebinding) silently fails open: the peer-IP check is wrapped in a bare except that swallows the introspection error, or it depends on connection/stream state that is not guaranteed, or only the original URL is validated while redirects are followed.
  <br>CWE: ["CWE-918","CWE-703","CWE-670"]
- **`websocket-server-missing-origin-auth`** - WebSocket SERVER code that accepts connections without validating Origin or authenticating the client, and/or trusts the message payload as a source of truth (routing/DB/DOM sinks).
  <br>CWE: ["CWE-346", "CWE-306", "CWE-345"]

### `ruby-reviewer`

- **`ruby-command-injection`** - OS command injection in Ruby where user input reaches a shell - backticks, %x[], system/exec/spawn with a single interpolated string, IO.popen("|..."), or Open3 with sh -c.
  <br>CWE: ["CWE-78"]
- **`ruby-dynamic-render-constantize`** - Remote code / template injection and unsafe reflection in Rails from user-driven dynamic dispatch - render inline/file/template on params, constantize/safe_constantize on params, send/public_send with a param method name, and Object.const_get - any of which turn a request value into code or a class the attacker chose.
  <br>CWE: ["CWE-94", "CWE-470", "CWE-1336"]
- **`ruby-html-safe-raw-xss`** - XSS in Rails from opting out of ERB auto-escaping - raw, html_safe, <%== %>, over-broad sanitize allowlists, and render inline/text on user input - letting attacker HTML/JS reach the page unescaped.
  <br>CWE: ["CWE-79"]
- **`ruby-mass-assignment-strong-params`** - Mass assignment in Rails where a request hash is bound to a model without a fixed strong-parameters allowlist - permit!, Model.new(params[:x]), update(params[:x]), or a dynamic .permit(keys) - letting an attacker set privileged columns (role, admin, approved, balance).
  <br>CWE: ["CWE-915"]
- **`ruby-sql-string-interpolation`** - SQL injection in Rails/Ruby built by string interpolation instead of bound parameters: `where(".
  <br>CWE: ["CWE-89"]
- **`ruby-unsafe-deserialization`** - Unsafe deserialization in Ruby on attacker-influenced input - Marshal.load, YAML.load / YAML.unsafe_load (Psych < 4), Oj.load in object mode, and JSON.load - any of which can instantiate arbitrary objects and reach RCE gadget chains.
  <br>CWE: ["CWE-502"]
- **`websocket-server-missing-origin-auth`** - WebSocket SERVER code that accepts connections without validating Origin or authenticating the client, and/or trusts the message payload as a source of truth (routing/DB/DOM sinks).
  <br>CWE: ["CWE-346", "CWE-306", "CWE-345"]

### `secrets-crypto-reviewer`

- **`java-random-for-security`** - Detects java.util.Random (linear-congruential PRNG) used in OTP generation, token creation, password generation, session ID generation, or any other security-sensitive random number path in Kotlin/Java.
  <br>CWE: ["CWE-338"]
- **`stateless-credential-no-expiry-or-revocation`** - Detects self-contained credentials - signed client ids, JWTs, signed URLs, HMAC cookies - that carry no expiry, or whose expiry is decoded but never checked, and for which no revocation path exists short of rotating the signing key and invalidating every holder at once.
  <br>CWE: ["CWE-613","CWE-672"]
- **`timing-unsafe-secret-comparison`** - Detects secrets, tokens, HMAC signatures, API keys or OTPs compared with a short-circuiting equality operator instead of a constant-time comparison.
  <br>CWE: ["CWE-208","CWE-203"]
- **`tls-hostname-verification-audit`** - Detects TLS hostname verification disabled in production Helm gotmpl overlays (skip-hostname-verification: true) and the corresponding NoopHostnameVerifier.INSTANCE usages in Kotlin HTTP client code.
  <br>CWE: ["CWE-297"]
- **`totp-secret-encryption`** - Detects credential-class JPA entity columns (TotpCredential, BankAccountCredential, ApiKeyCredential, and sibling entities) that store sensitive secrets in plaintext String fields without an @Convert(converter = ...) annotation backed by EncryptionDecryptionService.
  <br>CWE: ["CWE-312"]
- **`weak-randomness-for-security-values`** - Detects security-relevant values - tokens, session ids, OTPs, password-reset codes, nonces, salts, CSRF tokens - generated from a non-cryptographic PRNG.
  <br>CWE: ["CWE-338","CWE-330"]

### `terraform-reviewer`

- **`iam-wildcard-irsa`** - Detects IAM policies (inline or managed) used by IRSA roles, Lambda execution roles, or EC2 instance profiles that grant `"Action": "*"`, `"Resource": "*"`, or specific wildcards like `s3:*` / `kms:*` / `secretsmanager:*` on production accounts.
  <br>CWE: ["CWE-250", "CWE-269"]
- **`prod-skip-final-snapshot`** - Detects production RDS / Aurora resources with `skip_final_snapshot = true`.
  <br>CWE: ["CWE-1188"]
- **`public-rds-redshift-exposure`** - Detects RDS instances, Aurora clusters, and Redshift clusters configured with `publicly_accessible = true`, or placed in public subnets, or with `encrypted = false`.
  <br>CWE: ["CWE-284", "CWE-311"]

### `typescript-react-reviewer`

- **`js-cors-and-postmessage-trust`** - Detects cross-origin trust failures in JS: a reflected Origin header returned with Access-Control-Allow-Credentials, a wildcard or null origin accepted, an origin allowlist matched by substring, and window.postMessage handlers that never check event.origin.
  <br>CWE: ["CWE-346","CWE-942"]
- **`js-jwt-and-session-misconfiguration`** - Detects JWT verification and cookie/session settings that fail open in Node: jwt.decode used as if it verified, verify without an algorithms allowlist, secrets from a default or empty env var, and cookies missing HttpOnly, Secure or SameSite on a session credential.
  <br>CWE: ["CWE-347","CWE-614","CWE-1004"]
- **`js-nosql-injection-and-mass-assignment`** - Detects request objects passed straight into a database query or model write in Node: a body value used as a query operand so an attacker can inject $gt/$ne/$where, and req.body spread into a create or update so undeclared fields such as role or tenantId persist.
  <br>CWE: ["CWE-943","CWE-915"]
- **`js-prototype-pollution`** - Detects recursive merge, clone, or property assignment driven by attacker- controlled keys, letting __proto__, constructor or prototype reach Object.prototype.
  <br>CWE: ["CWE-1321"]
- **`js-regex-and-parser-dos`** - Detects denial of service reachable from a single request in Node's single- threaded model: catastrophic regex backtracking on user input, a regex built from user input, unbounded body or upload size, and synchronous CPU-heavy work on the event loop.
  <br>CWE: ["CWE-1333","CWE-400"]
- **`js-server-side-injection-and-parsing`** - Detects three server-side Node sink families the frontend-leaning lane otherwise underweights: raw SQL built by string concatenation and passed to a driver/query-builder escape hatch (sequelize.query, knex.raw, pg/mysql .query), untrusted bytes passed to a code-capable deserializer (node-serialize unserialize and friends, the _$$ND_FUNC$$_ RCE gadget), and XML parsed with external-entity expansion enabled (libxmljs noent, xml2js/expat) for XXE.
  <br>CWE: ["CWE-89","CWE-502","CWE-611"]
- **`js-unsafe-dynamic-code-execution`** - Detects dynamic code execution reachable from input: eval, new Function, the vm/vm2 modules, string-valued setTimeout/setInterval, dynamic require/import of a computed path, and build-time transforms such as Babel or a JSX compiler applied to user-supplied source.
  <br>CWE: ["CWE-94","CWE-95"]
- **`nodejs-path-traversal-file-serve`** - Detects Node file reads, static serving, and archive extraction where the path derives from input: path.join/resolve with a request value, res.sendFile, express.static with a user-built root, and zip/tar extraction without per-entry validation.
  <br>CWE: ["CWE-22","CWE-23"]
- **`oauth-flow-abuse`** - OAuth 2.0 / OIDC authorization-code and implicit flow abuse: redirect_uri validation bypass (prefix/substring/subdomain/open-redirect chaining that exfiltrates the code), missing or replayable state (login CSRF / code injection), missing PKCE on a public client, implicit flow leaking tokens in the URL fragment, authorization-code reuse, and scope escalation.
  <br>CWE: ["CWE-287", "CWE-1275"]
- **`react-unsanitized-html-injection`** - Detects HTML injected into the DOM without sanitisation in front-end code: dangerouslySetInnerHTML, v-html, innerHTML/outerHTML, insertAdjacentHTML, document.write, and Angular bypassSecurityTrustHtml.
  <br>CWE: ["CWE-79","CWE-80"]
- **`second-order-injection`** - Stored/second-order injection: an attacker value is written to a store by endpoint A (a profile field, a name, a saved search, a filename, an imported row) where it looks inert, then READ BACK by endpoint B and concatenated into a dangerous sink (SQL, OS command, LDAP, a log/search query, a template).
  <br>CWE: ["CWE-89"]
- **`ssrf-revalidation-fails-open`** - An SSRF defense that validates the URL up front but whose AFTER-connection re-check (the part that actually stops redirects and DNS rebinding) silently fails open: the peer-IP check is wrapped in a bare except that swallows the introspection error, or it depends on connection/stream state that is not guaranteed, or only the original URL is validated while redirects are followed.
  <br>CWE: ["CWE-918","CWE-703","CWE-670"]
- **`websocket-server-missing-origin-auth`** - WebSocket SERVER code that accepts connections without validating Origin or authenticating the client, and/or trusts the message payload as a source of truth (routing/DB/DOM sinks).
  <br>CWE: ["CWE-346", "CWE-306", "CWE-345"]

<!-- END GENERATED CATALOG -->

---

68 shipped patterns across 14 lanes.
