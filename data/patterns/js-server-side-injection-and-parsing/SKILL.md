---
name: js-server-side-injection-and-parsing
description: >-
  Detects three server-side Node sink families the frontend-leaning lane
  otherwise underweights: raw SQL built by string concatenation and passed to a
  driver/query-builder escape hatch (sequelize.query, knex.raw, pg/mysql
  .query), untrusted bytes passed to a code-capable deserializer (node-serialize
  unserialize and friends, the _$$ND_FUNC$$_ RCE gadget), and XML parsed with
  external-entity expansion enabled (libxmljs noent, xml2js/expat) for XXE.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "typescript-react-reviewer"
cwe: ["CWE-89","CWE-502","CWE-611"]
applicable_languages: ["javascript","typescript"]
applicable_frameworks: ["express","fastify","hono","nestjs","sequelize","knex","pg","mysql","typeorm","node-serialize","libxmljs","xml2js"]
applicable_repos: ["all"]
---

# Server-side SQLi, deserialization, and XML-entity parsing in Node

This lane reviews Node/Express backends, but its base taxonomy names XSS, path
traversal, and `child_process` while leaving three high-severity server-side
sinks unnamed. This pattern closes that gap. All three are CRITICAL-to-HIGH and
routinely produce RCE or full-table read.

## What This Checks

### 1. SQL injection via a driver/query-builder escape hatch (CWE-89)
Raw SQL assembled with `+` or a template literal from request data, then handed
to a driver. The ORM being "safe" is irrelevant once you reach the raw call:
- `sequelize.query("... " + req.body.x)` / `db.sequelize.query(\`... ${x}\`)`
- `knex.raw("... " + x)` with interpolated input (parameter binding `?`/`:name` is the fix)
- `pool.query("SELECT ... " + x)` / `client.query(\`... ${x}\`)` (node-postgres)
- `connection.query("... " + x)` (mysql/mysql2), `manager.query(...)` (TypeORM)
- **Safe**: parameterised (`query(sql, [values])`, `:named` + `replacements`,
  `knex('t').where({col: x})`, tagged `sql\`\`` from postgres.js).

### 2. Code-capable deserialization of untrusted input (CWE-502)
A value the client controls (uploaded file, cookie, body field) passed to a
deserializer that can reconstruct functions/objects:
- `node-serialize` `unserialize(userBytes)` (RCE via the `_$$ND_FUNC$$_` gadget)
- `serialize-to-js`, `funcster`, `cryo`, `.deserialize(` on untrusted bytes
- **Safe**: `JSON.parse` (data only), a schema-validated parse, HMAC-verified
  payloads deserialized only after the signature checks out.

### 3. XXE via external-entity expansion (CWE-611)
User-supplied XML parsed with entity resolution enabled:
- `libxmljs.parseXml*(xml, { noent: true })` (noent turns entity substitution ON)
- `xml2js` / `node-expat` / `sax` fed untrusted XML with DTD/entity processing
- server-side `@xmldom/xmldom` DOMParser resolving external entities
- **Safe**: entity expansion disabled (default `noent:false`), DTD loading off,
  or a hardened parser. Reachable file-read/SSRF via `SYSTEM`/`file://`/`http://`.

## Detection Pattern

```bash
# 1. raw SQL through a driver escape hatch with concat/interpolation
grep -rnE '\.(query|raw)\(\s*[`"'\''][^`"'\'']*(\+|\$\{)' --include='*.[jt]s' . | grep -viE 'node_modules'
grep -rnE 'sequelize\.query|knex\.raw|\.\$queryRawUnsafe|manager\.query|connection\.query' --include='*.[jt]s' .
# 2. code-capable deserializers on untrusted bytes
grep -rnE 'require\(["'\'']node-serialize|unserialize\(|serialize-to-js|funcster|\bcryo\b' --include='*.[jt]s' .
# 3. XML entity expansion
grep -rnE 'parseXml[A-Za-z]*\(|noent\s*:\s*true|new\s+expat|xml2js|DOMParser\(' --include='*.[jt]s' .
```

## Heuristics
- For SQLi, the tell is a string literal that is not closed before a `+`/`${`
  and reaches `.query(`/`.raw(`. Trace the interpolated value to a request field;
  a fixed internal constant is not a finding.
- `node-serialize.unserialize` is almost never safe on anything a client can
  reach; the library's only reason to exist (serialising functions) is the
  vulnerability. Confirm the bytes are attacker-influenced and file it CRITICAL.
- XXE severity depends on what the entity can reach: local file read
  (`file:///etc/passwd`), SSRF (`http://169.254.169.254/`), or billion-laughs DoS.
  `noent:true` in libxmljs is the single highest-signal token.
- These are server-only. If the file is browser-bundled (no `req`/`fs`/driver
  import), it is out of this pattern.

## False Positive Guidance
- A parameterised call that merely looks close (`query(sql, [x])`,
  `where({col:x})`, `:name` + `replacements`) is SAFE; do not flag it.
- `JSON.parse` is data-only and is not CWE-502 on its own (still validate shape).
- XML parsed with entity expansion OFF (default) is not XXE; confirm the option.
- A deserializer fed a value derived only from a trusted server constant is not
  reachable; require an attacker-controlled source.
