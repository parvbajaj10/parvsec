---
name: second-order-injection
description: >-
  Stored/second-order injection: an attacker value is written to a store by
  endpoint A (a profile field, a name, a saved search, a filename, an imported
  row) where it looks inert, then READ BACK by endpoint B and concatenated into a
  dangerous sink (SQL, OS command, LDAP, a log/search query, a template). Because
  the taint source and the sink live in different requests and files, single-pass
  and diff-based scanners routinely miss it. The tell is a table/field written by
  one path and read into a sink by another.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "java-kotlin-reviewer"
also_lanes: ["python-reviewer", "typescript-react-reviewer"]
language_agnostic: true
cwe: ["CWE-89"]
applicable_languages: ["java", "kotlin", "python", "javascript", "typescript", "go", "ruby"]
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# Second-order (stored) injection

## What This Checks

Injection where the tainted value does not flow source-to-sink within one request.
Instead:

1. **Writer path (endpoint A):** user input is stored - `INSERT`/`UPDATE` into a
   column, a document field, a cache key, a filename, a queued message. At the
   write it is usually parameterized/escaped, so the writer looks safe in isolation.
2. **Reader path (endpoint B, often another controller/service/file):** that stored
   value is later `SELECT`ed and then INTERPOLATED into a sink - a dynamic SQL
   string, a shell command, an LDAP filter, an `ORDER BY`/identifier, a search DSL,
   or a server-side template - trusting it because "it came from our own DB".

The classic scanner miss: taint tracking resets at the DB boundary. The stored
value is attacker-controlled the moment it is read back, but the reader treats DB
data as trusted. The bug is the ASYMMETRY: safe write, unsafe read of the same field.

## Detection Pattern

```bash
# 1. Enumerate columns/fields that receive user input on a WRITE path.
grep -rniE 'INSERT INTO|UPDATE .* SET|save\(|create\(|\.insert\(|persist\(|setName|update\(' \
  --include='*.java' --include='*.kt' --include='*.py' --include='*.js' \
  --include='*.ts' --include='*.rb' --include='*.go' .
# 2. Find sinks built by CONCATENATION rather than binding (the read-back danger).
grep -rniE '"SELECT .*"\s*\+|f"SELECT|%s.*%|format\(.*SELECT|StringBuilder.*(SELECT|WHERE)|\
\.raw\(|\.extra\(|createQuery\(".*\+|"\s*\+\s*\w+\s*\+\s*"|ORDER BY " \?\+' \
  --include='*.java' --include='*.kt' --include='*.py' --include='*.js' \
  --include='*.ts' --include='*.rb' --include='*.go' .
# 3. THE CORRELATION STEP - grep the shared table/field name across BOTH paths.
#    For each column written in step 1, grep its name and see if a reader in step 2
#    concatenates it. A name that appears in an INSERT/UPDATE in file X and inside a
#    concatenated query/command in file Y is the second-order candidate.
grep -rniE '\b(username|display_name|email|hostname|filename|search_term|tag|\
label|tenant|role|note|description|ref|slug)\b' \
  --include='*.java' --include='*.kt' --include='*.py' --include='*.js' \
  --include='*.ts' --include='*.rb' .
```

## Heuristics

- Do not judge a write and a read in isolation. The method is: list user-writable
  fields, then for EACH field name grep every place it is read back, then ask "is
  any read path a concatenated sink?" The cross-file, cross-endpoint hop is the
  whole point.
- DB-sourced values are NOT trusted input once a user could have written them.
  "It's from our own database" is the exact rationalization that produces this bug.
- Common carriers: a `username`/`display_name` later used in a raw query or log
  search, a saved `search`/`filter` string replayed into a query builder, a stored
  `filename` reused in a shell command or path, an imported CSV row rendered into a
  template, an LDAP `cn` written then used in a filter.
- The sink is frequently an ORM escape hatch (`.raw`, `.extra`, `createQuery` with
  `+`, `session.execute(text(...))`) - see the 2-hop taint rule in the reviewer.
- Reachability: confirm endpoint A actually stores the raw value (not a sanitized
  derivative) and endpoint B reads THAT column into THAT sink. A stored hash or an
  enum-validated field is not a carrier.

## False Positive Guidance

- The reader binds the stored value as a parameter (`?`, `:name`, bound arg) rather
  than concatenating it - parameterization at the read closes it, even second-order.
- The field is constrained at write time to a safe domain (enum, integer, UUID,
  validated allowlist) so no injection metacharacters can be stored.
- The stored value is transformed before the sink (hashed, encoded, re-validated at
  read) such that the sink never sees raw attacker bytes.
- Writer and reader operate on genuinely different fields that merely share a
  similar name - confirm it is the SAME column/path, not a name collision.

## Remediation Template

Treat every value read from storage as untrusted at the point of use.
Parameterize/bind at the READ sink exactly as you would a first-order request
value; never concatenate a stored field into SQL/command/LDAP/template strings.
Where an identifier (column, `ORDER BY`, table) must be dynamic, resolve it through
a fixed allowlist. Validate and normalize at write time as defense in depth, but do
not rely on it as the only control - the sink must be safe on its own.

## References

- CWE-89: SQL Injection (second-order); related CWE-77/CWE-78 (command), CWE-90 (LDAP), CWE-943 (NoSQL)
- OWASP Testing Guide WSTG-INPV (stored/second-order injection); "second order SQL injection"
