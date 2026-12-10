---
name: ruby-sql-string-interpolation
description: >-
  SQL injection in Rails/Ruby built by string interpolation instead of bound
  parameters: `where("... #{x}")`, `find_by_sql`, and the column-name methods
  (order/pluck/group/select) that take attacker input with no allowlist.
version: "1.0.0"
status: "active"
reviewer_lane: "ruby-reviewer"
cwe: ["CWE-89"]
applicable_languages: ["ruby"]
applicable_frameworks: ["rails", "sinatra", "activerecord", "sequel"]
applicable_repos: ["all"]
provenance: "generic"
---

# SQL injection via Ruby/Rails string interpolation

## What This Checks

ActiveRecord is safe only when values are **bound**. This finds the string form:

- `where("name = '#{params[:q]}'")`, `where("id = " + params[:id])`
- `find_by_sql("SELECT ... #{x}")`, `exists?(["... #{x}"])`
- `connection.execute("... #{x}")`, `exec_query`, `sanitize_sql_for_*` misuse
- Column-name sinks that **cannot** be bound: `order(params[:sort])`,
  `pluck(params[:col])`, `group(params[:g])`, `select(params[:f])`,
  `joins(params[:j])` - these need an explicit allowlist; its absence is the bug.

## Detection Pattern

```bash
grep -rnE '\.where\(\s*["'"'"'][^?]*#\{' --include='*.rb' app lib
grep -rnE '\.where\(\s*["'"'"'].*["'"'"']\s*\+' --include='*.rb' app lib
grep -rnE 'find_by_sql\(|connection\.execute\(|exec_query\(' --include='*.rb' app lib
grep -rnE '\.(order|pluck|group|select|reorder)\(\s*params' --include='*.rb' app lib
```

## Heuristics
- `where(col: x)` and `where("col = ?", x)` / `where("col = :n", n: x)` are SAFE.
- `order`/`pluck`/`group`/`select` take column names; a `params`-derived value
  there is injectable and must map through an allowlist hash (`{"date"=>"created_at"}`).
- An id coerced with `.to_i` before reaching a string is safe; a look-alike string is not.

## False Positive Guidance
- Fully static SQL, or interpolation of a value already constrained to an enum /
  allowlisted column, is safe - cite the allowlist.
- Constants and `Rails.env`-style interpolation are not attacker-controlled.

## Remediation Template
Bind every value: `where("name = ?", params[:q])` or `where(name: params[:q])`.
For sort/column inputs, map through an explicit allowlist and interpolate only the
mapped column, never the raw param.

## References
- CWE-89: SQL Injection
- Rails SQL Injection Guide (rails-sqli.org); Brakeman `SQL` warning
