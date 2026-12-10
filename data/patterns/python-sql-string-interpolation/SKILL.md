---
name: python-sql-string-interpolation
description: >-
  Detects SQL built by string interpolation in Python rather than parameter
  binding: f-strings or concatenation into cursor.execute, SQLAlchemy text(),
  Django raw()/extra(), or asyncpg. Includes the ORM escape hatches that
  bypass otherwise-safe query building.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "python-reviewer"
cwe: ["CWE-89"]
applicable_languages: ["python"]
applicable_frameworks: ["django","flask","fastapi","sqlalchemy","psycopg2","asyncpg","pymysql"]
applicable_repos: ["all"]
---

# SQL injection via Python string interpolation

## What This Checks

- `cursor.execute(f"...")` / `% ` / `.format()` / `+` concatenation
- `sqlalchemy.text(f"...")` and `engine.execute` with an interpolated string
- Django `.raw()`, `.extra()`, `RawSQL()` with interpolated values
- `asyncpg`/`psycopg` where the driver's own `$1`/`%s` binding is bypassed
- Interpolated **identifiers**: table, column, `ORDER BY`, `LIMIT`, direction

## Detection Pattern

```bash
grep -rnE '\.execute\(\s*f["\']' --include='*.py' .
grep -rnE 'text\(\s*f["\']|\.raw\(\s*f["\']|\.extra\(' --include='*.py' .
grep -rnE '\.execute\([^,)]*(\+|%|\.format\()' --include='*.py' .
```

## Heuristics

- Passing a tuple as the second argument to `execute` is binding; interpolating
  into the first argument is not. Both can appear on the same line - read
  carefully which values went where.
- `ORDER BY {col}` and `LIMIT {n}` cannot be parameter-bound in most drivers,
  so they are usually the real injection point in otherwise-clean code. They
  need an allowlist.
- An ORM in use elsewhere is not a control. Find the escape hatches.
- A value that is an `int` **at the sink** is safe; a value that is a string
  which merely looks numeric is not. Check the coercion, not the variable name.

## False Positive Guidance

- Fully static SQL with no interpolation is safe.
- Interpolation of a value already constrained to an enum or validated against
  an allowlist of column names is safe - cite the allowlist.
- Migration scripts and admin one-offs not reachable from a request are Low.

## Remediation Template

Bind every value as a parameter. For identifiers and sort direction, map the
input through an explicit allowlist dict and interpolate only the mapped value -
never the raw input. In SQLAlchemy use bound params
(`text("... WHERE id = :id"), {"id": id}`), and in Django prefer the queryset
API over `raw`/`extra`.

## References

- CWE-89: SQL Injection
- SQLAlchemy textual SQL and bound parameter documentation
- Django docs: performing raw SQL queries, and its SQL-injection warning
