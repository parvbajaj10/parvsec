---
artifact: accepted-risk-patterns
schema_version: "2.0"
---

# Accepted risk patterns

Only entries under `## Active Patterns` are parsed. Everything above is prose.

Each entry suppresses matching findings in the dedup phase. Be specific - a
loose pattern silently hides real bugs.

## Active Patterns

<!-- Format:
### <short-name>
- **cwe:** CWE-NNN
- **scope:** file glob, host, or endpoint pattern this applies to
- **reason:** why it is accepted
- **accepted_by:** who signed off
- **expires:** YYYY-MM-DD (re-review date; omit for permanent)
-->
