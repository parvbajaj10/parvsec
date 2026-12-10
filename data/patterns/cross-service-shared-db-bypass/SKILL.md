---
name: cross-service-shared-db-bypass
description: >-
  Detects when two or more services share a database but have different
  authorization models. Service A enforces row-level ownership and tenant
  isolation through its API. Service B accesses the same tables directly,
  bypassing A's authorization, audit logging, and business rules.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "cross-service-reviewer"
cwe: ["CWE-863", "CWE-284"]
applicable_languages: ["*"]
language_agnostic: true
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# Cross-service shared database authorization bypass

## What This Checks

Two or more services that connect to the **same database** (same host, same
schema or database name) where:

1. **Service A** (the "owner") exposes a REST/gRPC API with per-request
   authorization: ownership checks, tenant filters, role guards, and audit
   logging on every read and write.
2. **Service B** (the "guest") connects to the same database and reads or writes
   the same tables **directly**, without going through A's API, and without
   equivalent authorization at the query level.

The result: any operation B performs on the shared tables bypasses A's
authorization layer entirely. Row-level ownership checks, tenant isolation,
soft-delete filters, audit events, and business-rule validations that A
enforces at the application layer do not apply to B's direct queries.

## Why It Is Dangerous

- **Authorization bypass.** B can read or modify rows that A's API would deny.
  If B has any user-facing surface (its own API, a background job triggered by
  user input, a message consumer), an attacker can reach A's data through B.

- **Audit gap.** A logs every access. B does not (or logs to a different
  system). Incident response cannot see B's access to A's data.

- **Integrity violation.** A enforces business rules on writes (state machine
  transitions, balance checks, referential integrity beyond FK constraints). B's
  direct writes can violate those rules, leaving the database in a state A does
  not expect.

- **Tenant isolation breach.** A scopes every query with `WHERE tenant_id = ?`.
  B's queries may not include the tenant filter, exposing cross-tenant data.

This is not uncommon in microservice architectures that evolved from a monolith:
the database was shared before the services were split, and the "guest" service
was never migrated to call the "owner" service's API.

## Detection Pattern

### Step 1: Identify shared databases

Compare database connection strings across all services in the manifest:

```bash
# Extract connection strings / DSNs
grep -rniE 'jdbc:|DATABASE_URL|MONGO_URI|connection_string|dsn=|createPool|sqlalchemy\.create_engine' src/ config/ .env*
```

Two services sharing the same host + database name = shared database.

### Step 2: Identify overlapping tables

For each shared database, find the tables each service accesses:

```bash
# ORM entity/model declarations
grep -rniE '@Table|@Entity|@Collection|CREATE TABLE|class.*Model|class.*Schema|table_name' src/

# Raw SQL table references
grep -rniE 'FROM\s+\w+|INSERT INTO\s+\w+|UPDATE\s+\w+|DELETE FROM\s+\w+|JOIN\s+\w+' src/
```

Tables accessed by more than one service are candidates.

### Step 3: Compare authorization models

For each overlapping table, check:

```bash
# Service A: authorization at query level
grep -rniE 'WHERE.*user_id|WHERE.*tenant_id|WHERE.*owner|@Filter|@TenantFilter|current_user' src/

# Service A: audit logging
grep -rniE 'audit|AuditLog|@Audited|event\.publish|log.*access|log.*modify' src/

# Service B: same queries without authorization
grep -rniE 'SELECT.*FROM.*{table}|findAll|find\(\)|aggregate\(\[' src/
```

### Detection triggers

1. **Unscoped reads in B.** Service A always queries `users` with
   `WHERE tenant_id = ?`. Service B queries `users` with no tenant filter.
   Finding.

2. **Direct writes in B.** Service A validates state transitions before updating
   `orders.status`. Service B updates `orders.status` directly via SQL/ORM.
   Finding.

3. **Same DB user.** Both services authenticate to the database as the same user
   (or a user with equivalent grants). No database-level access control
   distinguishes their access. Finding.

4. **Missing audit in B.** Service A emits audit events for every read/write to
   `transactions`. Service B reads `transactions` with no audit trail. Finding
   (audit gap).

5. **No database-level RLS.** The shared database has no row-level security
   policies (PostgreSQL RLS, Oracle VPD). All authorization is at the
   application layer in Service A, and B bypasses it. Finding.

## Evidence Template

For each finding, collect:

| Field | Value |
|:------|:------|
| **Shared database** | Host, database name, product |
| **Overlapping tables** | List of tables both services access |
| **Owner service** | Service A: its API path and authorization checks (file:line) |
| **Guest service** | Service B: its direct query without equivalent checks (file:line) |
| **DB users** | Whether A and B use the same or different database credentials |
| **RLS status** | Whether database-level row security is active on the shared tables |
| **Audit gap** | Whether B's access is logged |
| **Data classification** | PII, financial, credentials, etc. |

## False Positive Guidance

- **Database-level RLS active and covering the relevant tables.** If PostgreSQL
  RLS or equivalent is enabled, and policies are defined for every shared table,
  and each service connects as a different database user with role-specific
  policies, the application-layer bypass is compensated. Not a finding (note it
  as a compensating control).

- **B has equivalent application-layer authorization.** If Service B
  independently implements the same ownership/tenant checks before querying the
  shared tables, there is no bypass. Verify the checks are equivalent, not just
  present.

- **Read-only aggregate access.** If Service B only reads aggregate statistics
  (COUNT, SUM, AVG) without exposing individual rows, and the aggregates
  contain no PII or tenant-specific data, severity is informational. Consider
  skipping.

- **B is a data pipeline / ETL with no user-facing surface.** If B is a batch
  job with no API, no message consumer, and no way for user input to influence
  its queries, the bypass is not directly exploitable. Lower severity to medium.
  Still file if the data is highly sensitive.

- **Separate database users with table-level grants.** If B's database user has
  SELECT-only grants on the tables it needs, and no grants on tables it should
  not access, the risk is reduced (no write bypass, limited read scope). Lower
  severity. Still file if B's SELECT scope is broader than its business need.

## Remediation Template

1. **Preferred: eliminate the shared database.** Give each service its own
   database (or schema with isolated credentials). Service B calls Service A's
   API when it needs A's data. This is the only approach that fully preserves
   A's authorization, audit, and business-rule enforcement.

2. **If shared access is architecturally required:**
   - **Enable database-level RLS.** Define row-level security policies on every
     shared table. Each service connects as a different database user, and
     policies enforce tenant/ownership scoping per user.
   - **Restrict grants.** B's database user should have the minimum grants
     needed (SELECT on specific tables, no INSERT/UPDATE/DELETE unless justified).
   - **Add audit triggers.** Database-level audit triggers on the shared tables
     ensure B's access is logged even if B does not emit application-level events.

3. **Read replicas for analytics.** If B only needs read access for reporting or
   analytics, provision a read replica with a restricted database user. This
   prevents write bypasses and can enforce column-level masking.

4. **API-first migration.** For services that evolved from a monolith, plan a
   migration to API-mediated access. Prioritize tables containing PII, financial
   data, or access-control state.

## Operational Priority

- `recurring_pattern` when the shared-database anti-pattern appears across
  multiple service pairs in the same deployment.
- `live_incident` when Service B has a user-facing surface (API, webhook, message
  consumer) that allows attacker-influenced queries to the shared tables.

## References

- CWE-863: Incorrect Authorization
- CWE-284: Improper Access Control
- CWE-1257: Improper Access Control Applied to Mirrored or Alternative Interface
