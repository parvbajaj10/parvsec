---
name: prod-skip-final-snapshot
description: >-
  Detects production RDS / Aurora resources with `skip_final_snapshot = true`.
  This setting means the DB is destroyable without a recovery artefact -
  routine tofu apply or a merge mistake can silently drop the cluster with no
  way back. Mirrors stf scan findings
  (projects/<service>/<environment>/rds.tf across multiple instances).
version: "1.0.0"
status: "active"
cwe: ["CWE-1188"]
reviewer_lane: "terraform-reviewer"
provenance: "generic"
applicable_languages: ["hcl", "terraform"]
applicable_frameworks: ["terraform", "opentofu"]
---

# Production RDS - skip_final_snapshot audit

## Trigger

Any of:
- File path matches `projects/*/prod-*/*.tf` OR `projects/*/production*/*.tf`
- Resource `aws_db_instance` or `aws_rds_cluster` with `skip_final_snapshot = true`
  in a non-test, non-module path
- Provider default accepted without explicit `final_snapshot_identifier`

## Finding template

- **Vulnerability class**: Unsafe destruction of production stateful resource
- **CWE**: CWE-1188 (insecure default)
- **Technical severity**: medium (availability)
- **Operational priority**: `recurring_pattern` if a prior SEC ticket touched
  the same module; else `novel`.

## Verification steps

1. Confirm the resource is a production RDS (file path or tag includes
   `prod-`, `production`, `perf`, or the workspace/project is flagged
   production in `var.environment`).
2. Confirm `skip_final_snapshot = true` OR the attribute is absent AND the
   provider default is `true` (AWS provider default is `true` until set
   otherwise).
3. Confirm no compensating control - e.g. automated snapshot via a scheduled
   EventBridge job with retention, or Aurora backtrack enabled.

## Remediation skeleton

```hcl
resource "aws_db_instance" "prod" {
  # ...
  skip_final_snapshot        = false
  final_snapshot_identifier  = "${var.identifier}-final-${formatdate("YYYYMMDD-hhmm", timestamp())}"
  deletion_protection        = true
  backup_retention_period    = 14
}
```

## Exclusions (safe / FP)

- `projects/*/nonprod-*` or `projects/*/sandbox-*` files - acceptable.
- Scratch / ephemeral test clusters in `modules/*/examples/`.
- Clusters with `lifecycle { prevent_destroy = true }` explicitly set.
