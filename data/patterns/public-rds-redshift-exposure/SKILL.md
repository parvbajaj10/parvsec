---
name: public-rds-redshift-exposure
description: >-
  Detects RDS instances, Aurora clusters, and Redshift clusters configured with
  `publicly_accessible = true`, or placed in public subnets, or with
  `encrypted = false`. Mirrors the pattern found in stf scan
  (projects/<service>/<environment>/redshift.tf) where the analytics cluster was
  publicly reachable + unencrypted + on public subnets simultaneously.
version: "1.0.0"
status: "active"
cwe: ["CWE-284", "CWE-311"]
reviewer_lane: "terraform-reviewer"
provenance: "generic"
applicable_languages: ["hcl", "terraform"]
applicable_frameworks: ["terraform", "opentofu"]
---

# Public RDS / Redshift exposure audit

When scanning a Terraform repository, grep for the three combinable weaknesses
below. A resource matching TWO OR MORE of the sub-patterns is a confirmable
finding; a single sub-pattern is medium-confidence.

## Sub-patterns

> **Detection note.** HCL resource blocks span multiple lines, so a single-line
> regex like `aws_redshift_cluster.*publicly_accessible` will MISS the common
> case where the resource declaration and the risky attribute are several
> lines apart. Use one of these two block-aware approaches:
>
> - **`rg --multiline -U`** with a non-greedy capture across the resource
>   block (works for small files), or
> - **`rg` the attribute alone**, then for every hit `Read` the surrounding
>   ±40 lines and confirm it is inside one of the listed `resource "..."`
>   blocks. This is the recommended path for large Terraform trees.

### A. Publicly accessible database

Risky attributes (look for in any `aws_db_instance`, `aws_redshift_cluster`,
or `aws_rds_cluster_instance` block):

```
publicly_accessible = true
```

`rg -n 'publicly_accessible\s*=\s*true' stf/` then walk each hit back to the
enclosing `resource "<type>"` block and confirm the type is one of the three
above.

Expected safe state: `publicly_accessible = false`, VPC-only via security
groups, no 0.0.0.0/0 ingress on the DB port.

### B. Encryption-at-rest disabled or missing

```
aws_db_instance.*encrypted\s*=\s*false
aws_redshift_cluster.*encrypted\s*=\s*false
storage_encrypted\s*=\s*false
```

Also flag resources that do not set `storage_encrypted` / `encrypted` at all -
the default is false for many older AWS resources.

### C. Public subnet placement

Look at `subnet_ids` for a DB / Redshift cluster. Trace the referenced subnets
and check whether they are public (map_public_ip_on_launch = true, route via
an IGW) or private (route via NAT / no public IP). Common indicator:

```
subnet_ids\s*=\s*.*public_subnets
```

### D. Weak default master username

```
master_username\s*=\s*"(admin|postgres|mysql|root|redshiftmaster)"
```

Predictable master usernames shift the attacker's problem from user-guessing
to password-guessing only.

### E. Broad CIDR allowlists in the attached security group

Scan any `aws_security_group` referenced by the cluster for rules with `/16`
or broader, or any public-range CIDRs. Allowlists of 6+ large CIDRs usually
indicate drift ("we keep adding ranges until it works").

## False-positive rules

- `data.aws_db_instance` (data source, not a resource) - ignore.
- Deliberate test fixtures under `modules/*/test/` or `examples/`.
- Temporarily-disabled resources with `count = 0` or `for_each = {}`.

## Remediation skeleton

```hcl
resource "aws_redshift_cluster" "analytics" {
  publicly_accessible = false
  encrypted           = true
  kms_key_id          = aws_kms_key.redshift.arn
  subnet_ids          = module.vpc.private_subnets
  master_username     = var.master_username  # non-default
  vpc_security_group_ids = [aws_security_group.redshift_private.id]
}
```

Plus a separate `aws_security_group` that only permits access from the
application VPC CIDR blocks.
