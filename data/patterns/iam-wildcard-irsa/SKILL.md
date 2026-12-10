---
name: iam-wildcard-irsa
description: >-
  Detects IAM policies (inline or managed) used by IRSA roles, Lambda
  execution roles, or EC2 instance profiles that grant `"Action": "*"`,
  `"Resource": "*"`, or specific wildcards like `s3:*` / `kms:*` /
  `secretsmanager:*` on production accounts. Grounded in the common Terraform anti-pattern of an
  ClickHouse service-account IRSA policy granting `s3:*` on a production
  data bucket. Surfaced by `terraform-reviewer` with the `TFR-` finding
  prefix.
version: "1.0.0"
status: "active"
cwe: ["CWE-250", "CWE-269"]
reviewer_lane: "terraform-reviewer"
provenance: "generic"
applicable_languages: ["hcl", "terraform"]
applicable_frameworks: ["terraform", "opentofu"]
---

# IAM wildcard audit - IRSA / Lambda / EC2 roles

## Trigger

`aws_iam_policy_document` or inline policy that is attached to any of:
- `aws_iam_role` whose assume-role policy trusts `pods.eks.amazonaws.com`, an
  OIDC provider (`Federated`), or `lambda.amazonaws.com` / `ec2.amazonaws.com`
- An `aws_iam_instance_profile`

...and whose `actions` or `resources` contain wildcard characters OR whose
`Action` matches a high-blast-radius service prefix with `*`.

## Grep patterns

```
# Broad wildcards
actions\s*=\s*\[\s*"\*"\s*\]
resources\s*=\s*\[\s*"\*"\s*\]

# Service-scoped high-blast wildcards
"kms:\*"
"s3:\*"
"secretsmanager:\*"
"ec2:\*"
"iam:\*"
"dynamodb:\*"
"sts:AssumeRole\*"  # usually fine, but watch for *AssumeRole*
```

## Verification

For every match, trace:
1. **Principal** - which workload receives this policy? (IRSA → which
   service account → which pod / helm release)
2. **Scope** - is the resource list restricted by `condition` (e.g.
   `StringEquals`, `ArnLike`)? Even `"Resource": "*"` is OK if a
   condition block enforces a tenant/tag/prefix restriction.
3. **Environment** - production accounts have the widest blast radius.

## Finding template

- **Severity**:
  - `high` if prod + no condition + full service wildcard (`kms:*`, `s3:*`)
  - `medium` if prod + action wildcard but scoped resource
  - `low` if nonprod
- **Remediation**: replace the wildcard with the minimum action set the
  workload actually calls. For KMS, prefer `Decrypt` / `GenerateDataKey` only
  on specific key ARNs. For S3, prefer `GetObject` / `PutObject` on a specific
  bucket prefix. For secretsmanager, prefer `GetSecretValue` on specific
  secret ARNs.

## Remediation skeleton

```hcl
data "aws_iam_policy_document" "service_least_privilege" {
  statement {
    actions = [
      "s3:GetObject",
      "s3:PutObject",
    ]
    resources = ["${aws_s3_bucket.service_data.arn}/*"]
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}
```

## False positives

- AWS-managed policies (`aws_iam_managed_policy` data sources) are out of
  scope - we can't edit them.
- Read-only audit roles used by security tooling.
- Cross-account assume-role with explicit `ExternalId` condition.
