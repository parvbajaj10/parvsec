---
name: ruby-mass-assignment-strong-params
description: >-
  Mass assignment in Rails where a request hash is bound to a model without a
  fixed strong-parameters allowlist - permit!, Model.new(params[:x]),
  update(params[:x]), or a dynamic .permit(keys) - letting an attacker set
  privileged columns (role, admin, approved, balance).
version: "1.0.0"
status: "active"
reviewer_lane: "ruby-reviewer"
cwe: ["CWE-915"]
applicable_languages: ["ruby"]
applicable_frameworks: ["rails", "activerecord"]
applicable_repos: ["all"]
provenance: "generic"
---

# Rails mass assignment / strong-params bypass

## What This Checks

A request hash reaches a model create/update without a **fixed** allowlist, so
the client can set columns the form never exposed.

- `params.permit!` (permits everything)
- `Model.new(params[:user])`, `Model.create(params[:user])` (no `.permit`)
- `record.update(params[:user])`, `update_attributes(params[...])`,
  `assign_attributes(params[...])`
- `params.require(:u).permit(*params[:u].keys)` / `.permit(user_params.keys)`
  (allowlist derived from attacker input = no allowlist)

## Detection Pattern

```bash
grep -rnE 'params\.permit!|\.permit\(\s*\*?[a-z_]*params' --include='*.rb' app
grep -rnE '\b(new|create|create!|update|update!|update_attributes|assign_attributes)\(\s*params\[' --include='*.rb' app
```

## Heuristics
- Escalation columns make it high severity: `role`, `admin`, `is_admin`,
  `approved`, `verified`, `confirmed`, `account_id`, `user_id`, `balance`, `type`
  (STI), `owner_id`.
- Nested attributes (`accepts_nested_attributes_for`) widen the reachable set.
- `attr_accessible`/`attr_protected` are legacy (Rails ≤4) - their absence in a
  legacy app is the finding.

## False Positive Guidance
- `params.require(:user).permit(:name, :email)` with a static list is SAFE.
- The model has no sensitive columns and no callbacks that trust the extra keys.
- A serializer/form object mediates and re-allowlists.

## Remediation Template
Always `params.require(:model).permit(:explicit, :columns)`. Never permit a
key set derived from the request. Set privileged columns server-side from the
authenticated context, never from the params hash.

## References
- CWE-915: Improperly Controlled Modification of Object Attributes
- Rails Security Guide - Mass Assignment; Brakeman `MassAssignment`
