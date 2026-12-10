---
name: approval-gate-implemented-but-not-wired
description: >-
  Detects a human-approval, step-up or out-of-band confirmation flow that
  exists in the codebase but is never reachable from the caller that performs
  the sensitive action - while documentation, tool metadata or an API response
  advertises the gate as enforced. The gap between the claimed control and the
  wired control is the vulnerability.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "api-authz-reviewer"
cwe: ["CWE-841","CWE-863"]
applicable_languages: ["*"]
language_agnostic: true   # logic defect, not syntax-bound
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# Approval gate implemented but not wired

## What This Checks

A sensitive action - money movement, permission grant, data export, account
change - where **all** of these hold:

1. An approval / step-up / confirmation mechanism exists in the code
   (a service, a pending state, a push notification, an OTP challenge).
2. The handler that actually performs the action does **not** call it.
3. Something asserts the gate is active: a docstring, a capability
   advertisement, a tool description, a config flag, a README, or an API field
   like `"requires_approval": true` / `"money_can_leave": false`.

The third condition is what makes this high severity rather than a missing
feature. A reviewer, an operator, or an autonomous caller reads the assertion
and reasons about blast radius using a control that does not run.

## Detection Pattern

```bash
# 1. find the approval machinery
grep -rniE 'approval|approve|pending|step_?up|confirm|otp|challenge|two_?factor' \
     --include='*.py' --include='*.kt' --include='*.java' --include='*.ts' .
# 2. find the sensitive handlers
grep -rniE 'withdraw|transfer|payout|refund|disburse|delete_account|grant_role' .
# 3. the finding is in the difference
```

For each approval symbol, list its callers. **A symbol whose only references are
its own definition, its tests, and an import is dead code.** Then check whether
the sensitive handler advertises the gate anywhere.

## Heuristics

- Search for the capability claim explicitly: tool/function descriptions, MCP
  tool metadata, OpenAPI descriptions, feature flags, and any boolean literal
  named like a safety property. A hardcoded `False`/`True` safety claim next to
  an unguarded handler is the strongest evidence in this pattern.
- "Approval happens upstream" is a claim to verify, not accept. Find the
  upstream enforcement or mark the control unverified.
- A gate applied to one variant of an operation and not its sibling (v1 vs v2,
  `withdraw` vs `internal_transfer`) is the same defect - compare siblings.
- Dead-code approval flows often appear alongside a partially-built design doc.
  Cite the doc's claim and the code's behaviour side by side.

## False Positive Guidance

- If the gate is enforced upstream and you can cite the enforcing code or a
  verified gateway policy, this is not a finding - record it as a compensating
  control.
- A deliberately unguarded low-value action is out of scope; severity follows
  the value of the action, not the presence of dead code.
- Feature-flagged rollout where the flag is on in production is not this
  pattern - verify the production value rather than the default.

## Remediation Template

Wire the existing gate into the handler, or delete the mechanism and correct
every claim that says it exists. Leaving both in place is the worst outcome: it
misleads the next reviewer. Add a test asserting the sensitive handler cannot
complete without the approval step, so the wiring cannot regress silently.

## References

- CWE-841: Improper Enforcement of Behavioral Workflow
- CWE-863: Incorrect Authorization
- OWASP API Security Top 10: API5 (Broken Function Level Authorization)
