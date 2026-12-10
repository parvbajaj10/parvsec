---
name: business-logic-parameter-tampering
description: >-
  Live business-logic abuse where the request is syntactically valid but
  semantically illegitimate: negative or fractional quantities, client-supplied
  prices/discounts, currency or step skipping in a multi-step flow, coupon and
  referral stacking, and race conditions on limited resources. No injection -
  the app enforces the wrong rule, or no rule, on values it should recompute.
version: "1.0.0"
status: "active"
cwe: ["CWE-840", "CWE-799", "CWE-841", "CWE-472"]
reviewer_lane: "blackbox-web-reviewer"
also_lanes: ["api-authz-reviewer"]
applicable_languages: ["*"]
language_agnostic: true
applicable_frameworks: ["*"]
applicable_repos: ["all"]
provenance: "generic"
---

# Business-logic and parameter tampering

## What This Checks

The request is well-formed and authenticated, but the *value* or *sequence*
breaks a rule the server should enforce and does not. Common shapes:

- **Value tampering** - client sends `price`, `total`, `discount`, `currency`,
  `shippingCost`, `points` that the server trusts instead of recomputing.
- **Sign / range abuse** - negative quantity credits the account; a huge quantity
  overflows or underflows; fractional where only integers make sense.
- **Step / state skipping** - jumping straight to the "confirm" or "paid" step of
  a multi-step workflow, or replaying a completed step (a state-machine bypass).
- **Promo / limit stacking** - applying one coupon N times, combining exclusive
  offers, reusing a single-use token.
- **Race on a limit** - firing concurrent requests to spend the same balance /
  redeem the same voucher twice (TOCTOU on a check-then-act).

## How To Test

```
# Value tampering: does the server recompute price, or trust the body?
curl -sS -X POST -H "Authorization: Bearer $PARVSEC_CRED_USER_A" \
  -H 'Content-Type: application/json' \
  -d '{"itemId":"SKU1","quantity":1,"price":0.01}' \
  https://app.example.com/api/v1/cart/checkout        # honored price = finding

# Negative quantity (refund/credit abuse):
#   {"itemId":"SKU1","quantity":-5}   → does balance go UP?

# Step skip: POST the final "confirm"/"complete" step without the prerequisite steps.

# Limit race (TOCTOU): send the same "redeem" / "withdraw" request concurrently
#   and check whether the limited resource is consumed more than once.
#   Keep concurrency low (a handful) - this is a correctness probe, NOT load.
```

## The differential that proves it

Every finding is expected-vs-actual on the *business outcome*, not just a status
code:

```
value:  checkout price=0.01 → order total $0.01 (expected: server price $49.99)
sign:   quantity=-5         → account credited (expected: 400 validation error)
race:   2× concurrent redeem of a single-use $20 voucher → $40 credited (expected: one)
step:   POST /confirm without /pay → order marked paid (expected: 409 wrong state)
```

Prove it with the observed side effect (the order total, the new balance) taken
at minimum proof - do not repeat to accumulate value.

## Heuristics

- Anything the client *could* recompute and the server *should* - price, tax,
  totals, points, expiry - is a tampering candidate; the test is whether the
  server recomputes or trusts.
- Idempotency keys that are absent or not enforced turn a single action into a
  replayable one; missing idempotency on money movement is a finding on its own.
- The race window is a check-then-act on a shared counter - a low-concurrency
  burst is enough to demonstrate; you never need volume.
- Negative/zero/overflow inputs are cheap and catch a surprising amount.

## False Positive Guidance

- The server recomputes the value and ignores the client field (send a wrong
  price and confirm the real one is charged) - correct behaviour.
- Validation rejects the out-of-range/negative value (`400`/`422`).
- The "race" is actually serialized by a DB constraint / unique idempotency key -
  the double attempt cleanly fails the second time. That is the control working.
- A discount legitimately stacks per the documented promo rules (check pack §13,
  not an assumption).

## Remediation Template

Recompute every security- or money-relevant value server-side from trusted
sources; never trust client-sent prices/totals/discounts. Validate ranges and
signs. Enforce the workflow state machine server-side so steps cannot be skipped
or replayed. Make money-movement and redemption idempotent (enforced idempotency
key) and guard limited resources with an atomic check-and-decrement (DB
constraint / row lock), not a read-then-write.

## Evidence & scope

`evidence_type: http` showing the tampered request and the resulting business
outcome. This class can move real money or inventory - stay within pack §3 PoC
depth, keep any race probe to minimal concurrency (never a load test - volumetric
testing is prohibited), and take the minimum proof rather than repeating for
effect.

## References

- CWE-840: Business Logic Errors
- CWE-799: Improper Control of Interaction Frequency
- CWE-841: Improper Enforcement of Behavioral Workflow
- OWASP API Security Top 10 - API6:2023 Unrestricted Access to Sensitive Business Flows
