---
name: check-then-act-race-on-limit
description: >-
  Detects non-atomic check-then-act on a spend cap, quota, balance, coupon,
  stock count or rate limit, where the enforcing read and the recording write
  are separated by an await, I/O call or lock-free gap. Concurrent requests on
  the same subject each pass the check and the limit is exceeded by up to N
  times.
version: "1.0.0"
status: "active"
provenance: "generic"
reviewer_lane: "api-authz-reviewer"
cwe: ["CWE-362","CWE-367"]
applicable_languages: ["*"]
language_agnostic: true   # logic defect, not syntax-bound
applicable_frameworks: ["*"]
applicable_repos: ["all"]
---

# Check-then-act race on a limit or quota

## What This Checks

The shape:

```
check_limit(subject, amount)        # reads current usage, may raise
result = await do_the_thing(...)    # network / DB / upstream call
record_usage(subject, amount)       # increments usage AFTER the fact
```

Between the check and the record, every concurrent request for the same subject
sees the pre-increment total. With N in-flight requests the effective limit is
up to N times the configured one.

## Detection Pattern

Find the enforcement pair and measure the gap:

```bash
grep -rniE 'check_(write|limit|quota|cap)|assert_(within|under)_limit|can_spend' .
grep -rniE 'record_(write|usage|spend)|increment|commit_usage|\+= amount' .
```

For each pair, confirm in the calling code whether an `await`, a blocking HTTP
call, or any yield point sits between them, and whether the pair is protected by
a lock, a transaction, or an atomic operation.

## Heuristics

- In async code, **any** `await` between check and record is a yield point - the
  event loop will interleave another request there. Single-threaded is not
  single-tasked.
- An in-process lock only helps if state is also in-process; with multiple
  replicas it gives false confidence. Check the deployment.
- Recording *after* the upstream call is usually deliberate (don't charge for a
  failed call) - so the fix is a reservation, not simply moving the write.
- Look for the compensating path: is there an upstream limit that would also
  reject the excess? If yes, severity drops but the local control is still
  ineffective - say both.
- Same pattern applies to one-time coupons, unique-resource claims, seat counts,
  and OTP attempt counters.

## False Positive Guidance

- A single atomic operation (`UPDATE ... SET n = n + x WHERE n + x <= cap`,
  Redis `INCRBY` with a bound, a DB constraint) is not vulnerable.
- If the subject is inherently serialised - a per-user queue, an actor, a
  distributed lock held across the call - cite it and drop the finding.
- Reservation-then-settle designs are correct even though check and record are
  separated; look for the reservation.

## Remediation Template

Reserve before acting: atomically decrement available headroom, perform the
operation, then either settle or release the reservation. Use a single atomic
DB/Redis operation or a transaction with the appropriate isolation, keyed on the
same subject as the limit. Add a concurrency test that fires two simultaneous
requests at the cap boundary and asserts exactly one succeeds.

## References

- CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization
- CWE-367: Time-of-check Time-of-use Race Condition
