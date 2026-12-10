# parvsec continuous / autonomous mode

parvsec's lanes are already **durable and resumable** - a run records enough state
to pick up exactly where it left off. "Autonomous / continuous" is those resumable
runs plus a scheduler that re-invokes them, so parvsec keeps solving challenges and
re-testing scope across sessions without a human re-kicking each one.

Nothing here spends effort on its own until YOU activate a schedule - creating the
recurring job is a deliberate, visible step.

## The durable state each lane keeps

| Lane | State file | What resume does |
|:--|:--|:--|
| CTF (`/parvsec:ctf`) | `ctf-run/state.json` | Re-reads solved/parked/unsolved challenges; works the next unsolved one under budget, re-tries parked ones on later passes, never re-solves a done one. |
| Blackbox (`/parvsec:scan-target`) | `security-review/engagement-blackboard.json` | Re-reads verified primitives, captured-artifact refs, tested/cleared coverage; does not re-authenticate or re-discover what is already known; `blackboard.py compose` re-derives chains. |
| Code (`/parvsec:scan-repo`) | `security-review/` artefacts | Re-evaluate mode (`/parvsec:re-evaluate`) re-runs only the layers whose inputs changed. |

Because the state is on disk, a fresh session (or a scheduled invocation) resumes
cleanly - the same reason a parked CTF challenge is a good outcome, not a lost one.

## Continuous CTF (keep solving + submitting)

One `/parvsec:ctf` run already works every challenge one-by-one under a step
budget, parking stalls and rotating, submitting flags it finds. To keep going
across sessions (e.g. a long event, or re-attacking parked challenges as you add
tools), schedule the resume:

```
# harness scheduler (see the `schedule` / cron skill). Example cadence:
/parvsec:ctf --resume        # every 30 min during the event
```

Each invocation loads `ctf-run/state.json`, spends its budget on the next solvable
work, submits, and updates state. Stop by deleting the schedule; progress persists.

## Continuous bounty (keep testing scope)

A blackbox engagement is resumable through the engagement blackboard. Re-running
`/parvsec:scan-target` against the same context pack:
- reuses verified primitives / captured refs (no re-auth, no re-recon),
- advances coverage on surfaces marked `not-reached`,
- re-runs `blackboard.py compose` so newly-verified primitives combine into chains.

A re-run of `/parvsec:scan-target` against the same context pack automatically
reuses `engagement-blackboard.json` if it is present (the reviewers read it first),
so there is no separate resume flag - just re-invoke. Schedule a periodic re-scan
to catch scope changes (re-run the Bugcrowd adapter's `make-context` first so new
in-scope hosts from an updated brief are picked up):

```
python3 scripts/bugcrowd-adapter.py make-context --slug <slug> --out ~/.parvsec/contexts/<slug>/context.md
/parvsec:scan-target <an-in-scope-host>   # e.g. daily; reuses the blackboard, tests new surface
```

Findings still never auto-submit - continuous mode surfaces them for review at the
cadence you set.

## Guardrails that stay on in continuous mode

- The blackbox authorization + scope gate is re-checked every invocation (the pack
  is resolved fresh), so a scope change that removes a host stops testing it.
- Rate limits, benign-PoC depth, and "no submission without approval" are pack
  settings - they apply identically to a scheduled run.
- A scheduled CTF run only touches the authorized platform in its pack; the
  scoreboard is never a target.

## What "done" looks like

- CTF: `state.json` shows every challenge `solved` / `unsolvable` / parked-twice.
  `emit-scan-complete` / the run summary reports the tally.
- Bounty: coverage map has no `not-reached` in-scope surface, or you stop the
  schedule. Confirmed findings are written back to the self-augmenting KB
  (`kb-writeback`) so the next engagement starts smarter.
