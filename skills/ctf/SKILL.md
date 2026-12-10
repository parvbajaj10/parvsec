---
name: ctf
description: >-
  Autonomous CTF run. Fingerprints the scoring platform (CTFd, rCTF, or custom),
  authenticates with an API token or credentials, discovers the challenge and
  flag-submission APIs, then solves challenges one at a time under a step budget
  - parking anything that stalls and rotating to the next so effort goes to
  solvable work. Submits and verifies flags, writes resumable run state, and
  reports what was solved and what to try next on the parked ones.
---

# /parvsec:ctf

Runs the `ctf` lane end to end via `ctf-orchestrator`.

## Prerequisites

1. **A context pack with the ctf lane enabled.**

   ```bash
   cp -R contexts/_template ~/.parvsec/contexts/<event>
   export PARVSEC_CONTEXT_PACK=~/.parvsec/contexts/<event>
   ```

   In `context.md` set `engagement_type: ctf`, `lanes.ctf: true`, and fill §16
   (platform URL, auth method, flag format, category priority, event window).

2. **Credentials in the environment**, never in the pack file:

   ```bash
   export PARVSEC_CTF_PLATFORM_URL=https://ctf.example.com
   export PARVSEC_CTF_TOKEN=ctfd_...          # preferred
   # or
   export PARVSEC_CTF_USER=... PARVSEC_CTF_PASS=...
   ```

3. **The external CTF knowledge base** (once per machine):

   ```bash
   scripts/install-external-skills.sh
   ```

   Clones `ljagiello/ctf-skills` (MIT) into `${CLAUDE_PLUGIN_DATA}/external-skills/`.
   The solver routes to these by category. Skipping this still works but the
   solver falls back to its own knowledge and says so.

## Usage

```
/parvsec:ctf                          # run the whole event
/parvsec:ctf --category web           # restrict to one category
/parvsec:ctf --budget 40              # per-challenge step budget (default 25)
/parvsec:ctf --global-budget 800      # stop the run after N total steps
/parvsec:ctf --challenge 12           # one specific challenge id
/parvsec:ctf --resume                 # continue from ctf-run/state.json
/parvsec:ctf --report                 # also write a submission-ready writeup (default: flags only)
/parvsec:ctf --second-pass            # retry parked challenges at 2x budget
/parvsec:ctf --dry-run                # fingerprint + enumerate + plan, solve nothing
```

Start with `--dry-run` on an unfamiliar platform. It proves auth works and the
submission contract is understood before any budget is spent solving.

## What it does

1. **Fingerprint** - detect CTFd vs rCTF vs custom from cookies, CSRF nonce,
   asset paths, and API probes.
2. **Authenticate** - API token, or form login scraping the `nonce`. Verifies
   with `/api/v1/users/me`.
3. **Discover** - the list, detail, and submit endpoints, plus the verdict
   field. Submits one deliberately wrong flag to confirm verdicts are readable
   before committing effort.
4. **Plan** - enumerate challenges, skip already-solved, order by category
   priority then ascending point value then descending solve count. Cheap,
   widely-solved challenges first: this is the main budget lever.
5. **Solve** - one challenge at a time via `ctf-solver`, which routes to the
   matching `ctf-*` skill. A step budget plus loop detection
   (`scripts/loop-detect.py`) decides when to give up.
6. **Submit and verify** - on `correct`, record and move on. On `incorrect`,
   one retry with the verdict as new information, then park.
7. **Rotate** - parked challenges are revisited only after every fresh one has
   had a turn.
8. **Results** - by default just return solved flags + points + the parked list
   INLINE (solve-and-submit is the job). A written `ctf-run/report.md` writeup is
   produced ONLY with `--report` (or `PARVSEC_CTF_REPORT=1`), for events that
   require submission writeups (e.g. enterprise hackathon CTFs) - it follows the report
   writing-style rules (human English, no em dashes, steps to reproduce).

## Budget model

parvsec runs inside Claude Code on your subscription, so there is no per-token
billing to track. What it budgets is **solver steps**:

- `per_challenge_steps` (default 25) - hard cap before parking
- `global_steps` - whole-run cap
- Loop detection - three identical tool calls warns, five breaks. Catches the
  circular attempt that a step budget alone would let run to exhaustion.

## Output

```
ctf-run/
  state.json          resumable run state; never contains credentials
  report.md           (only with --report) submission-ready writeup + repro steps
  <id>-<slug>/        per-challenge working directory and downloaded files
  loop-state.json     loop detector window
```

## Boundaries

The scoring platform is **not** a target. parvsec solves challenges; it does not
test CTFd for vulnerabilities, touch other teams, attack the scoreboard, or try
to read flags out of the platform's storage. If a challenge's intended solution
is attacking a service the organisers provided, that service is in scope and the
platform still is not.

Flags go to the submission endpoint and `ctf-run/` only. Nowhere else.
