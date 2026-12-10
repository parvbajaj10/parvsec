---
name: scan-target
description: >-
  Blackbox security assessment of an authorized live target - bug bounty, client
  pentest, or your own systems. Maps the attack surface with recon-mapper, then
  tests it with blackbox-web-reviewer and blackbox-api-reviewer, judges findings
  for false positives, and produces a report with HTTP request/response
  evidence. Hard-gated on authorization and scope recorded in the context pack.
---

# /parvsec:scan-target

Runs the `blackbox` lane against a live target.

## This will refuse to run without authorization

The lane checks, before any request:

1. `lanes.blackbox: true` in the context pack
2. `context.md` §1 names an authorizing party **and** an authority basis
3. The target host matches an in-scope entry in §2
4. A rate limit is set (pack §3, or `PARVSEC_BLACKBOX_MAX_RPS`, default 2)

Missing any of these stops the run. This is deliberate: the difference between
authorized testing and intrusion is documentation, and the tool should not let
you skip it by accident.

## Setup

```bash
cp -R contexts/_template ~/.parvsec/contexts/<target>
export PARVSEC_CONTEXT_PACK=~/.parvsec/contexts/<target>
```

Fill in `context.md`:

- **§1 Authorization** - for a bug bounty, the program policy URL is your
  authority basis; paste the scope page link and the safe-harbour clause
- **§2 Scope** - in-scope domains/wildcards, out-of-scope hosts, and the
  prohibited-technique checklist (DoS, social engineering, etc.)
- **§3 Rules of engagement** - max request rate, testing window, **PoC depth**
  (`observe-only` / `benign-poc` / `full-exploitation`), data-handling rule
- **§4 Test credentials** - two same-privilege accounts if you can get them.
  This is what makes authorization testing possible; with one account the lane
  skips cross-tenant checks rather than guessing
- **§13 Severity calibration** - for bug bounty, paste the program's own
  severity table so reports speak the triager's language

Credentials belong in env vars referenced from §4, not in the file.

## Autonomous Bugcrowd onboarding (no manual brief-reading)

For a Bugcrowd engagement, parvsec builds the whole pack itself from a session
cookie jar - it enumerates the programs you can access, reads the chosen
program's brief the robust way (a headless browser rendering the page as a
researcher's would), and generates a hard-gating context pack with the exact
in-scope / out-of-scope hosts, safe-harbor status, and RoE:

```bash
export PARVSEC_BUGCROWD_COOKIE_JAR=/path/to/jar   # a "name=val; ..." Cookie header, chmod 600, never committed
python3 scripts/bugcrowd-adapter.py list --category bug_bounty      # pick a program
python3 scripts/bugcrowd-adapter.py brief --slug <slug>            # inspect scope + RoE first
python3 scripts/bugcrowd-adapter.py make-context --slug <slug> \
    --out ~/.parvsec/contexts/<slug>/context.md                    # writes the pack + stashes brief-policy.txt
export PARVSEC_CONTEXT_PACK=~/.parvsec/contexts/<slug>
/parvsec:scan-target <an-in-scope-host>
```

Guardrails the adapter enforces: bugcrowd.com is never a target (it only READS
programs the account owner is authorised to see); if it detects NO safe-harbor
clause it warns and the pack flags it for human verification before any testing;
the generated §3 defaults to a conservative rate, benign-PoC depth, and
"no submission without the operator's approval". A human should still skim the
generated pack (and the stashed `brief-policy.txt`) before the first request.

## Usage

```
/parvsec:scan-target https://api.example.com
/parvsec:scan-target --recon-only              # surface map, no testing
/parvsec:scan-target --lane api                # GraphQL/REST only
/parvsec:scan-target --lane web                # browser-facing only
/parvsec:scan-target --endpoint /api/v1/accounts   # focus one surface
/parvsec:scan-target --hybrid                  # correlate with a code scan
```

## Phases

0. **Burp preflight** (optional, transparent) - if Burp Suite Professional is
   running with MCP on :9876, route all traffic through its proxy (:8080) for
   free passive scanning and Collaborator OOB testing. Check:
   ```bash
   python3 scripts/burp-health-check.py --json
   ```
   If ready: set `burp_available: true` in INTAKE.md, tell reviewers to use
   `--proxy http://127.0.0.1:8080` on curl. If not: proceed without it.
   Burp is a force multiplier, not a dependency. The scan runs either way.
1. **Gate** - authorization, scope, rate limit, PoC depth. Records the decision
   in `INTAKE.md`.
2. **Recon** - `recon-mapper` builds `target-context.md`: hosts, edge/WAF
   fingerprint, stack, endpoint inventory mined from JS bundles and spec files,
   auth flows, identifier shapes, tenancy signals, and honest gaps.
3. **Test** - `blackbox-web-reviewer` (access control, auth/session, injection,
   SSRF, client-side, business logic, disclosure) and
   `blackbox-api-reviewer` (BOLA/BOPLA/BFLA, version drift, GraphQL
   introspection and per-field authz, batching, rate-limit bypass, webhooks) run
   against the mapped surface.
4. **Judge** - `finding-judge` verifies each finding: is the differential real,
   is it reproducible, is a WAF block being mistaken for a fix, does the claimed
   severity match the asset.
4.5 **Verify (PoC)** - `finding-verifier` runs a proof-of-concept per finding and
   marks it `verified` only on an observed side effect (cross-user canary read,
   OOB callback for blind classes, a real state change), `refuted` if the PoC does
   nothing, `unverified` if there is no safe oracle at the permitted PoC depth.
   For blind classes (blind SSRF/SQLi/XXE/SSTI, any OOB) it does not just warn: it
   first uses an OAST backend the session already exposes (Burp Collaborator or an
   `interactsh-client` on PATH), then tries to provision one
   (`scripts/ensure-tool.py interactsh-client`, driven through
   `scripts/oast-dispatch.py`), and only raises the "OAST not configured" coverage
   warning if provisioning also fails - recording which path it took as
   `oast_source` (`burp-collaborator` | `interactsh-provisioned` | `none`) in
   `poc-verification.json`. Writes `poc-verification.json`. This is the triage-grade
   bar - a live target should ship execution-proven findings, not reasoning-only
   ones. Honors §1-§3.
4.75 **Compose chains** - forward-chain the primitives the reviewers and verifier
   recorded on the blackboard into multi-step attack chains, then validate the
   structure:
   ```bash
   python3 scripts/blackboard.py compose security-review/engagement-blackboard.json --write --include-leads
   python3 scripts/blackboard.py validate security-review/engagement-blackboard.json
   ```
   `compose --write` persists linked chains (a primitive that GRANTS a capability
   feeding one that REQUIRES it) as `auto_composed` entries; `--include-leads` folds
   in high/medium-confidence unverified primitives so a reasoning-only chain still
   surfaces. `validate` fails closed on a malformed blackboard. `report-generator`
   renders these chains above the single findings they are built from.
5. **Report** - `report-generator` emits the standard artefact set with `http`
   evidence blocks and marks each finding execution-verified / reasoning-only /
   refuted-by-PoC.

## Evidence

Blackbox findings use `evidence_type: http` - a baseline request, the deviating
request, and a one-command reproduction. Secrets and third-party PII are
redacted in artefacts. A finding without a baseline-versus-actual differential
is not reported.

## Hybrid mode

With `--hybrid` and a `host-repo-mapping.md` in the pack, a blackbox finding is
correlated to the source that serves it: an IDOR on
`GET /api/v1/accounts/{id}` becomes a code finding in the handler missing the
ownership check. This is the highest-confidence output parvsec produces -
observed exploitability plus the exact line to fix.

## Output

```
security-review/
  INTAKE.md            scope, gate decision, RoE in force
  target-context.md    attack surface map
  findings/            BBW-* and BBA-* finding files
  findings.json        machine-readable
  report.md            developer-facing
  report-appsec.md     triager-facing
```
