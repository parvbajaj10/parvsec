# parvsec

A multi-lane security agent for Claude Code. One engine, three lanes, and a
swappable **context pack** that tells it what it is looking at and what it is
allowed to touch.

Runs entirely inside Claude Code on your Claude subscription. **No API key, no
`ANTHROPIC_API_KEY`, no per-token billing** - sub-agents execute in-session.

## The three lanes

| Lane | Use it for | Evidence | Entry point |
|:--|:--|:--|:--|
| **code** | Source review of a repo, PR, or directory | `file:line` + traced source→sink | `/parvsec:scan-repo`, `scan-pr`, `scan-path` |
| **blackbox** | Bug bounty, client pentest, your own systems | HTTP request/response pairs | `/parvsec:scan-target` |
| **ctf** | Autonomous CTFd/rCTF solving | challenge artefacts + submitted flags | `/parvsec:ctf` |

`hybrid` runs blackbox then code and correlates each observed finding to the
source that serves it - the highest-confidence output parvsec produces.

## Quick start

**Onboard once per target** - parvsec discovers the context itself instead of
you filling in 17 sections by hand:

```bash
/parvsec:onboard --org acme-corp                    # employer / client org
/parvsec:onboard --bugbounty https://hackerone.com/acme
/parvsec:onboard --ctf https://ctf.example.com
export PARVSEC_CONTEXT_PACK=~/.parvsec/contexts/acme-corp
```

Then run a lane:

```bash
/parvsec:scan-repo acme-corp/api             # code
/parvsec:scan-target https://api.acme.com    # blackbox
/parvsec:ctf                                 # ctf
```

`/parvsec:new-context <slug>` scaffolds an empty pack by hand if you prefer.

### What onboarding actually discovers

| Mode | Source | Result |
|:--|:--|:--|
| `--org` | authenticated `gh` - org + repo API, branch protection, secret counts, workflows, CODEOWNERS, runner groups, org token defaults | repo inventory, language histogram, service topology, `host-repo-mapping.md`, CI/CD posture |
| `--bugbounty` | the program policy page | scope **verbatim**, prohibited techniques, safe-harbour clause, the program's own severity table |
| `--ctf` | the platform | detected type (CTFd/rCTF), flag format, event window, hint rules |

Every fact is tagged `[DISCOVERED: source]`, `[INFERRED: basis]`, `[ASSUMED]`,
or `[NEEDS-HUMAN]`. The finding-judge credits discovered controls and ignores
assumed ones, so the tags are load-bearing, not decoration. **Authorization and
scope are always `[NEEDS-HUMAN]`** for an org - no API tells you that you may
attack something.

Onboarding never probes. Public-surface lookups are passive only; that is the
blackbox lane's job, and it has its own gate.

**Bugcrowd, end to end.** For a Bugcrowd program, `scripts/bugcrowd-adapter.py`
does the whole front from a session cookie jar: `list` the programs you can access,
`brief` one (a headless browser renders the scope + RoE the way a researcher's
browser does - no fragile private-API scraping), and `make-context` writes the
hard-gating pack (in-scope/out-of-scope hosts, safe-harbour status, RoE) with no
manual brief-reading. The blackbox lane then takes over.

**A real browser when curl isn't enough.** `scripts/browser-driver.py` gives the
CTF and blackbox lanes a headless Chrome they drive (render + grep the post-JS DOM,
run a click/fill/eval step list) for SPA-rendered surfaces, DOM sinks, and web-CTF
challenges whose logic lives in client-side JS.

**Continuous mode.** Every lane is resumable (durable state on disk); schedule the
resumable run and parvsec keeps solving / re-testing across sessions
(`docs/CONTINUOUS-MODE.md`).

## The context pack

The pack is the whole idea. It is what lets the same engine review your
employer's monorepo on Monday and a HackerOne target on Tuesday without editing
a single prompt.

```
~/.parvsec/contexts/<slug>/
├── context.md                # engagement, authorization, scope, RoE, target
│                             # profile, trust boundaries, crown jewels,
│                             # severity calibration, CTF config
├── patterns/                 # this target's own vulnerability patterns
├── accepted-risk-patterns.md # known-and-accepted, suppressed in dedup
├── host-repo-mapping.md      # hostname → repo, enables hybrid correlation
├── severity-overrides.md     # retier severity for this engagement
└── ci-audit-layout.md        # where the CI/workflow mirror lives, if any
```

Resolution for every context file: **pack → shipped default → skip (recorded as
a degradation)**. With `PARVSEC_CONTEXT_PACK` unset, behaviour is the shipped
generic default and every org-level fact is `[ASSUMED]`. `patterns/` is the
exception - pack and shipped corpora union, and the pack wins on a name
collision.

Engagement types: `bug-bounty`, `client-pentest`, `personal`, `employer`, `ctf`,
`code-audit`, `research`.

## Authorization is enforced, not documented

The blackbox lane **refuses to run** unless the pack records an authorizing
party and an authority basis, and the target host matches an in-scope entry.
The prohibited-technique list (DoS, volumetric scanning, social engineering,
destructive writes, touching other users' real data) is default-deny, and PoC
depth is capped by the pack (`observe-only` / `benign-poc` /
`full-exploitation`).

The CTF lane treats the scoring platform as **out of scope** - it solves
challenges, it does not attack the scoreboard.

This is deliberate friction. The difference between authorized testing and
intrusion is documentation, and the tool should not let you skip it by accident.

## Patterns discover themselves

Reviewers carry **no hardcoded pattern lists**. Each globs for patterns whose
frontmatter `reviewer_lane` matches its own name, across the pack and the
shipped corpus. Adding a pattern is dropping a file in a directory - no prompt
edits. `-fast` reviewer variants resolve their parent lane, so they can never
drift from the full variant.

`scripts/check-pattern-wiring.py` enforces the frontmatter contract in CI and
fails if any prompt reintroduces a hardcoded name.

Shipped patterns span code (9 language/domain lanes incl. Ruby/Rails) + blackbox (2 lanes); the live count and catalog are auto-generated in `data/patterns/README.md`.

## Finding depth: hunt mode, chains, verification, prior-art

The engine is tuned to chase **high/critical findings and multi-bug chains**, not
just basics:

- **Hunt mode** (`PARVSEC_HUNT_MODE=1`, auto-on for offensive lanes) flips from the
  precision-first default to **recall-first**: reviewers enumerate the full attack
  surface and test every applicable class per entry point, keep plausible-
  unconfirmed hits as ranked **leads** (verdict `needs-investigation`) instead of
  dropping them, and every run reports its **coverage & residual surface**.
- **Deep cross-file call-chain tracing** - reviewers start at attacker-reachable
  entry points and follow the tainted value across files (pulling in each next hop)
  until they reach a sink or prove it neutralised, then **compose chains** (medium +
  medium = critical) with every hop cited. This is what surfaces cross-file RCE-class
  bugs rather than single-file grep hits.
- **`finding-verifier` - proof, not reasoning.** On live-target lanes, after the
  judge, a PoC is actually **run**; a finding is `verified` only on an observed side
  effect (cross-user canary, OOB callback for blind classes, real state change, or a
  flag), `refuted` if the PoC does nothing, `unverified` if there is no safe oracle
  at the pack's PoC depth. Set `PARVSEC_OAST_HOST` to prove blind SSRF/XXE/RCE/SQLi.
- **Engagement blackboard + automatic chain composition** - a shared
  `engagement-blackboard.json` where agents record discovered endpoints, captured
  artifact *references* (never raw secrets), and verified primitives tagged with the
  capabilities they GRANT and REQUIRE. `scripts/blackboard.py compose` forward-chains
  them, so a login + an SSRF + an internal admin endpoint auto-combine into one
  `auth -> ssrf -> internal-admin-read` chain. Chains, not isolated bugs.
- **Prior-art retrieval** - `scripts/install-prior-art.sh` fetches a corpus of
  ~15k disclosed HackerOne reports (tagged by class/program/upvotes) plus 5,400+
  category-indexed CTF writeups (every category incl. cloud / ai-ml / blockchain /
  active-directory); `scripts/prior-art-query.py` returns only the top-K relevant to
  the current target so thousands of reports never touch the model's context, only
  the handful that are chain blueprints for what you're hunting.
- **Self-augmenting KB** - `scripts/kb-writeback.py` distils every judge-confirmed /
  execution-verified finding into a persistent, queryable corpus (a redacted sink
  signature + grep-able detection lead, never raw source or secrets), so a class
  parvsec verified once informs the next engagement. It learns across engagements.

## CTF specifics

```bash
scripts/install-external-skills.sh          # once: fetch the CTF knowledge base
scripts/install-ctf-toolchain.sh --check    # see what tooling you have
scripts/install-ctf-toolchain.sh --tier web,forensics
export PARVSEC_CTF_PLATFORM_URL=https://ctf.example.com
export PARVSEC_CTF_TOKEN=ctfd_...
/parvsec:ctf --dry-run                 # prove auth + submission contract first
/parvsec:ctf
```

- **Platform fingerprinting** - CTFd, rCTF, or generic API discovery
- **Auth** - API token, or form login scraping the CSRF nonce
- **Verified submission contract** - submits one deliberately wrong flag before
  committing effort, so it knows it can read verdicts
- **Cheap-wins-first ordering** - category priority, then ascending points, then
  descending solve count
- **Park and rotate** - a per-challenge step budget *plus* loop detection
  (3 identical tool calls warns, 5 breaks). Stalled challenges are parked with a
  concrete `next_idea` and the scheduler moves on, so budget goes to solvable
  work
- **Resumable** - `ctf-run/state.json` survives a cold start; credentials are
  never written to it

Knowledge base is `ljagiello/ctf-skills` (MIT), fetched on demand rather than
vendored. The solver routes by category: web, pwn, crypto, reverse, forensics,
malware, osint, ai-ml, misc. See `NOTICE`.

### Toolchain (macOS-aware, tiered)

`scripts/install-ctf-toolchain.sh` provisions ~55 tools in categories, so a web
CTF does not drag in `angr`:

```
--tier core|web|crypto|rev|pwn|forensics|misc   (comma-separated, or --all)
--check      report what is present/missing, install nothing
--docker     also build the Linux sandbox
```

Three backends, because macOS forces the choice: **brew** for CLI binaries,
a dedicated **venv** for Python (system `pip` fails under PEP 668), and **gem**
for `zsteg` / `one_gadget`. No registry overrides are passed - your configured
proxy is used, and a 403/404 is reported rather than worked around.

### The sandbox is not optional for pwn

```bash
docker build -t parvsec-ctf:latest sandbox/
docker run --rm -it --network none -v "$PWD:/work" parvsec-ctf:latest
```

Two reasons: `ctf-solver` must never execute an untrusted challenge binary on
the host, and pwn/rev challenges target **Linux glibc** - exploits built against
macOS libc do not transfer, and `gdb` is effectively unusable on arm64 macOS.
The image carries gcc, gdb + pwndbg, libc6-dbg, strace/ltrace, qemu-user,
radare2, pwntools and z3. On Apple Silicon build `--platform linux/amd64` for
x86-64 challenges. See `sandbox/README.md`.

## Output

```
security-review/
  INTAKE.md / intake.json    lane, gate decision, pack resolution, RoE in force
  security-context.md        code lane: architecture + entry points
  target-context.md          blackbox lane: attack surface map
  findings/                  one file per finding, prefixed by reviewer
  findings.json              machine-readable
  final-report.md            developer-facing
  security-summary.md        AppSec/triager-facing
ctf-run/                     ctf lane: state.json, report.md, per-challenge dirs
```

Fail-closed gates run at the end: report manifest, JSON schema validation per
artefact, run-completeness, and evidence verification (a finding whose claimed
snippet is not at the claimed line is quarantined, not reported).

## Configuration

| Env var | Default | Purpose |
|:--|:--|:--|
| `PARVSEC_CONTEXT_PACK` | unset | Active engagement pack |
| `PARVSEC_WORKSPACE_PATH` | `~/code` | Root for resolving bare repo names |
| `PARVSEC_ENGAGEMENT_MODE` | inferred | `code` / `blackbox` / `ctf` / `hybrid` |
| `PARVSEC_BLACKBOX_MAX_RPS` | `2` | Client-side rate limit for live testing |
| `PARVSEC_CTF_PLATFORM_URL` | unset | CTF platform base URL |
| `PARVSEC_CTF_TOKEN` | unset | CTF API token (never written to artefacts) |
| `PARVSEC_CTF_CHALLENGE_BUDGET` | `25` | Solver steps before parking |
| `PARVSEC_THREAT_CONTEXT_MODE` | `off` | `off` / `auto` / `refresh` / `load` |
| `PARVSEC_HISTORY_MODE` | `cache-only` | Prior-findings dedup source |
| `PARVSEC_PR_FAST_REVIEWERS` | unset | Haiku-backed fast variants on PR scans |
| `PARVSEC_NON_INTERACTIVE` / `CI` | unset | Skip confirmations |

## Testing

```bash
pip install pytest
python -m pytest tests/ -v
python3 scripts/check-pattern-wiring.py --plugin-root .
python3 scripts/self-check.py --plugin-root .          # whole-plugin consistency audit
```

`self-check.py` needs no dependencies and catches the refactor-residue class of
bug: a prompt telling an agent to use a tool it was never granted, a reference to
a renamed script, a reviewer that owns patterns but has no way to discover them.

## Scope of what this tool is

parvsec finds bugs in **code you can read** and **targets you are authorized to
test**. It is not a scanner you point at an arbitrary host, and on a bug bounty
program the code lane needs the program's source (open-source targets, or a repo
you were granted). The blackbox lane covers the no-source case, within the
limits its gate enforces.
