# parvsec - multi-lane security agent plugin

Claude Code plugin providing **parvsec**, a security agent with three lanes
(code review, blackbox live-target testing, autonomous CTF) whose
engagement-specific knowledge lives in a swappable context pack.

Runs in-session on a Claude subscription. No API key, no metered billing - the
budget unit is **solver/reviewer steps**, not dollars.

## Architecture

`agents/parvsec.md` is the orchestrator. It routes to a lane, resolves the
context pack, delegates to specialist sub-agents, and runs a fail-closed gate
pipeline around them.

### Lanes

| Lane | Agents | Evidence type | Gate |
|:--|:--|:--|:--|
| `code` | 10 language/domain reviewers (+5 `-fast` variants) | `code` (`file:line`) | none |
| `blackbox` | `recon-mapper`, `blackbox-web-reviewer`, `blackbox-api-reviewer` | `http` | authorization + scope, hard |
| `ctf` | `ctf-orchestrator`, `ctf-solver` | challenge artefacts | pack §16 + env creds, hard |
| `hybrid` | blackbox then code, correlated via `host-repo-mapping.md` | both | inherits blackbox gate |

Lane routing precedence: invoking skill → `$PARVSEC_ENGAGEMENT_MODE` → pack
`lanes` + `engagement_type` → shape of the named target → ask once.

### Onboarding

`context-harvester` (via `/parvsec:onboard`) is the one-time setup path: it
discovers engagement context from authenticated sources and writes the pack.
It delegates per-repo analysis to `context-builder` rather than re-deriving it,
and its output is consumed by `threat-context-builder`'s org-context preload as
`[ORG-CONFIRMED: <pack-file>]`.

Division of labour - these three do not overlap:

| Agent | Scope | When |
|:--|:--|:--|
| `context-harvester` | org / program / platform | once per engagement |
| `context-builder` | one repo | every code scan |
| `threat-context-builder` | one repo + org overlay | optional layer |

Provenance tags are load-bearing: the judge credits `[DISCOVERED]` controls and
ignores `[ASSUMED]` ones, so a mislabelled fact corrupts severity downstream.

### Context pack

Resolution per context file: `$PARVSEC_CONTEXT_PACK/<f>` →
`${CLAUDE_PLUGIN_ROOT}/data/<f>` → skip + degradation flag. `patterns/` unions
instead of overriding; pack wins on name collision. Unset pack = shipped
defaults, all org facts `[ASSUMED]`, blackbox and ctf lanes unavailable.

Recorded in `intake.json`: `context_pack`, `context_pack_files_resolved`,
`context_pack_files_defaulted`, `lane`, `lane_reason`.

### Pattern discovery (no hardcoded lists)

Reviewers glob for patterns whose frontmatter `reviewer_lane` equals their own
agent name, `status: active`, and whose `applicable_languages` /
`applicable_frameworks` intersect the detected stack. `-fast` variants resolve
their **parent** lane - this is what stopped the full/fast corpus drift that a
hardcoded list allowed.

Required pattern frontmatter: `name` (== directory name), `reviewer_lane`,
`status`, `cwe`, `applicable_languages`, `applicable_frameworks`, `provenance`
(`generic` | `pack`).

`scripts/check-pattern-wiring.py` validates the contract **and** fails if any
reviewer prompt reintroduces a literal `<name>/SKILL.md` bullet. That regression
guard is the point: the hardcoded list is what made the corpus unswappable.

### Fail-closed gates (`scripts/`)

Every gate exits non-zero on violation; the orchestrator halts rather than ship
a partial or self-contradictory artefact set.

- `check-harness-capabilities.py` - Phase 1 probe; declares `orchestrator_mode`
- `assert-report-manifest.py` - halts if any canonical report file is missing
- `validate-outputs.py` + `schemas/*.json` - draft-07 schema per artefact
- `validate-run-complete.py` - no `pending` fields, cross-artefact integrity
- `collapse-duplicate-findings.py` - structural dedup via the CWE ownership matrix
- `verify-evidence.py` - quarantines findings whose claimed snippet is not at the
  claimed line
- `check-pattern-wiring.py` - the pattern contract above
- `self-check.py` - whole-plugin consistency audit: frontmatter completeness,
  legacy-token regressions (denylist in `data/legacy-tokens.txt` - add a line
  whenever you rename something), prompts instructing use of an ungranted tool,
  references to missing scripts/schemas/templates/patterns, undeclared env vars,
  sub-agents absent from the orchestrator roster, pattern lanes whose reviewer
  lacks a PATTERN DISCOVERY section, and `-fast` variants not resolving the
  parent lane. This is the gate that catches "I renamed a thing and missed a
  caller".
- `loop-detect.py` - sliding-window tool-signature stuck detector (ctf lane;
  warn at 3 identical calls, break at 5)
- `install-external-skills.sh` - fetches the CTF knowledge base on demand
- `install-ctf-toolchain.sh` - tiered macOS toolchain provisioning (brew / venv /
  gem; `--check` reports without installing; passes no registry overrides)
- `emit-scan-complete.py` / `emit-intake-json.py` / `emit-phase-timings.py`
- `write-reeval-fingerprints.py` - hashes pack + history + threat-context so
  `/parvsec:re-evaluate` can short-circuit

### Naming contract

Three fields: `id` (`FIND-NNN`, assigned by report-generator), `finding_id`
(canonical content hash of `cwe|source|sink`), `reviewer_original_id`
(reviewer-local counter). Per-reviewer prefixes prevent parallel collisions -
`JKR`, `TSR`, `PYR`, `TFR`, `AZR`, `SCR`, `DPR`, `BBW`, `BBA`.

## Layout

```
.claude-plugin/plugin.json   manifest + userConfig
.cursor-plugin/plugin.json   Cursor mirror (bump in the same commit)
agents/                      33 agents: orchestrator, reviewers, blackbox, ctf, helpers
skills/                      16 slash commands
data/
  patterns/                  lane-tagged patterns, code + blackbox (count + catalog auto-generated by scripts/gen-pattern-catalog.py)
  cwe-taxonomy.md            CWE ↔ language ↔ severity default
  severity-matrix.md         severity ladder (pack can override)
  tracker-mapping.md         generic issue-tracker field mapping
  accepted-risk-patterns.example.md
contexts/_template/          the fillable context pack
references/
  github-actions/            20 CI/CD vulnerability class docs
  threat-model/              STRIDE/DREAD reasoning modules
schemas/                     draft-07 schema per artefact
scripts/                     gates + helpers (see above)
sandbox/                     Linux Docker sandbox for untrusted CTF binaries
templates/                   finding, report, context output formats
rules/                       Cursor auto-apply rules
tests/                       pytest suite over every script
NOTICE                       third-party attributions (MIT)
```

## Conventions

- One agent per file under `agents/`; one skill per `skills/<name>/SKILL.md`.
- `settings.json` is empty (no default agent). parvsec activates only on explicit invocation (`--agent parvsec`, `parvsec do X`, or `/parvsec:*` skills).
- Never hardcode an engagement fact in a prompt. It belongs in the context pack.
- Never hardcode a pattern name in a reviewer prompt. Discovery is by lane.
- Reviewers do not cross-delegate; only the orchestrator delegates.

## Third-party material

See `NOTICE`. The CTF knowledge base (`ljagiello/ctf-skills`, MIT) is fetched
into `${CLAUDE_PLUGIN_DATA}/external-skills/` rather than vendored. Loop
detection and the CTFd API contract are adapted from `verialabs/ctf-agent`
(MIT); its per-token cost tracking is deliberately not adopted, since parvsec
budgets steps rather than dollars.

## Safety invariants

These are not style preferences. Breaking one is a bug.

1. The blackbox lane does not run without an authorizing party and authority
   basis in the pack, and never touches a host outside the in-scope list.
2. Prohibited techniques are default-deny; PoC depth is capped by the pack.
3. The CTF scoring platform is never a target.
4. Credentials, tokens, and session artefacts never appear in any report
   artefact or run-state file - only the env var name does.
5. Other users' PII is redacted in evidence; the minimum proof is taken and the
   run stops to report it.
6. A finding without a differential (expected vs actual) is not reported. A WAF
   block is inconclusive, never "secure".

## Testing

```bash
pip install pytest && python -m pytest tests/ -v
python3 scripts/check-pattern-wiring.py --plugin-root .
```

## Versioning

Semver. Bump both `plugin.json` files in one commit. Major = new lane or
breaking artefact schema; minor = new agent/skill/pattern; patch = prompt and
data edits.
