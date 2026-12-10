---
artifact: threat-model-references
schema_version: "1.0"
description: >-
  Vendored threat-modeling reference modules used by the parvsec threat-model
  skill and threat-context-builder agent. Consumed on demand - do not pre-load
  everything.
---

# Threat-model references

These files are vendored from the internal `threat-model-context-skill` repo. They are the reusable source material that drives STRIDE analysis, DREAD scoring, attacker profiling, and false-positive gating inside parvsec.

**Runtime dependency**: none. After vendoring, parvsec does not read from the original repo. These files are the source of truth for threat-model semantics inside this plugin.

## Files

| File | Loaded during | Purpose |
|:-----|:--------------|:--------|
| `01-asset-mapper.md` | threat-model phase 2a | Asset inventory + crown-jewel identification |
| `02-attacker-profiler.md` | threat-model phase 2b | 3-6 named attacker profiles grounded in org context |
| `03-stride-analyst.md` | threat-model phase 2c | STRIDE threat table + attack trees (P1 only) |
| `04-control-advisor.md` | threat-model phase 2d | Stack-specific control recommendations |
| `05-risk-scorer.md` | threat-model phase 2e | DREAD scoring, risk register, Gherkin tests, re-run triggers |
| `false-positive-guard.md` | threat-model phase 3 | 3-gate FP check (evidence / specificity / exploitability) |
| `anti-patterns.md` | threat-model phase 4 | Critic pass - remove or rewrite generic findings |
| `output-formats.md` | threat-model phase 5 | Specs for all five output files (md / SARIF / JSON / Gherkin) |
| `report-template.md` | threat-model phase 5 | Shell for `threat-model.md` narrative report |

## Canonical tag contract (used by threat-context-builder)

Every derived fact in any threat-context file must carry exactly one tag:

```
[DERIVED: <file>:<line>]              extracted from repo with evidence
[ASSUMED]                             inferred, no direct evidence
[NOT FOUND IN REPO]                   searched, confirmed not present
[CONFIRMED ABSENT]                    human-verified does not exist/apply
[ORG-CONFIRMED: org-context/<file>]   answered at org level, do not re-ask
```

Skills that parse these files must not invent new tag variants.

## Load order for threat-model runs

1. Load org context (if present): `${PARVSEC_WORKSPACE_PATH}/context-pack/` → `${PARVSEC_WORKSPACE_PATH}/org-context/`
2. Load repo threat context: `{repo}/security-review/threat-context/`
3. Load parvsec findings: `{repo}/security-review/findings/` and `{repo}/security-review/findings.json` if present
4. Load scanner outputs: any SARIF files under `{repo}/security-review/scanners/` if present
5. Load references from this directory on demand (one phase at a time)

## Legacy path compatibility (documented but not default)

Historical `threat-model-context-skill` runs wrote context to `skills/engineering/context/` inside the target repo. `threat-context-builder` does NOT default to that location - it writes under `security-review/threat-context/`. If a caller explicitly passes `legacy_path=true`, the agent can read (but not write) the legacy path for backwards compatibility.
