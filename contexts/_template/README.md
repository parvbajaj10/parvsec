# Context pack template

Copy this directory to create a new engagement pack:

```
cp -R contexts/_template ~/.parvsec/contexts/<slug>
export PARVSEC_CONTEXT_PACK=~/.parvsec/contexts/<slug>
```

Then fill `context.md`. Everything else is optional - unfilled files fall back
to the shipped generic defaults in the plugin's `data/` directory, and unfilled
context sections degrade to `[ASSUMED]` rather than blocking a run.

## Files

| File | Purpose | Falls back to |
|:--|:--|:--|
| `context.md` | The engagement: authorization, scope, RoE, target profile, crown jewels | nothing - all facts become `[ASSUMED]` |
| `patterns/` | Your own vulnerability patterns for this target | shipped `data/patterns/` (union, pack wins on name collision) |
| `accepted-risk-patterns.md` | Known-and-accepted issues to suppress | shipped empty default |
| `host-repo-mapping.md` | hostname → owning repo, for correlating findings | none |
| `severity-overrides.md` | Retier severity for this engagement's asset classes | shipped `data/severity-matrix.md` |
| `ci-audit-layout.md` | Where the CI/workflow mirror lives, for the GitHub Actions reviewer | reviewer degrades to single-repo mode |

## Never commit

If you version-control a pack, keep live credentials out of it. `context.md`
section 4 points at env vars for exactly this reason. Add to the pack's
`.gitignore`: `*.env`, `creds*`, `*.session`, `loot/`.
