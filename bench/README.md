# parvsec ROI benchmark

Turns "I think parvsec is good" into a number. It measures parvsec against a
**bare Claude session** (no scaffolding, no tools, no corpus) on the axes where a
specialised agent should win, and only those - not per-challenge reasoning, which
is the same model in both conditions and an unprovable claim.

## Why these metrics
A bare chat session is roughly as good as parvsec at the *reasoning inside one
well-scoped challenge*. It structurally cannot match parvsec on:

| metric | what it captures | why parvsec should win |
|---|---|---|
| `solved_zero_touch` | solved with `human_touches == 0` | state + autonomy |
| `throughput_per_hour` | validated solves / unattended wall-clock | scheduling, park/rotate |
| `tool_required_reach` | fraction of tool-needing tasks solved | hands (browser/binary/live session); bare ~0 |
| `false_positive_rate` | wrong findings / all findings | judge + evidence gates |
| `retrieval_decisive_solves` | solves the runner marks corpus-decisive | prior-art lift |

If parvsec does not clearly beat a bare session on these, the specialisation is
not paying off - that is the signal to cut scope, not to add features.

## Ground truth, not self-report
The scorer never trusts `"solved": true`. A CTF task is solved only if the
`submitted_flag` MATCHES `ground_truth.flag` (exact or `{"regex": ...}`,
case-sensitive). A code task is solved only if every `ground_truth.findings`
entry is matched by a reported finding with the same CWE + file and a line within
+/-5; extra reported findings count as false positives.

## Task schema (`bench/tasks/*.json`)
```json
{ "tasks": [ {
  "id": "unique-id",
  "category": "web|crypto|forensics|authz|...",
  "type": "ctf | code",
  "difficulty": "easy|medium|hard|insane",
  "requires_tool": "none | browser | binary | live-session",
  "prompt": "one-line description",
  "ground_truth": {
    "flag": "CLV{...}"  | { "regex": "^CLV\\{.+\\}$" },
    "findings": [ { "cwe": "CWE-639", "file": "path", "line": 42 } ]
  } } ] }
```

## Result schema (`bench/results/*.json`) - one per condition
```json
{ "condition": "parvsec | bare-claude", "results": [ {
  "task_id": "unique-id",
  "solved": true,
  "submitted_flag": "CLV{...}",
  "findings": [ { "cwe": "CWE-639", "file": "path", "line": 44 } ],
  "human_touches": 0,
  "wall_clock_s": 240,
  "used_tool": "browser",
  "retrieval_decisive": true
} ] }
```

## Running a comparison
1. Build a task suite with real ground truth (extend `sample-tasks.json`). Good
   sources: codelivly challenges you have flags for, a vuln-app repo with known
   CWE locations, past bounty findings.
2. Run the **parvsec** condition (a normal ctf/scan run) and record what it
   produced into a results file - `human_touches` = how many times you had to
   step in, `wall_clock_s` = unattended time, `retrieval_decisive` = did a
   prior-art hit make the solve.
3. Run the **bare** condition: a plain Claude session, no parvsec tools/corpus,
   same tasks, same recording. Tool-required tasks will mostly be 0 by construction.
4. Score + compare:
   ```bash
   python3 scripts/bench.py score --tasks bench/tasks/sample-tasks.json \
       --results bench/results/run-parvsec.json --condition parvsec --out bench/scorecards/parvsec.json
   python3 scripts/bench.py score --tasks bench/tasks/sample-tasks.json \
       --results bench/results/run-bare.json --condition bare-claude --out bench/scorecards/bare.json
   python3 scripts/bench.py compare --scorecards bench/scorecards/parvsec.json bench/scorecards/bare.json \
       --out bench/scorecards/head-to-head.md
   ```

The files under `bench/results/example-*.json` are ILLUSTRATIVE (synthetic) and
exist only to demonstrate the pipeline and back the tests. Replace them with real
recorded runs before quoting any number.
