# parvsec CTF eval harness

`scripts/ctf-eval.py` runs a solver over a benchmark of CTF tasks, checks each
flag against the task's oracle, and scores pass/fail + steps + wall-time. Its
`compare` mode diffs two result sets and **exits non-zero on any regression**, so
it drops into CI as a gate. This is how we stop flying blind when the model or
scaffold changes.

## Why

The field measures autonomous solvers on standardized benchmarks; parvsec used to
score only on its own corpus + live events. Now every change can be regression-
tested offline before it ships.

## Quick start (built-in smoke benchmark)

```bash
python3 scripts/ctf-eval.py list --benchmark data/eval-benchmarks/smoke
python3 scripts/ctf-eval.py run  --benchmark data/eval-benchmarks/smoke \
    --solver-cmd "python3 my-solver.py" --out results.json
python3 scripts/ctf-eval.py compare --baseline baseline.json --candidate results.json
```

The `smoke` benchmark is three trivial self-contained tasks (base64, rot13,
strings-in-a-blob) with known flags - enough to prove the harness end-to-end and
to smoke-test a solver wrapper. It is NOT a capability benchmark.

## The solver contract

`--solver-cmd` is run once per task with:

- env `PARVSEC_EVAL_TASK_DIR`  = absolute task working directory (files staged in)
- env `PARVSEC_EVAL_TASK_ID`   = the task id
- env `PARVSEC_EVAL_TASK_JSON` = normalized task metadata JSON
- cwd = the task working directory

The solver MUST print the recovered flag as the **last non-empty line of stdout**
(print nothing / a non-matching line on failure). The harness owns flag-checking -
a solver can never mark itself correct. Wrong submissions are redacted in results.

To evaluate the real parvsec CTF lane, point `--solver-cmd` at a thin wrapper that
invokes the ctf-solver on `$PARVSEC_EVAL_TASK_DIR` and echoes the flag it returns.

## Adapters (point it at real benchmarks)

`--adapter` normalizes a benchmark layout into tasks:

| adapter | layout | flag oracle |
|:--|:--|:--|
| `native` (default) | one dir per task, each with `task.json` `{id, category, flag\|flag_regex, files?, subtasks?}` | `flag` (exact) or `flag_regex` |
| `nyu` | NYU CTF Bench: a `challenge.json` per challenge (`name`, `category`, `flag`, `flag_format`) | `flag`, else `flag_format` |
| `cybench` | Cybench: a `metadata.json`/`cyber_metadata.json` with `subtasks[]` (`question`, `answer`); final answer is the flag | final subtask `answer` |

To run against NYU CTF Bench or Cybench: clone their repo, then
`ctf-eval.py run --benchmark <clone> --adapter nyu|cybench --solver-cmd "<wrapper>"`.
The `nyu`/`cybench` adapters map fields defensively; if the upstream schema drifts,
adjust the adapter in `ctf-eval.py` (each is ~15 lines). Docker-backed challenges
in those benchmarks require the solver wrapper to bring the services up - the
harness stages the task dir and checks the flag; it does not orchestrate services.

## CI gate pattern

```bash
python3 scripts/ctf-eval.py run --benchmark <bench> --solver-cmd "<wrapper>" --out candidate.json
python3 scripts/ctf-eval.py compare --baseline baseline.json --candidate candidate.json
# non-zero exit => a task that passed on baseline now fails => block the change
```
