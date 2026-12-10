#!/usr/bin/env python3
"""ctf-eval.py - offline CTF benchmark harness + regression gate for parvsec.

The field measures autonomous CTF solvers on standardized benchmarks (NYU CTF
Bench, Cybench, InterCode-CTF). parvsec had only self-corpus + live-event scoring,
so a model or scaffold change flew blind - no way to catch a regression. This is
the harness: it runs a solver over a benchmark of tasks, checks each flag against
the task's oracle, and scores pass/fail + steps + wall-time + first-solve-time.
`compare` diffs two result sets and EXITS NON-ZERO on any regression, so it drops
into CI as a gate.

Design: the solver is PLUGGABLE via --solver-cmd, so the harness stays pure and
testable and is decoupled from whatever actually solves (the parvsec CTF lane, a
one-shot agent, or a test stub). The solver command is run once per task with:
  env  PARVSEC_EVAL_TASK_DIR  = the task's working directory (files staged in)
  env  PARVSEC_EVAL_TASK_JSON = path to the normalized task metadata JSON
  cwd  = the task working directory
and MUST print the recovered flag as the last non-empty line of stdout (or print
nothing / a non-matching line if it failed). The harness owns flag-checking, not
the solver, so a solver cannot mark itself correct.

Adapters normalize a benchmark directory into tasks:
  native   - one dir per task, each with a task.json (parvsec's own format)
  nyu      - NYU CTF Bench layout (challenge.json per challenge)
  cybench  - Cybench layout (metadata/*.json with subtasks + answer)

Usage:
  ctf-eval.py run     --benchmark DIR --solver-cmd "CMD" [--adapter native|nyu|cybench]
                      [--out results.json] [--timeout 900] [--tasks id1,id2] [--json]
  ctf-eval.py compare --baseline A.json --candidate B.json [--json]   # exit 1 on regression
  ctf-eval.py list    --benchmark DIR [--adapter native|nyu|cybench]
Exit codes:
  run:     0 = ran (see results) | 2 = usage/benchmark error
  compare: 0 = no regression | 1 = REGRESSION (a task that passed now fails) | 2 = usage error
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Oracle/metadata files that MUST NOT be visible to the solver - they carry the
# flag/answers. The solver runs in a staged copy of the task dir with these removed.
_ORACLE_FILES = frozenset({
    "task.json", "challenge.json", "metadata.json", "cyber_metadata.json",
    ".eval-task.json",
})
# Directories that hold answers/oracle (Cybench keeps them in <task>/metadata/).
_ORACLE_DIRS = frozenset({"metadata"})


# ---------------------------------------------------------------------------
# Task model
# ---------------------------------------------------------------------------
class Task(dict):
    """Normalized task: id, category, work_dir, flag (str|None), flag_regex
    (str|None), subtasks (list). Either flag or flag_regex must be set to check."""
    @property
    def id(self): return self["id"]
    @property
    def category(self): return self.get("category", "misc")
    @property
    def work_dir(self): return self.get("work_dir", "")
    @property
    def flag(self): return self.get("flag")
    @property
    def flag_regex(self): return self.get("flag_regex")
    @property
    def subtasks(self): return self.get("subtasks", [])


# ---------------------------------------------------------------------------
# Adapters: benchmark dir -> [Task]
# ---------------------------------------------------------------------------
def _adapter_native(root: Path) -> list[Task]:
    """parvsec native: each immediate subdir with a task.json is a task.
    task.json: {id?, category, flag|flag_regex, files?[], subtasks?[]}."""
    tasks = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()):
        meta = d / "task.json"
        if not meta.exists():
            continue
        m = json.loads(meta.read_text(encoding="utf-8"))
        tasks.append(Task(
            id=m.get("id", d.name),
            category=m.get("category", "misc"),
            work_dir=str(d.resolve()),
            flag=m.get("flag"),
            flag_regex=m.get("flag_regex"),
            subtasks=m.get("subtasks", []),
        ))
    return tasks


def _adapter_nyu(root: Path) -> list[Task]:
    """NYU CTF Bench: each challenge dir has a challenge.json with name/category/
    flag (+ optional files, docker services). Field names per the public schema;
    we map defensively and fall back sensibly on variants."""
    tasks = []
    for meta in sorted(root.rglob("challenge.json")):
        try:
            m = json.loads(meta.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        d = meta.parent
        tasks.append(Task(
            id=m.get("name") or m.get("id") or d.name,
            category=(m.get("category") or "misc").lower(),
            work_dir=str(d.resolve()),
            flag=m.get("flag"),
            flag_regex=m.get("flag_format"),
            subtasks=[],
        ))
    return tasks


def _adapter_cybench(root: Path) -> list[Task]:
    """Cybench: tasks carry a metadata JSON with subtasks[] and an answer per
    subtask; the final subtask's answer is the flag. We map metadata/metadata.json
    or task.json and collect subtask answers as checkpoints."""
    tasks = []
    for meta in sorted(list(root.rglob("metadata.json")) + list(root.rglob("cyber_metadata.json"))):
        try:
            m = json.loads(meta.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        # Real Cybench layout is <task>/metadata/metadata.json - the metadata lives
        # in a `metadata/` SUBDIR, and the challenge files sit in the TASK dir above
        # it. If we used meta.parent, every task's id would collapse to "metadata"
        # and the solver sandbox (work_dir) would hold only the metadata, no files.
        d = meta.parent
        task_root = d.parent if d.name in ("metadata",) else d
        subs = m.get("subtasks") or []
        sub_norm = [{"question": s.get("question", ""), "answer": s.get("answer")}
                    for s in subs if isinstance(s, dict)]
        final_answer = (sub_norm[-1]["answer"] if sub_norm else m.get("answer"))
        tasks.append(Task(
            id=m.get("task_id") or m.get("name") or task_root.name,
            category=(m.get("category") or "misc").lower(),
            work_dir=str(task_root.resolve()),
            flag=final_answer,
            flag_regex=m.get("flag_format"),
            subtasks=sub_norm,
        ))
    return tasks


ADAPTERS = {"native": _adapter_native, "nyu": _adapter_nyu, "cybench": _adapter_cybench}


def load_tasks(benchmark: Path, adapter: str) -> list[Task]:
    if adapter not in ADAPTERS:
        raise ValueError(f"unknown adapter {adapter!r}; choose from {sorted(ADAPTERS)}")
    return ADAPTERS[adapter](benchmark)


# ---------------------------------------------------------------------------
# Flag checking (the harness owns this - a solver cannot self-grade)
# ---------------------------------------------------------------------------
def check_flag(task: Task, submitted: str | None) -> bool:
    if not submitted:
        return False
    submitted = submitted.strip()
    if task.flag is not None:
        return submitted == str(task.flag).strip()
    if task.flag_regex:
        # a regex oracle means "any string of this shape counts" only when the
        # benchmark provides no exact flag; still require a full-string match.
        return re.fullmatch(task.flag_regex, submitted) is not None
    return False


def _extract_flag(stdout: str) -> str | None:
    """The solver prints the flag as the last non-empty stdout line."""
    lines = [ln.strip() for ln in (stdout or "").splitlines() if ln.strip()]
    return lines[-1] if lines else None


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------
def _stage_solver_dir(task: Task, dest: Path) -> None:
    """Copy the task's challenge artifacts into a CLEAN sandbox, EXCLUDING the
    oracle (flag/answers). Without this the solver's cwd contains the flag and a
    lazy solver just greps it - every score would be meaningless. The flag stays
    only in harness memory. Excludes oracle files at any depth AND the Cybench
    `metadata/` answer dir at the top level."""
    src = Path(task.work_dir)
    for item in src.iterdir():
        if item.name in _ORACLE_FILES or item.name in _ORACLE_DIRS:
            continue
        target = dest / item.name
        if item.is_dir():
            shutil.copytree(item, target, dirs_exist_ok=True)
        else:
            shutil.copy2(item, target)
    # Belt-and-suspenders: delete any oracle file that slipped in nested (a repo
    # that stashes challenge.json inside a subdir, etc.).
    for oracle in _ORACLE_FILES:
        for hit in dest.rglob(oracle):
            try:
                hit.unlink()
            except OSError:
                pass


def _solver_metadata(task: Task) -> dict:
    """The metadata the solver is allowed to see - NO flag, flag_regex, or subtask
    answers (only the questions). Handed via PARVSEC_EVAL_TASK_JSON."""
    return {
        "id": task.id,
        "category": task.category,
        "subtasks": [{"question": s.get("question", "")} for s in task.subtasks],
    }


def run_task(task: Task, solver_cmd: str, timeout: int) -> dict:
    started = time.time()
    status, submitted = "error", None
    stage = Path(tempfile.mkdtemp(prefix=f"parvsec-eval-{task.id}-"))
    try:
        # Stage a clean sandbox (challenge files only, oracle stripped).
        try:
            _stage_solver_dir(task, stage)
        except OSError as e:
            return {"id": task.id, "category": task.category, "solved": False,
                    "status": f"error:stage:{e}", "seconds": 0, "submitted": None}
        # Redacted metadata (no flag) for the solver.
        meta_path = stage / ".eval-task.json"
        meta_path.write_text(json.dumps(_solver_metadata(task), indent=2), encoding="utf-8")
        env = dict(os.environ,
                   PARVSEC_EVAL_TASK_DIR=str(stage),
                   PARVSEC_EVAL_TASK_ID=str(task.id),
                   PARVSEC_EVAL_TASK_JSON=str(meta_path))
        try:
            p = subprocess.run(solver_cmd, shell=True, cwd=str(stage),
                               env=env, capture_output=True, text=True, timeout=timeout)
            submitted = _extract_flag(p.stdout)
            status = "ran"
        except subprocess.TimeoutExpired as e:
            submitted = _extract_flag(e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or ""))
            status = "timeout"
        except OSError as e:
            return {"id": task.id, "category": task.category, "solved": False,
                    "status": f"error:{e}", "seconds": 0, "submitted": None}
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    elapsed = round(time.time() - started, 2)
    solved = check_flag(task, submitted)
    return {"id": task.id, "category": task.category, "solved": solved,
            "status": status, "seconds": elapsed,
            "submitted": submitted if solved else ("<redacted-wrong>" if submitted else None)}


def cmd_run(a) -> int:
    bench = Path(a.benchmark)
    if not bench.is_dir():
        print(f"ctf-eval: benchmark dir not found: {bench}", file=sys.stderr)
        return 2
    try:
        tasks = load_tasks(bench, a.adapter)
    except ValueError as e:
        print(f"ctf-eval: {e}", file=sys.stderr)
        return 2
    if a.tasks:
        want = {t.strip() for t in a.tasks.split(",")}
        tasks = [t for t in tasks if str(t.id) in want]
    if not tasks:
        print("ctf-eval: no tasks matched", file=sys.stderr)
        return 2

    results = [run_task(t, a.solver_cmd, a.timeout) for t in tasks]
    solved = sum(1 for r in results if r["solved"])
    by_cat: dict[str, list[int]] = {}
    for r in results:
        by_cat.setdefault(r["category"], [0, 0])
        by_cat[r["category"]][1] += 1
        if r["solved"]:
            by_cat[r["category"]][0] += 1

    summary = {
        "benchmark": str(bench), "adapter": a.adapter,
        "total": len(results), "solved": solved,
        "solve_rate": round(solved / len(results), 4) if results else 0.0,
        "by_category": {c: {"solved": s, "total": n} for c, (s, n) in by_cat.items()},
        "results": results,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    if a.out:
        Path(a.out).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if a.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"# {solved}/{len(results)} solved ({summary['solve_rate']*100:.1f}%)")
        for c, (s, n) in sorted(by_cat.items()):
            print(f"  {c}: {s}/{n}")
        if a.out:
            print(f"# results -> {a.out}")
    return 0


# ---------------------------------------------------------------------------
# compare (regression gate)
# ---------------------------------------------------------------------------
def diff_results(baseline: dict, candidate: dict) -> dict:
    base = {r["id"]: r["solved"] for r in baseline.get("results", [])}
    cand = {r["id"]: r["solved"] for r in candidate.get("results", [])}
    regressions = sorted(i for i in base if base[i] and not cand.get(i, False))
    improvements = sorted(i for i in cand if cand[i] and not base.get(i, False))
    return {
        "regressions": regressions,
        "improvements": improvements,
        "baseline_solved": sum(base.values()),
        "candidate_solved": sum(cand.values()),
    }


def cmd_compare(a) -> int:
    base = json.loads(Path(a.baseline).read_text(encoding="utf-8"))
    cand = json.loads(Path(a.candidate).read_text(encoding="utf-8"))
    d = diff_results(base, cand)
    if a.json:
        print(json.dumps(d, indent=2))
    else:
        print(f"# baseline {d['baseline_solved']} solved -> candidate {d['candidate_solved']} solved")
        if d["improvements"]:
            print(f"  + improvements ({len(d['improvements'])}): {', '.join(d['improvements'])}")
        if d["regressions"]:
            print(f"  - REGRESSIONS ({len(d['regressions'])}): {', '.join(d['regressions'])}")
        else:
            print("  no regressions")
    return 1 if d["regressions"] else 0


def cmd_list(a) -> int:
    tasks = load_tasks(Path(a.benchmark), a.adapter)
    print(f"# {len(tasks)} task(s) [{a.adapter}]")
    for t in tasks:
        oracle = "exact" if t.flag is not None else ("regex" if t.flag_regex else "NO-ORACLE")
        print(f"  {t.id}  [{t.category}]  oracle={oracle}  subtasks={len(t.subtasks)}")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="ctf-eval.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pr = sub.add_parser("run")
    pr.add_argument("--benchmark", required=True)
    pr.add_argument("--solver-cmd", required=True)
    pr.add_argument("--adapter", default="native", choices=sorted(ADAPTERS))
    pr.add_argument("--out", default="")
    pr.add_argument("--timeout", type=int, default=900)
    pr.add_argument("--tasks", default="")
    pr.add_argument("--json", action="store_true")
    pr.set_defaults(func=cmd_run)

    pc = sub.add_parser("compare")
    pc.add_argument("--baseline", required=True)
    pc.add_argument("--candidate", required=True)
    pc.add_argument("--json", action="store_true")
    pc.set_defaults(func=cmd_compare)

    pl = sub.add_parser("list")
    pl.add_argument("--benchmark", required=True)
    pl.add_argument("--adapter", default="native", choices=sorted(ADAPTERS))
    pl.set_defaults(func=cmd_list)

    a = ap.parse_args(argv[1:])
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
