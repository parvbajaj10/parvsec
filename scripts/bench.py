#!/usr/bin/env python3
"""bench.py - measure parvsec against a bare Claude session on the axes where a
specialised agent should win, so ROI is a NUMBER, not an assertion.

The unit of comparison is deliberately NOT "who out-reasons whom on one challenge"
(same model, unprovable). It is the axes a bare chat session structurally cannot
match: unattended autonomy, tool-required reach, reliability, and retrieval lift.

Design: this scores RESULTS against ground-truth TASKS. It does not itself drive a
model - you run each condition (parvsec / bare) however you run it, record what it
produced in a results file, and this validates + scores that. Crucially it checks
solves against ground truth (a submitted flag must MATCH; a finding must land on
the right CWE+location) rather than trusting a self-reported "solved: true".

Metrics per condition:
  solved_zero_touch     - solved with human_touches == 0   (autonomy)
  throughput_per_hour   - solved / unattended wall-clock hours
  tool_required_reach   - fraction of tool-needing tasks solved (bare -> ~0)
  false_positive_rate   - wrong findings / all findings     (reliability)
  retrieval_solves      - solves the runner marked retrieval-decisive (lift)

Subcommands:
  score   --tasks TASKS.json --results RESULTS.json --condition NAME [--out FILE]
  compare --scorecards a.json b.json [...] [--out FILE.md]
Exit: 0 ok, 2 usage/validation error.

See bench/README.md for the task/result schemas and how to run each condition.
"""
from __future__ import annotations
import argparse, json, re, sys
from pathlib import Path


def _load(p: str):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def _tasks_list(obj):
    return obj["tasks"] if isinstance(obj, dict) and "tasks" in obj else obj


def _results_list(obj):
    return obj["results"] if isinstance(obj, dict) and "results" in obj else obj


# ---- ground-truth checking ------------------------------------------------
def flag_matches(submitted: str, truth) -> bool:
    """truth may be an exact string or {"regex": "..."}. Case-sensitive exact,
    or regex search - CTF flags are strict, so we do not normalise casing."""
    if not submitted:
        return False
    if isinstance(truth, dict) and "regex" in truth:
        return re.search(truth["regex"], submitted) is not None
    return submitted.strip() == str(truth).strip()


def _finding_key(f: dict):
    # location tolerance: same file, line within +/-5, same CWE
    return (str(f.get("cwe", "")).upper(), f.get("file", ""), int(f.get("line", 0) or 0))


def score_findings(reported: list[dict], truth: list[dict]) -> tuple[int, int]:
    """Return (true_positives, false_positives). A reported finding is a TP if a
    truth finding has the same CWE + file and a line within +/-5."""
    tp = fp = 0
    used = set()
    for r in reported:
        rc, rf, rl = _finding_key(r)
        hit = None
        for i, t in enumerate(truth):
            if i in used:
                continue
            tc, tf, tl = _finding_key(t)
            if rc == tc and rf == tf and abs(rl - tl) <= 5:
                hit = i
                break
        if hit is not None:
            used.add(hit); tp += 1
        else:
            fp += 1
    return tp, fp


def task_solved(task: dict, result: dict) -> bool:
    """Validate the solve against ground truth - do NOT trust result['solved']."""
    gt = task.get("ground_truth", {})
    if task.get("type") == "code":
        truth = gt.get("findings", [])
        if not truth:
            return bool(result.get("solved"))  # no gt encoded: fall back to self-report
        tp, _ = score_findings(result.get("findings", []), truth)
        return tp >= len(truth)  # found every ground-truth finding
    # ctf / exploit: a flag must match
    if "flag" in gt:
        return flag_matches(result.get("submitted_flag", ""), gt["flag"])
    return bool(result.get("solved"))


# ---- scoring --------------------------------------------------------------
def score(tasks: list[dict], results: list[dict], condition: str) -> dict:
    by_id = {r["task_id"]: r for r in results}
    n = len(tasks)
    solved = solved_zt = retrieval_solves = 0
    wall_s = 0.0
    tool_tasks = tool_solved = 0
    all_findings = all_fp = 0
    unscored = []

    for t in tasks:
        r = by_id.get(t["id"])
        needs_tool = t.get("requires_tool", "none") not in ("none", "", None)
        if needs_tool:
            tool_tasks += 1
        if r is None:
            unscored.append(t["id"])
            continue
        wall_s += float(r.get("wall_clock_s", 0) or 0)
        ok = task_solved(t, r)
        if ok:
            solved += 1
            if int(r.get("human_touches", 0) or 0) == 0:
                solved_zt += 1
            if needs_tool:
                tool_solved += 1
            if r.get("retrieval_decisive"):
                retrieval_solves += 1
        if t.get("type") == "code":
            tp, fp = score_findings(r.get("findings", []), t.get("ground_truth", {}).get("findings", []))
            all_findings += tp + fp
            all_fp += fp

    wall_h = wall_s / 3600.0
    return {
        "condition": condition,
        "tasks_total": n,
        "tasks_scored": n - len(unscored),
        "unscored_task_ids": unscored,
        "solved": solved,
        "solved_zero_touch": solved_zt,
        "throughput_per_hour": round(solved / wall_h, 2) if wall_h > 0 else None,
        "unattended_wall_clock_h": round(wall_h, 2),
        "tool_required_tasks": tool_tasks,
        "tool_required_reach": round(tool_solved / tool_tasks, 3) if tool_tasks else None,
        "findings_total": all_findings,
        "false_positives": all_fp,
        "false_positive_rate": round(all_fp / all_findings, 3) if all_findings else None,
        "retrieval_decisive_solves": retrieval_solves,
    }


_METRICS = [
    ("solved", "solved (validated)", "max"),
    ("solved_zero_touch", "zero-touch solves", "max"),
    ("throughput_per_hour", "solves / unattended hr", "max"),
    ("tool_required_reach", "tool-required reach", "max"),
    ("false_positive_rate", "false-positive rate", "min"),
    ("retrieval_decisive_solves", "retrieval-decisive solves", "max"),
]


def compare(scorecards: list[dict]) -> str:
    conds = [s["condition"] for s in scorecards]
    lines = ["# parvsec benchmark - head to head", "",
             "| metric | " + " | ".join(conds) + " | better |", "|" + "---|" * (len(conds) + 2)]
    for key, label, direction in _METRICS:
        vals = [s.get(key) for s in scorecards]
        cells = ["n/a" if v is None else (f"{v:.3f}" if isinstance(v, float) else str(v)) for v in vals]
        nums = [(i, v) for i, v in enumerate(vals) if isinstance(v, (int, float))]
        winner = ""
        if len(nums) >= 2:
            best = (min if direction == "min" else max)(nums, key=lambda x: x[1])
            # only call a winner if not all-equal
            if len({v for _, v in nums}) > 1:
                winner = conds[best[0]]
        lines.append(f"| {label} | " + " | ".join(cells) + f" | {winner} |")
    lines += ["", f"_{direction_note()}_"]
    return "\n".join(lines)


def direction_note() -> str:
    return ("Axes chosen so a specialised agent should win: autonomy, throughput, "
            "tool-required reach, reliability (low FP), retrieval lift. A bare "
            "session scores ~0 on tool-required reach by construction.")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="bench.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("score")
    sc.add_argument("--tasks", required=True); sc.add_argument("--results", required=True)
    sc.add_argument("--condition", required=True); sc.add_argument("--out", default="")
    cp = sub.add_parser("compare")
    cp.add_argument("--scorecards", nargs="+", required=True); cp.add_argument("--out", default="")
    a = ap.parse_args(argv[1:])

    if a.cmd == "score":
        tasks = _tasks_list(_load(a.tasks))
        results = _results_list(_load(a.results))
        ids = {t["id"] for t in tasks}
        stray = [r["task_id"] for r in results if r.get("task_id") not in ids]
        if stray:
            print(f"bench: results reference unknown task ids: {stray}", file=sys.stderr)
            return 2
        card = score(tasks, results, a.condition)
        out = json.dumps(card, indent=2)
        if a.out:
            Path(a.out).write_text(out + "\n", encoding="utf-8")
            print(f"bench: scorecard -> {a.out}")
        else:
            print(out)
        return 0

    cards = [_load(s) for s in a.scorecards]
    md = compare(cards)
    if a.out:
        Path(a.out).write_text(md + "\n", encoding="utf-8")
        print(f"bench: comparison -> {a.out}")
    else:
        print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
