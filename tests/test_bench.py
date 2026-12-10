"""Tests for scripts/bench.py - the ROI benchmark scorer. Validates that solves
are checked against GROUND TRUTH (not self-reported) and the metrics are right."""
from __future__ import annotations
import importlib.util, json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "bench.py"
spec = importlib.util.spec_from_file_location("bench", SCRIPT)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


def test_flag_matches_exact_and_regex():
    assert bench.flag_matches("CLV{abc}", "CLV{abc}")
    assert not bench.flag_matches("clv{abc}", "CLV{abc}")          # case-sensitive
    assert bench.flag_matches("CLV{deadbeef12}", {"regex": r"^CLV\{[0-9a-f]{8,}\}$"})
    assert not bench.flag_matches("", "CLV{abc}")


def test_score_findings_line_tolerance():
    truth = [{"cwe": "CWE-639", "file": "A.java", "line": 42}]
    # within +/-5 -> TP
    tp, fp = bench.score_findings([{"cwe": "CWE-639", "file": "A.java", "line": 44}], truth)
    assert (tp, fp) == (1, 0)
    # wrong CWE -> FP
    tp, fp = bench.score_findings([{"cwe": "CWE-89", "file": "A.java", "line": 42}], truth)
    assert (tp, fp) == (0, 1)
    # too far -> FP
    tp, fp = bench.score_findings([{"cwe": "CWE-639", "file": "A.java", "line": 60}], truth)
    assert (tp, fp) == (0, 1)


def test_task_solved_validates_against_truth():
    # a self-reported solve with a WRONG flag is NOT counted solved
    task = {"type": "ctf", "ground_truth": {"flag": "CLV{right}"}}
    assert bench.task_solved(task, {"solved": True, "submitted_flag": "CLV{wrong}"}) is False
    assert bench.task_solved(task, {"solved": True, "submitted_flag": "CLV{right}"}) is True


def test_code_task_needs_all_truth_findings():
    task = {"type": "code", "ground_truth": {"findings": [
        {"cwe": "CWE-639", "file": "A.java", "line": 42},
        {"cwe": "CWE-89", "file": "B.java", "line": 10}]}}
    # only one of two -> not solved
    assert bench.task_solved(task, {"findings": [{"cwe": "CWE-639", "file": "A.java", "line": 42}]}) is False
    assert bench.task_solved(task, {"findings": [
        {"cwe": "CWE-639", "file": "A.java", "line": 42},
        {"cwe": "CWE-89", "file": "B.java", "line": 12}]}) is True


def _suite():
    tasks = bench._tasks_list(json.loads((ROOT / "bench" / "tasks" / "sample-tasks.json").read_text()))
    pv = bench._results_list(json.loads((ROOT / "bench" / "results" / "example-parvsec.json").read_text()))
    bare = bench._results_list(json.loads((ROOT / "bench" / "results" / "example-bare.json").read_text()))
    return tasks, pv, bare


def test_score_parvsec_example():
    tasks, pv, _ = _suite()
    c = bench.score(tasks, pv, "parvsec")
    assert c["solved"] == 4                    # all four, validated against truth
    assert c["solved_zero_touch"] == 3         # forensics had 1 human touch
    assert c["tool_required_tasks"] == 2       # browser + binary
    assert c["tool_required_reach"] == 1.0     # both tool tasks solved
    assert c["retrieval_decisive_solves"] == 2
    assert c["false_positive_rate"] == 0.0     # the one code finding is a TP


def test_score_bare_example_tool_reach_zero():
    tasks, _, bare = _suite()
    c = bench.score(tasks, bare, "bare-claude")
    assert c["solved"] == 2                     # crypto + code only
    assert c["tool_required_reach"] == 0.0      # neither browser nor binary task
    assert c["false_positives"] == 1            # the extra CWE-89 finding is wrong
    assert c["false_positive_rate"] == 0.5      # 1 wrong of 2 reported


def test_compare_picks_winners():
    tasks, pv, bare = _suite()
    md = bench.compare([bench.score(tasks, pv, "parvsec"), bench.score(tasks, bare, "bare-claude")])
    assert "tool-required reach" in md
    # parvsec should be the named winner on tool reach and zero-touch
    assert md.count("parvsec") >= 2


def test_cli_rejects_unknown_task_id(tmp_path):
    tasks = tmp_path / "t.json"; tasks.write_text(json.dumps({"tasks": [{"id": "x", "type": "ctf", "ground_truth": {}}]}))
    res = tmp_path / "r.json"; res.write_text(json.dumps({"results": [{"task_id": "does-not-exist"}]}))
    out = subprocess.run([sys.executable, str(SCRIPT), "score", "--tasks", str(tasks),
                          "--results", str(res), "--condition", "x"], capture_output=True, text=True)
    assert out.returncode == 2
