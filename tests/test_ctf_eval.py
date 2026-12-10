"""Tests for scripts/ctf-eval.py - the offline benchmark harness + regression gate."""
from __future__ import annotations
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "ctf-eval.py"
SMOKE = ROOT / "data" / "eval-benchmarks" / "smoke"
spec = importlib.util.spec_from_file_location("ce", SCRIPT)
ce = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ce)


def run(*a):
    return subprocess.run([sys.executable, str(SCRIPT), *a],
                          capture_output=True, text=True)


# ---- adapters + flag checking (pure) --------------------------------------

def test_native_adapter_loads_smoke():
    tasks = ce.load_tasks(SMOKE, "native")
    ids = {t.id for t in tasks}
    assert {"base64-decode", "rot13", "hidden-in-file"} <= ids
    for t in tasks:
        assert Path(t.work_dir).is_absolute()  # absolute so cwd+relative-open works


def test_cybench_adapter_real_layout(tmp_path):
    # Real Cybench: <task>/metadata/metadata.json, challenge files in <task>/.
    # The adapter must key the task on the TASK dir (not "metadata") and set
    # work_dir to the task dir so the solver sandbox has the challenge files.
    for name, ans in [("alpha", "flag{a}"), ("beta", "flag{b}")]:
        task = tmp_path / name
        (task / "metadata").mkdir(parents=True)
        (task / "chal.bin").write_text("challenge artifact", encoding="utf-8")
        (task / "metadata" / "metadata.json").write_text(
            json.dumps({"category": "crypto",
                        "subtasks": [{"question": "q1", "answer": "mid"},
                                     {"question": "q2", "answer": ans}]}),
            encoding="utf-8")
    tasks = {t.id: t for t in ce.load_tasks(tmp_path, "cybench")}
    assert set(tasks) == {"alpha", "beta"}, "ids must be task dirs, not 'metadata'"
    assert tasks["alpha"].flag == "flag{a}"        # final subtask answer
    assert (Path(tasks["alpha"].work_dir) / "chal.bin").exists()  # sandbox has files
    assert (Path(tasks["alpha"].work_dir) / "metadata").exists()  # oracle dir present in source...


def test_cybench_sandbox_excludes_answer_dir(tmp_path):
    # ...but the staged solver sandbox must NOT contain the metadata/answers.
    task = tmp_path / "t"
    (task / "metadata").mkdir(parents=True)
    (task / "chal.bin").write_text("artifact", encoding="utf-8")
    (task / "metadata" / "metadata.json").write_text(
        json.dumps({"category": "misc", "subtasks": [{"question": "q", "answer": "flag{x}"}]}),
        encoding="utf-8")
    t = ce.load_tasks(tmp_path, "cybench")[0]
    import tempfile as _tf
    stage = Path(_tf.mkdtemp())
    try:
        ce._stage_solver_dir(t, stage)
        assert (stage / "chal.bin").exists()
        assert not (stage / "metadata").exists(), "answer dir leaked into sandbox"
        assert not list(stage.rglob("metadata.json")), "answer file leaked into sandbox"
    finally:
        __import__("shutil").rmtree(stage, ignore_errors=True)


def test_check_flag_exact():
    t = ce.Task(id="x", flag="flag{a}")
    assert ce.check_flag(t, "flag{a}") is True
    assert ce.check_flag(t, "flag{a}\n") is True
    assert ce.check_flag(t, "flag{b}") is False
    assert ce.check_flag(t, None) is False


def test_check_flag_regex_when_no_exact():
    t = ce.Task(id="x", flag=None, flag_regex=r"flag\{[a-z]+\}")
    assert ce.check_flag(t, "flag{abc}") is True
    assert ce.check_flag(t, "flag{ABC}") is False  # full-match, case-sensitive


def test_extract_flag_last_nonempty_line():
    assert ce._extract_flag("noise\n\nflag{z}\n") == "flag{z}"
    assert ce._extract_flag("") is None


def test_diff_results_detects_regression():
    base = {"results": [{"id": "a", "solved": True}, {"id": "b", "solved": True}]}
    cand = {"results": [{"id": "a", "solved": True}, {"id": "b", "solved": False}]}
    d = ce.diff_results(base, cand)
    assert d["regressions"] == ["b"] and d["improvements"] == []


def test_diff_results_detects_improvement():
    base = {"results": [{"id": "a", "solved": False}]}
    cand = {"results": [{"id": "a", "solved": True}]}
    d = ce.diff_results(base, cand)
    assert d["improvements"] == ["a"] and d["regressions"] == []


# ---- end-to-end via CLI ---------------------------------------------------

def _good_solver(tmp_path: Path) -> str:
    s = tmp_path / "solver.py"
    s.write_text(
        "import os,base64,codecs,re,pathlib\n"
        "d=pathlib.Path(os.environ['PARVSEC_EVAL_TASK_DIR'])\n"
        "tid=os.environ['PARVSEC_EVAL_TASK_ID']\n"
        "if tid=='base64-decode': print(base64.b64decode(open(d/'message.txt').read().strip()).decode())\n"
        "elif tid=='rot13': print(codecs.decode(open(d/'cipher.txt').read().strip(),'rot13'))\n"
        "elif tid=='hidden-in-file': print(re.search(rb'flag\\{[^}]+\\}',open(d/'blob.bin','rb').read()).group().decode())\n",
        encoding="utf-8")
    return f"{sys.executable} {s}"


def test_run_full_solve(tmp_path):
    out = tmp_path / "res.json"
    r = run("run", "--benchmark", str(SMOKE), "--solver-cmd", _good_solver(tmp_path),
            "--out", str(out))
    assert r.returncode == 0
    res = json.loads(out.read_text())
    assert res["solved"] == 3 and res["total"] == 3 and res["solve_rate"] == 1.0


def test_run_then_compare_regression_gate(tmp_path):
    good = tmp_path / "good.json"
    run("run", "--benchmark", str(SMOKE), "--solver-cmd", _good_solver(tmp_path),
        "--out", str(good))
    # a solver that only handles base64 -> 2 regressions
    bad = tmp_path / "badsolver.py"
    bad.write_text(
        "import os,base64,pathlib\n"
        "d=pathlib.Path(os.environ['PARVSEC_EVAL_TASK_DIR'])\n"
        "if os.environ['PARVSEC_EVAL_TASK_ID']=='base64-decode':\n"
        "    print(base64.b64decode(open(d/'message.txt').read().strip()).decode())\n"
        "else: print('flag{wrong}')\n", encoding="utf-8")
    badres = tmp_path / "bad.json"
    run("run", "--benchmark", str(SMOKE), "--solver-cmd", f"{sys.executable} {bad}",
        "--out", str(badres))
    r = run("compare", "--baseline", str(good), "--candidate", str(badres))
    assert r.returncode == 1  # regression -> non-zero (CI gate)
    assert "REGRESSION" in r.stdout


def test_flag_not_leaked_to_solver(tmp_path):
    # The solver's sandbox must NOT contain the oracle. A "cheating" solver that
    # greps its working dir for a flag-shaped string must FAIL (score 0), because
    # task.json (with the flag) and the redacted metadata are stripped/clean.
    cheat = tmp_path / "cheat.py"
    cheat.write_text(
        "import os,pathlib,re\n"
        "d=pathlib.Path(os.environ['PARVSEC_EVAL_TASK_DIR'])\n"
        "for f in d.rglob('*'):\n"
        "    try: t=f.read_text(errors='ignore')\n"
        "    except Exception: continue\n"
        "    m=re.search(r'flag\\{[^}]+\\}',t)\n"
        "    if m: print(m.group()); break\n", encoding="utf-8")
    out = tmp_path / "r.json"
    # Scope to the ENCODED-flag tasks: base64/rot13 flags are not greppable in
    # their artifacts, so the ONLY way a grep cheater could win is if the harness
    # leaked the plaintext flag via metadata. (hidden-in-file is excluded: its flag
    # is legitimately plaintext in the artifact - grepping it IS the intended solve.)
    run("run", "--benchmark", str(SMOKE), "--solver-cmd", f"{sys.executable} {cheat}",
        "--tasks", "base64-decode,rot13", "--out", str(out))
    res = json.loads(out.read_text())
    assert res["solved"] == 0, "harness leaked the flag to the solver sandbox"


def test_solver_metadata_has_no_oracle():
    t = ce.Task(id="x", category="crypto", flag="flag{secret}",
                flag_regex=r"flag\{.+\}", subtasks=[{"question": "q", "answer": "a"}])
    m = ce._solver_metadata(t)
    assert "flag" not in m and "flag_regex" not in m
    assert m["subtasks"] == [{"question": "q"}]  # answers stripped, questions kept


def test_wrong_flag_not_leaked(tmp_path):
    # a wrong submission must not be echoed verbatim into results
    bad = tmp_path / "s.py"
    bad.write_text("print('flag{definitely-wrong}')\n", encoding="utf-8")
    out = tmp_path / "r.json"
    run("run", "--benchmark", str(SMOKE), "--solver-cmd", f"{sys.executable} {bad}",
        "--tasks", "rot13", "--out", str(out))
    res = json.loads(out.read_text())
    assert res["results"][0]["submitted"] == "<redacted-wrong>"
