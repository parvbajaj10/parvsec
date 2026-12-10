"""Tests for scripts/ctf-learn.py - the CTF self-learning loop (solve writeback +
lessons), with mandatory secret redaction."""
from __future__ import annotations
import importlib.util, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ctflearn", ROOT / "scripts" / "ctf-learn.py")
cl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cl)


def test_redact_flags_and_secrets():
    r = cl.redact("flag is CLV{deadbeef12345678} and passphrase=hunter2 key: 0123456789abcdef00")
    assert "CLV{" not in r and "deadbeef" not in r
    assert "<FLAG>" in r
    assert "hunter2" not in r and "<REDACTED>" in r
    assert "0123456789abcdef00" not in r          # long hex redacted


def test_is_solved_variants():
    assert cl._is_solved({"status": "solved"})
    assert cl._is_solved({"flags": 5, "captured": 5})
    assert not cl._is_solved({"status": "parked"})
    assert not cl._is_solved({"flags": 5, "captured": 3})


def test_distill_solve_redacts_and_shapes():
    c = {"title": "Project Chimera", "category": "Web Exploitation", "difficulty": "INSANE",
         "status": "solved", "tags": ["ssrf", "idor"],
         "solution_technique": "IDOR -> XOR key chimera -> SSRF to http://x.internal, flag CLV{abc12345}"}
    rec = cl.distill_solve(c, "codelivly")
    assert rec["source"] == "parvsec-solved"
    assert rec["vuln_type"] == "Web Exploitation"
    assert rec["link"] == "parvsec://codelivly/project-chimera"
    assert "CLV{" not in rec["technique"] and "<FLAG>" in rec["technique"]
    assert "ssrf" in rec["tags"]


def test_distill_skips_unsolved():
    assert cl.distill_solve({"title": "x", "status": "parked"}, "p") is None


def test_record_solve_dedup(tmp_path):
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"platform": "codelivly", "remaining": [
        {"title": "A", "status": "solved", "category": "web", "solution_technique": "sqli union"},
        {"title": "B", "flags": 2, "captured": 2, "category": "crypto"},
        {"title": "C", "status": "parked"}]}))
    out = tmp_path / "solved.jsonl"
    cl.main(["ctf-learn.py", "record-solve", "--state", str(state), "--out", str(out)])
    lines = out.read_text().strip().splitlines()
    assert len(lines) == 2                       # A + B, not the parked C
    # re-run adds nothing (dedup by title)
    cl.main(["ctf-learn.py", "record-solve", "--state", str(state), "--out", str(out)])
    assert len(out.read_text().strip().splitlines()) == 2


def test_record_and_read_lessons(tmp_path):
    log = tmp_path / "lessons.jsonl"
    cl.main(["ctf-learn.py", "record-lesson", "--out", str(log), "--category", "session",
             "--text", "second login revokes; keep the tab closed"])
    cl.main(["ctf-learn.py", "record-lesson", "--out", str(log), "--category", "recon",
             "--text", "brute internal-host permutations"])
    rows = [json.loads(l) for l in log.read_text().splitlines()]
    assert len(rows) == 2 and rows[0]["category"] == "session"


def test_solved_corpus_is_queryable_by_prior_art(tmp_path):
    # the whole point: a recorded solve is retrievable via prior-art-query --name
    import subprocess, sys
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"platform": "codelivly", "remaining": [
        {"title": "Sunset Serenade", "status": "solved", "category": "web", "tags": ["jwt"],
         "solution_technique": "forge alg:none JWT to admin"}]}))
    corpus = tmp_path / "ctf-solved"; corpus.mkdir()
    out = corpus / "writeups.jsonl"
    cl.main(["ctf-learn.py", "record-solve", "--state", str(state), "--out", str(out)])
    q = subprocess.run([sys.executable, str(ROOT / "scripts" / "prior-art-query.py"),
                        "--corpus", str(corpus), "--name", "Sunset Serenade", "--json"],
                       capture_output=True, text=True)
    d = json.loads(q.stdout)
    assert d["duplicate"] == "DUPLICATE"          # recurring challenge -> known solution


def test_record_solve_reads_wargame_levels(tmp_path):
    """Regression: a progressive-wargame state uses a levels{} dict, not
    challenges[]. record-solve must flatten it (venatus recorded 0 before)."""
    state = tmp_path / "state.json"
    state.write_text(json.dumps({
        "platform": "venatus",
        "levels": {
            "1": {"status": "solved", "title": "The Hidden Word",
                  "technique": "answer in page source"},
            "2": {"status": "solved", "title": "Image Metadata",
                  "technique": "EXIF Copyright via exiftool"},
            "3": {"status": "in_progress", "title": "WIP", "technique": "n/a"},
        },
    }), encoding="utf-8")
    out = tmp_path / "corpus.jsonl"
    ns = type("A", (), dict(state=str(state), out=str(out), platform="", expect=None))()
    assert cl.cmd_record_solve(ns) == 0
    rows = [json.loads(l) for l in out.read_text().splitlines()]
    assert len(rows) == 2  # only the two solved levels
    titles = {r["title"] for r in rows}
    assert "Level 1 - The Hidden Word" in titles
    assert all(r["vuln_type"] == "wargame" for r in rows)


def test_record_solve_expect_gate_fails_on_zero(tmp_path):
    """--expect N exits 3 when fewer than N rows are added (schema-mismatch guard)."""
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"platform": "x", "nothing": True}), encoding="utf-8")
    out = tmp_path / "corpus.jsonl"
    ns = type("A", (), dict(state=str(state), out=str(out), platform="", expect=5))()
    assert cl.cmd_record_solve(ns) == 3


def test_redact_high_entropy_id():
    # a short mixed-case+digit instance id must be redacted; technique words kept
    assert "<ID>" in cl.redact("pastebin id 76L3RPAn in EXIF")
    assert cl.redact("woff2 AES-256 base64 SoX") == "woff2 AES-256 base64 SoX"
