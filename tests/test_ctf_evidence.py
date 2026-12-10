"""Tests for scripts/ctf-evidence.py - the cross-level clue index."""
from __future__ import annotations
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "ctf-evidence.py"
spec = importlib.util.spec_from_file_location("ev", SCRIPT)
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)


def run(*a):
    return subprocess.run([sys.executable, str(SCRIPT), *a],
                          capture_output=True, text=True)


def test_add_then_query(tmp_path):
    f = tmp_path / "ev.jsonl"
    r = run("add", "--file", str(f), "--level", "2", "--kind", "exif",
            "--field", "LensManufacturer", "--value", "76L3RPAn")
    assert r.returncode == 0 and "indexed" in r.stdout
    rows = [json.loads(l) for l in f.read_text().splitlines()]
    assert len(rows) == 1 and rows[0]["value"] == "76L3RPAn"
    assert rows[0]["used"] is False


def test_dedupe_same_clue(tmp_path):
    f = tmp_path / "ev.jsonl"
    run("add", "--file", str(f), "--level", "2", "--field", "x", "--value", "v")
    run("add", "--file", str(f), "--level", "2", "--field", "x", "--value", "v")
    rows = f.read_text().splitlines()
    assert len(rows) == 1  # not appended twice


def test_unused_only_filter(tmp_path):
    f = tmp_path / "ev.jsonl"
    run("add", "--file", str(f), "--level", "1", "--field", "a", "--value", "1", "--used")
    run("add", "--file", str(f), "--level", "2", "--field", "b", "--value", "2")
    rows = ev._read(f)
    hits = ev._match(rows, unused_only=True)
    assert len(hits) == 1 and hits[0]["field"] == "b"


def test_keyword_match(tmp_path):
    f = tmp_path / "ev.jsonl"
    run("add", "--file", str(f), "--level", "3", "--field", "url", "--value",
        "pastebin.com/raw/abc", "--note", "from spectrogram")
    rows = ev._read(f)
    assert len(ev._match(rows, keyword="pastebin")) == 1
    assert len(ev._match(rows, keyword="spectrogram")) == 1
    assert len(ev._match(rows, keyword="nope")) == 0


def test_mark_used(tmp_path):
    f = tmp_path / "ev.jsonl"
    run("add", "--file", str(f), "--level", "5", "--field", "k", "--value", "v")
    r = run("mark-used", "--file", str(f), "--id", "1")
    assert r.returncode == 0
    assert ev._read(f)[0]["used"] is True


def test_query_missing_file_is_clean(tmp_path):
    r = run("query", "--file", str(tmp_path / "nope.jsonl"), "--keyword", "x")
    assert r.returncode == 0 and "no matching" in r.stdout
