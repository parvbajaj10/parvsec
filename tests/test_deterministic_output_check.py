"""Tests for scripts/deterministic-output-check.py."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "deterministic-output-check.py"


def _write(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data), encoding="utf-8")


def run(a: Path, b: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(a), str(b)],
        capture_output=True, text=True, check=False,
    )


def test_identical(tmp_path):
    findings = {"findings": [{"finding_id": "JKR-1", "title": "x"}], "scan_date": "2026-04-23"}
    a = tmp_path / "a.json"; b = tmp_path / "b.json"
    _write(a, findings)
    _write(b, dict(findings, scan_date="2026-05-01"))  # timestamp diff only
    result = run(a, b)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "deterministic" in result.stdout


def test_diverge(tmp_path):
    a = tmp_path / "a.json"; b = tmp_path / "b.json"
    _write(a, {"findings": [{"finding_id": "JKR-1"}]})
    _write(b, {"findings": [{"finding_id": "JKR-2"}]})
    result = run(a, b)
    assert result.returncode == 1
    assert "DIVERGENCE" in result.stdout


def test_malformed(tmp_path):
    a = tmp_path / "a.json"; b = tmp_path / "b.json"
    a.write_text("{not json", encoding="utf-8")
    b.write_text("{}", encoding="utf-8")
    result = run(a, b)
    assert result.returncode == 2
