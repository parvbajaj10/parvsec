"""Tests for scripts/validate-outputs.py and schemas/*.json."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def run_validate(output_dir: Path, plugin_root: Path, skip: list[str] | None = None):
    args = [sys.executable, str(plugin_root / "scripts" / "validate-outputs.py"),
            str(output_dir), "--plugin-root", str(plugin_root)]
    for s in (skip or []):
        args.extend(["--skip", s])
    return subprocess.run(args, capture_output=True, text=True, check=False)


def _write_full_valid_outputs(out: Path):
    """Write a minimally valid set of all seven artefacts."""
    (out / "findings").mkdir(exist_ok=True)
    out.joinpath("intake.json").write_text(json.dumps({
        "schema_version": "1.0",
        "repo": "test",
        "repo_path": "/tmp/test",
        "scan_mode": "full-repo",
        "scan_date": "2026-04-23",
        "parvsec_version": "1.0.0",
        "plugin_root": "/tmp/pr",
        "plugin_data_dir": "/tmp/pd",
        "orchestrator_mode": "inline-single-agent",
        "threat_context_ok": True,
        "history_cache_hit": True,
        "pattern_audit_ok": True,
        "reviewers_ok": True,
        "evidence_verified_count": 0,
        "evidence_quarantined_count": 0,
        "partial_scan": False,
    }))
    out.joinpath("findings.json").write_text(json.dumps({
        "metadata": {"repo": "test", "scan_date": "2026-04-23", "scan_scope": "full-repo"},
        "findings": [],
    }))
    out.joinpath("verify-evidence.json").write_text(json.dumps({
        "verified_at": "2026-04-23T00:00:00Z",
        "repo_root": "/tmp/repo",
        "output_dir": str(out),
        "total_findings": 0,
        "verified": 0,
        "quarantined": 0,
        "results": [],
    }))
    out.joinpath("phase4-errors.json").write_text(json.dumps({
        "phase": "scan",
        "started_at": "2026-04-23T00:00:00Z",
        "orchestrator_mode": "inline-single-agent",
        "reviewers": [],
    }))
    out.joinpath("dedupe-results.json").write_text(json.dumps({
        "results": [],
    }))
    out.joinpath("judge-verdicts.json").write_text(json.dumps({
        "verdicts": [],
    }))


def test_valid_full_set_passes(tmp_path, request):
    plugin_root = Path(request.config.rootpath)
    out = tmp_path / "sr"; out.mkdir()
    _write_full_valid_outputs(out)
    r = run_validate(out, plugin_root)
    assert r.returncode == 0, r.stdout + "\n" + r.stderr


def test_missing_required_fails(tmp_path, request):
    plugin_root = Path(request.config.rootpath)
    out = tmp_path / "sr"; out.mkdir()
    _write_full_valid_outputs(out)
    (out / "findings.json").unlink()
    r = run_validate(out, plugin_root)
    assert r.returncode == 1
    assert "MISS" in r.stdout
    assert "findings.json" in r.stdout


def test_bad_finding_enum_fails(tmp_path, request):
    plugin_root = Path(request.config.rootpath)
    out = tmp_path / "sr"; out.mkdir()
    _write_full_valid_outputs(out)
    out.joinpath("findings.json").write_text(json.dumps({
        "metadata": {"repo": "t", "scan_date": "x", "scan_scope": "full-repo"},
        "findings": [{
            "id": "FIND-001",
            "finding_id": "JKR-aaaaaaaaaaaa",
            "reviewer_original_id": "JKR-001",
            "title": "a reasonably long title that is > 10 chars",
            "cwe": "CWE-89",
            "technical_severity": "nonsense",
            "operational_priority": "novel",
            "merged_priority": "high",
            "confidence": "high",
            "verdict": "confirmed",
            "dedupe_status": "net_new_candidate",
        }],
    }))
    r = run_validate(out, plugin_root)
    assert r.returncode == 1
    assert "technical_severity" in r.stdout


def test_bad_id_pattern_fails(tmp_path, request):
    plugin_root = Path(request.config.rootpath)
    out = tmp_path / "sr"; out.mkdir()
    _write_full_valid_outputs(out)
    out.joinpath("findings.json").write_text(json.dumps({
        "metadata": {"repo": "t", "scan_date": "x", "scan_scope": "full-repo"},
        "findings": [{
            "id": "FIND-1",   # too few digits; pattern is FIND-\d{3,}
            "finding_id": "JKR-aaaaaaaaaaaa",
            "reviewer_original_id": "JKR-001",
            "title": "a reasonably long title",
            "cwe": "CWE-89",
            "technical_severity": "high",
            "operational_priority": "novel",
            "merged_priority": "high",
            "confidence": "high",
            "verdict": "confirmed",
            "dedupe_status": "net_new_candidate",
        }],
    }))
    r = run_validate(out, plugin_root)
    assert r.returncode == 1
    assert "does not match" in r.stdout or "FIND-" in r.stdout
