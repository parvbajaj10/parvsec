"""Tests for emit-phase-timings.py, its schema, and the emit-scan-complete
timing passthrough.

The phase-timings.json artefact is OPTIONAL - validate-outputs.py must not
require it. These tests assert both the happy-path structure and the graceful
absence contract.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


PLUGIN_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = PLUGIN_ROOT / "scripts"


def run(script: str, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    e = os.environ.copy()
    if env:
        e.update(env)
    return subprocess.run(
        [sys.executable, str(SCRIPTS / script), *args],
        capture_output=True, text=True, check=False, env=e,
    )


# ---- emit-phase-timings ----

def test_init_creates_envelope(tmp_path):
    r = run("emit-phase-timings.py", str(tmp_path), "--init",
            "--scan-mode", "pr-diff",
            "--repo", "backend",
            "--started-at", "2026-04-24T10:00:00Z",
            "--reviewer-execution-mode", "sub-agent-parallel",
            "--pr-context-cache-status", "miss",
            "--pr-fast-reviewers", "true")
    assert r.returncode == 0, r.stderr
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    assert data["schema_version"] == "1.0"
    assert data["scan_mode"] == "pr-diff"
    assert data["repo"] == "backend"
    assert data["reviewer_execution_mode"] == "sub-agent-parallel"
    assert data["pr_context_cache_status"] == "miss"
    assert data["pr_fast_reviewers_flag"] is True
    assert data["phases"] == {}
    assert data["reviewers"] == {}


def test_init_auto_populates_started_at_when_omitted(tmp_path):
    """--started-at is optional - emitter uses now() when missing. This is
    the contract that removes shell `date` from parvsec.md's prompt."""
    r = run("emit-phase-timings.py", str(tmp_path), "--init",
            "--scan-mode", "pr-diff",
            "--repo", "backend",
            "--reviewer-execution-mode", "sub-agent-parallel")
    assert r.returncode == 0, r.stderr
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    # Timestamp shape: YYYY-MM-DDTHH:MM:SSZ
    assert data["started_at"]
    assert data["started_at"].endswith("Z")
    assert "T" in data["started_at"]


def test_finalize_auto_populates_finished_at_when_omitted(tmp_path):
    run("emit-phase-timings.py", str(tmp_path), "--init",
        "--scan-mode", "pr-diff", "--repo", "backend",
        "--started-at", "2026-04-24T10:00:00Z",
        "--reviewer-execution-mode", "sub-agent-parallel")
    r = run("emit-phase-timings.py", str(tmp_path), "--finalize")
    assert r.returncode == 0
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    assert data["finished_at"].endswith("Z")


def test_unset_fast_flag_passes_false_explicitly(tmp_path):
    """Regression for the original empty-expansion bug: `--pr-fast-reviewers false`
    is a valid invocation. Without this contract, parvsec's default PR path
    would pass a bare `--pr-fast-reviewers` and argparse would reject it."""
    r = run("emit-phase-timings.py", str(tmp_path), "--init",
            "--scan-mode", "pr-diff", "--repo", "backend",
            "--reviewer-execution-mode", "sub-agent-parallel",
            "--pr-fast-reviewers", "false")
    assert r.returncode == 0, r.stderr
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    assert data["pr_fast_reviewers_flag"] is False


def test_phase_entry_merges_into_envelope(tmp_path):
    run("emit-phase-timings.py", str(tmp_path), "--init",
        "--scan-mode", "pr-diff", "--repo", "backend",
        "--started-at", "2026-04-24T10:00:00Z",
        "--reviewer-execution-mode", "sub-agent-parallel")
    r = run("emit-phase-timings.py", str(tmp_path),
            "--phase", "scan", "--seconds", "45.6")
    assert r.returncode == 0, r.stderr
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    assert data["phases"]["scan"]["seconds"] == 45.6


def test_skipped_phase_records_reason(tmp_path):
    run("emit-phase-timings.py", str(tmp_path), "--init",
        "--scan-mode", "pr-diff", "--repo", "backend",
        "--started-at", "2026-04-24T10:00:00Z",
        "--reviewer-execution-mode", "sub-agent-parallel")
    r = run("emit-phase-timings.py", str(tmp_path),
            "--phase", "threat_context", "--seconds", "0",
            "--skipped", "true", "--skip-reason", "mode=off")
    assert r.returncode == 0
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    assert data["phases"]["threat_context"]["skipped"] is True
    assert data["phases"]["threat_context"]["skip_reason"] == "mode=off"


def test_reviewer_entry_captures_variant_and_status(tmp_path):
    run("emit-phase-timings.py", str(tmp_path), "--init",
        "--scan-mode", "pr-diff", "--repo", "backend",
        "--started-at", "2026-04-24T10:00:00Z",
        "--reviewer-execution-mode", "sub-agent-fast-parallel")
    r = run("emit-phase-timings.py", str(tmp_path),
            "--reviewer", "java-kotlin-reviewer-fast",
            "--seconds", "22.1",
            "--variant", "fast",
            "--status", "ok",
            "--findings-written", "3")
    assert r.returncode == 0
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    entry = data["reviewers"]["java_kotlin_reviewer_fast"]
    assert entry["variant"] == "fast"
    assert entry["status"] == "ok"
    assert entry["findings_written"] == 3
    assert entry["seconds"] == 22.1


def test_finalize_computes_total_from_timestamps(tmp_path):
    run("emit-phase-timings.py", str(tmp_path), "--init",
        "--scan-mode", "pr-diff", "--repo", "backend",
        "--started-at", "2026-04-24T10:00:00Z",
        "--reviewer-execution-mode", "sub-agent-parallel")
    r = run("emit-phase-timings.py", str(tmp_path),
            "--finalize", "--finished-at", "2026-04-24T10:01:30Z")
    assert r.returncode == 0
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    assert data["total_seconds"] == 90.0
    assert data["finished_at"] == "2026-04-24T10:01:30Z"


def test_schema_validation_passes_on_real_output(tmp_path):
    # Build a full valid artefact then run it through validate-outputs.py
    run("emit-phase-timings.py", str(tmp_path), "--init",
        "--scan-mode", "pr-diff", "--repo", "backend",
        "--started-at", "2026-04-24T10:00:00Z",
        "--reviewer-execution-mode", "sub-agent-fast-parallel",
        "--pr-context-cache-status", "hit",
        "--pr-fast-reviewers", "true")
    run("emit-phase-timings.py", str(tmp_path),
        "--phase", "scan", "--seconds", "12.5")
    run("emit-phase-timings.py", str(tmp_path),
        "--reviewer", "api-authz-reviewer-fast", "--seconds", "6.1",
        "--variant", "fast", "--status", "ok")
    run("emit-phase-timings.py", str(tmp_path),
        "--finalize", "--finished-at", "2026-04-24T10:00:13Z")
    # Run schema validation - skip required artefacts we don't have here
    r = run("validate-outputs.py", str(tmp_path),
            "--skip", "findings.json",
            "--skip", "verify-evidence.json",
            "--skip", "phase4-errors.json",
            "--skip", "dedupe-results.json",
            "--skip", "judge-verdicts.json")
    assert r.returncode == 0, r.stdout


def test_phase_timings_is_optional_for_validate(tmp_path):
    # No phase-timings.json at all - validate-outputs must still be OK when
    # required files are skipped.
    r = run("validate-outputs.py", str(tmp_path),
            "--skip", "findings.json",
            "--skip", "verify-evidence.json",
            "--skip", "phase4-errors.json",
            "--skip", "dedupe-results.json",
            "--skip", "judge-verdicts.json")
    assert r.returncode == 0, r.stdout


# ---- emit-scan-complete timing passthrough ----

def test_emit_scan_complete_includes_timing_lines_when_present(tmp_path):
    (tmp_path / "INTAKE.md").write_text(
        '---\nrepo_name: test\nscan_mode: pr-diff\n---\n', encoding="utf-8")
    (tmp_path / "findings.json").write_text(json.dumps({
        "metadata": {"repo": "test", "scan_scope": "pr-diff"},
        "findings": [{"merged_priority": "low", "verdict": "confirmed"}],
    }), encoding="utf-8")
    (tmp_path / "phase-timings.json").write_text(json.dumps({
        "schema_version": "1.0",
        "scan_mode": "pr-diff",
        "repo": "test",
        "started_at": "2026-04-24T10:00:00Z",
        "finished_at": "2026-04-24T10:01:00Z",
        "total_seconds": 60.0,
        "reviewer_execution_mode": "sub-agent-fast-parallel",
        "pr_context_cache_status": "hit",
        "pr_fast_reviewers_flag": True,
        "phases": {"scan": {"seconds": 45.0}},
        "reviewers": {
            "java-kotlin-reviewer-fast": {
                "seconds": 30.0, "variant": "fast", "status": "ok",
            },
            "api-authz-reviewer-fast": {
                "seconds": 15.0, "variant": "fast", "status": "ok",
            },
        },
    }), encoding="utf-8")
    r = run("emit-scan-complete.py", str(tmp_path))
    assert r.returncode == 0
    assert "total_seconds=60.0" in r.stdout
    assert "reviewer_execution_mode=sub-agent-fast-parallel" in r.stdout
    assert "pr_context_cache_status=hit" in r.stdout
    assert "pr_fast_reviewers=true" in r.stdout
    # Slowest-first ordering
    jkr_idx = r.stdout.find("java-kotlin-reviewer-fast")
    azr_idx = r.stdout.find("api-authz-reviewer-fast")
    assert jkr_idx != -1 and azr_idx != -1 and jkr_idx < azr_idx


# ---- phase-start / phase-end pair (removes shell `date` dependency) ----

def _init_minimal(tmp_path):
    run("emit-phase-timings.py", str(tmp_path), "--init",
        "--scan-mode", "pr-diff", "--repo", "backend",
        "--reviewer-execution-mode", "sub-agent-parallel")


def test_phase_start_tracks_open_phase(tmp_path):
    _init_minimal(tmp_path)
    r = run("emit-phase-timings.py", str(tmp_path), "--phase-start", "scan")
    assert r.returncode == 0
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    assert "scan" in data["_open_phases"]
    # Not yet in finalized phases
    assert "scan" not in data["phases"]


def test_phase_end_closes_and_computes_seconds(tmp_path):
    _init_minimal(tmp_path)
    # Explicit timestamps so the delta is deterministic
    run("emit-phase-timings.py", str(tmp_path), "--phase-start", "scan",
        "--started-at", "2026-04-24T10:00:00Z")
    r = run("emit-phase-timings.py", str(tmp_path), "--phase-end", "scan",
            "--finished-at", "2026-04-24T10:00:45Z")
    assert r.returncode == 0
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    assert data["phases"]["scan"]["seconds"] == 45.0
    assert "scan" not in data.get("_open_phases", {})


def test_phase_end_without_start_emits_zero_and_warns(tmp_path):
    _init_minimal(tmp_path)
    r = run("emit-phase-timings.py", str(tmp_path), "--phase-end", "scan")
    # Graceful degrade - still exit 0, still writes the file
    assert r.returncode == 0, r.stderr
    assert "no open --phase-start" in r.stderr
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    assert data["phases"]["scan"]["seconds"] == 0.0


def test_phase_end_auto_now_when_finished_at_omitted(tmp_path):
    _init_minimal(tmp_path)
    run("emit-phase-timings.py", str(tmp_path), "--phase-start", "context")
    r = run("emit-phase-timings.py", str(tmp_path), "--phase-end", "context")
    assert r.returncode == 0
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    # Seconds ≥ 0 and < a few (real-time between the two subprocess calls)
    assert 0.0 <= data["phases"]["context"]["seconds"] < 10.0


def test_finalize_strips_transient_trackers(tmp_path):
    _init_minimal(tmp_path)
    run("emit-phase-timings.py", str(tmp_path), "--phase-start", "scan")
    # Leave one open on purpose - finalize should clean up regardless
    run("emit-phase-timings.py", str(tmp_path), "--finalize")
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    assert "_open_phases" not in data
    assert "_open_reviewers" not in data


# ---- reviewer-start / reviewer-end pair ----

def test_reviewer_start_tracks_open_reviewer(tmp_path):
    _init_minimal(tmp_path)
    r = run("emit-phase-timings.py", str(tmp_path),
            "--reviewer-start", "java-kotlin-reviewer")
    assert r.returncode == 0
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    # Names are normalized: dashes collapse to underscores so dash- and
    # underscore-form callers cannot create separate keys for the same lane.
    assert "java_kotlin_reviewer" in data["_open_reviewers"]


def test_reviewer_end_computes_seconds_variant_and_status(tmp_path):
    _init_minimal(tmp_path)
    run("emit-phase-timings.py", str(tmp_path),
        "--reviewer-start", "java-kotlin-reviewer",
        "--started-at", "2026-04-24T10:00:00Z")
    r = run("emit-phase-timings.py", str(tmp_path),
            "--reviewer-end", "java-kotlin-reviewer",
            "--finished-at", "2026-04-24T10:00:22Z",
            "--variant", "default", "--status", "ok",
            "--findings-written", "4")
    assert r.returncode == 0
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    entry = data["reviewers"]["java_kotlin_reviewer"]
    assert entry["seconds"] == 22.0
    assert entry["variant"] == "default"
    assert entry["status"] == "ok"
    assert entry["findings_written"] == 4
    assert "java_kotlin_reviewer" not in data.get("_open_reviewers", {})


def test_reviewer_end_requires_variant_and_status(tmp_path):
    _init_minimal(tmp_path)
    run("emit-phase-timings.py", str(tmp_path),
        "--reviewer-start", "api-authz-reviewer")
    r = run("emit-phase-timings.py", str(tmp_path),
            "--reviewer-end", "api-authz-reviewer")
    # Missing variant/status → argument error
    assert r.returncode == 2


def test_full_scan_lifecycle_uses_start_end_pairs(tmp_path):
    """End-to-end: init → phase pairs → reviewer pairs → finalize.
    Simulates what parvsec is meant to run, and proves the artefact
    validates against the schema with NO shell date math involved."""
    _init_minimal(tmp_path)
    for phase in ("context", "scan", "judge", "report"):
        run("emit-phase-timings.py", str(tmp_path), "--phase-start", phase)
        run("emit-phase-timings.py", str(tmp_path), "--phase-end", phase)
    run("emit-phase-timings.py", str(tmp_path),
        "--reviewer-start", "java-kotlin-reviewer-fast")
    run("emit-phase-timings.py", str(tmp_path),
        "--reviewer-end", "java-kotlin-reviewer-fast",
        "--variant", "fast", "--status", "ok")
    run("emit-phase-timings.py", str(tmp_path), "--finalize")
    r = run("validate-outputs.py", str(tmp_path),
            "--skip", "findings.json", "--skip", "verify-evidence.json",
            "--skip", "phase4-errors.json", "--skip", "dedupe-results.json",
            "--skip", "judge-verdicts.json")
    assert r.returncode == 0, r.stdout


# ---- name normalization, finalize consistency, overwrite protection ----

def test_phase_name_dash_and_underscore_collapse_to_one_key(tmp_path):
    """`--phase-end verify-evidence` and `--phase-end verify_evidence`
    must write the SAME key, not two separate keys. Regression for the
    """
    _init_minimal(tmp_path)
    run("emit-phase-timings.py", str(tmp_path),
        "--phase-start", "verify-evidence",
        "--started-at", "2026-04-24T10:00:00Z")
    run("emit-phase-timings.py", str(tmp_path),
        "--phase-end", "verify_evidence",  # underscore form
        "--finished-at", "2026-04-24T10:00:42Z",
        "--variant", "default")
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    assert "verify_evidence" in data["phases"]
    assert "verify-evidence" not in data["phases"]
    assert data["phases"]["verify_evidence"]["seconds"] == 42.0


def test_finalize_rejects_inline_reviewers_under_sub_agent_mode(tmp_path):
    """If the run was init'd as sub-agent-parallel but every reviewer was
    actually inline, finalize must FAIL - the artefact would otherwise
    record contradictory state."""
    run("emit-phase-timings.py", str(tmp_path), "--init",
        "--scan-mode", "full-repo", "--repo", "example-repo",
        "--reviewer-execution-mode", "sub-agent-parallel")
    run("emit-phase-timings.py", str(tmp_path),
        "--reviewer", "java-kotlin-reviewer", "--seconds", "5",
        "--variant", "inline", "--status", "ok")
    r = run("emit-phase-timings.py", str(tmp_path), "--finalize")
    assert r.returncode == 4, r.stderr
    assert "FATAL" in r.stderr
    assert "sub-agent-parallel" in r.stderr
    assert "inline" in r.stderr


def test_finalize_rejects_non_inline_under_inline_mode(tmp_path):
    run("emit-phase-timings.py", str(tmp_path), "--init",
        "--scan-mode", "full-repo", "--repo", "example-repo",
        "--reviewer-execution-mode", "inline-single-agent")
    run("emit-phase-timings.py", str(tmp_path),
        "--reviewer", "java-kotlin-reviewer", "--seconds", "5",
        "--variant", "default", "--status", "ok")
    r = run("emit-phase-timings.py", str(tmp_path), "--finalize")
    assert r.returncode == 4, r.stderr
    assert "FATAL" in r.stderr


def test_finalize_passes_when_mode_matches_variants(tmp_path):
    run("emit-phase-timings.py", str(tmp_path), "--init",
        "--scan-mode", "full-repo", "--repo", "example-repo",
        "--reviewer-execution-mode", "inline-single-agent")
    run("emit-phase-timings.py", str(tmp_path),
        "--reviewer", "java-kotlin-reviewer", "--seconds", "5",
        "--variant", "inline", "--status", "ok")
    r = run("emit-phase-timings.py", str(tmp_path), "--finalize")
    assert r.returncode == 0


def test_phase_end_refuses_silent_zero_overwrite(tmp_path):
    """Re-emitting a phase with 0 seconds when an existing entry is non-zero
    must be rejected. Silent overwrite causes load-bearing phases to record
    0.0s and the report to under-represent actual wall-clock."""
    _init_minimal(tmp_path)
    # First, record a real 30-second phase
    run("emit-phase-timings.py", str(tmp_path),
        "--phase", "scan", "--seconds", "30")
    # Now try to overwrite with a 0-second start/end pair (no real elapsed time)
    run("emit-phase-timings.py", str(tmp_path),
        "--phase-start", "scan",
        "--started-at", "2026-04-24T10:00:00Z")
    r = run("emit-phase-timings.py", str(tmp_path),
            "--phase-end", "scan",
            "--finished-at", "2026-04-24T10:00:00Z")
    assert r.returncode == 5
    assert "refusing to overwrite" in r.stderr
    # Original 30-second entry preserved
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    assert data["phases"]["scan"]["seconds"] == 30


def test_phase_force_flag_allows_overwrite(tmp_path):
    _init_minimal(tmp_path)
    run("emit-phase-timings.py", str(tmp_path),
        "--phase", "scan", "--seconds", "30")
    r = run("emit-phase-timings.py", str(tmp_path),
            "--phase", "scan", "--seconds", "0", "--force")
    assert r.returncode == 0
    data = json.loads((tmp_path / "phase-timings.json").read_text())
    assert data["phases"]["scan"]["seconds"] == 0


def test_emit_scan_complete_no_timings_still_ok(tmp_path):
    (tmp_path / "INTAKE.md").write_text(
        '---\nrepo_name: test\nscan_mode: full-repo\n---\n', encoding="utf-8")
    (tmp_path / "findings.json").write_text(json.dumps({
        "metadata": {"repo": "test", "scan_scope": "full-repo"},
        "findings": [{"merged_priority": "low", "verdict": "confirmed"}],
    }), encoding="utf-8")
    r = run("emit-scan-complete.py", str(tmp_path))
    assert r.returncode == 0
    assert "PARVSEC_SCAN_COMPLETE" in r.stdout
    # Timing lines MUST NOT appear when the artefact is missing
    assert "total_seconds" not in r.stdout
    assert "reviewer_execution_mode" not in r.stdout
