"""Tests for the smaller gate scripts: assert-report-manifest, validate-run-complete,
migrate-legacy-report-names, emit-scan-complete, write-reeval-fingerprints,
check-pattern-wiring, emit-intake-json, check-harness-capabilities,
summarize-pattern-activations.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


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


# ---- assert-report-manifest ----

def test_manifest_passes_when_all_four(tmp_path):
    for name in ("final-report.md", "engineering-summary.md", "security-summary.md"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    (tmp_path / "findings.json").write_text('{"findings": []}', encoding="utf-8")
    r = run("assert-report-manifest.py", str(tmp_path))
    assert r.returncode == 0, r.stdout


def test_manifest_fails_missing(tmp_path):
    (tmp_path / "final-report.md").write_text("x", encoding="utf-8")
    r = run("assert-report-manifest.py", str(tmp_path))
    assert r.returncode == 1
    assert "REPORT_VERIFICATION_FAILED" in r.stdout


def test_manifest_fails_bad_json(tmp_path):
    for name in ("final-report.md", "engineering-summary.md", "security-summary.md"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    (tmp_path / "findings.json").write_text("{not json", encoding="utf-8")
    r = run("assert-report-manifest.py", str(tmp_path))
    assert r.returncode == 1


# ---- validate-run-complete ----

@pytest.mark.parametrize("env_var", ["PARVSEC_NON_INTERACTIVE", "CI", "PARVSEC_CI"])
def test_emit_intake_json_honors_non_interactive_env(tmp_path, env_var):
    """agents/parvsec.md documents that any of PARVSEC_NON_INTERACTIVE / CI /
    PARVSEC_CI being truthy must set intake.non_interactive=true."""
    r = run("emit-intake-json.py", str(tmp_path),
            "--repo", "test", "--scan-mode", "full-repo",
            "--scan-date", "2026-04-23",
            "--plugin-root", str(PLUGIN_ROOT),
            "--orchestrator-mode", "inline-single-agent",
            "--threat-context-ok", "true",
            "--pattern-audit-ok", "true",
            "--reviewers-ok", "true",
            "--history-cache-hit", "false",
            "--evidence-verified", "0",
            "--partial-scan", "false",
            env={env_var: "1"})
    assert r.returncode == 0
    data = json.loads((tmp_path / "intake.json").read_text())
    assert data["non_interactive"] is True, (
        f"intake.non_interactive must be True when {env_var}=1"
    )


def test_emit_intake_json_explicit_flag_beats_env(tmp_path):
    """If --non-interactive is passed explicitly, it's authoritative over env."""
    r = run("emit-intake-json.py", str(tmp_path),
            "--repo", "test", "--scan-mode", "full-repo",
            "--scan-date", "2026-04-23",
            "--plugin-root", str(PLUGIN_ROOT),
            "--orchestrator-mode", "inline-single-agent",
            "--threat-context-ok", "true",
            "--pattern-audit-ok", "true",
            "--reviewers-ok", "true",
            "--history-cache-hit", "false",
            "--evidence-verified", "0",
            "--partial-scan", "false",
            "--non-interactive", "false",
            env={"PARVSEC_NON_INTERACTIVE": "1"})
    assert r.returncode == 0
    data = json.loads((tmp_path / "intake.json").read_text())
    assert data["non_interactive"] is False


def test_run_complete_detects_pending(tmp_path):
    (tmp_path / "INTAKE.md").write_text(
        "---\nthreat_context_status: pending\nhistory_cache_hit: true\n---\n",
        encoding="utf-8")
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 1
    assert "pending" in r.stdout


def test_run_complete_detects_missing_files(tmp_path):
    (tmp_path / "INTAKE.md").write_text("---\nfoo: bar\n---\n", encoding="utf-8")
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 1
    assert "missing:" in r.stdout


# ---- validate-run-complete: cross-artefact integrity ----

def _stage_complete_run(tmp_path: Path, *, findings: list, report_text: str,
                        verify_count: int, intake_evidence_count: int,
                        timings_mode: str | None = "inline-single-agent",
                        timings_variants: list[str] | None = None,
                        scan_mode: str = "full-repo") -> None:
    """Stage every required file so the per-file checks pass; the cross-
    artefact gate is what we actually want to exercise."""
    (tmp_path / "INTAKE.md").write_text(
        "---\nrepo_name: test\nthreat_context_status: built\n---\n",
        encoding="utf-8")
    (tmp_path / "intake.json").write_text(json.dumps({
        "scan_mode": scan_mode,
        "threat_context_ok": True,
        "pattern_audit_ok": True,
        "reviewers_ok": True,
        "evidence_verified_count": intake_evidence_count,
        "degradation_flags": [],
    }), encoding="utf-8")
    for fname in ("security-context.md", "pattern-index.json",
                  "phase4-errors.json", "dedupe-results.json",
                  "judge-verdicts.json", "engineering-summary.md",
                  "security-summary.md"):
        (tmp_path / fname).write_text("{}" if fname.endswith(".json") else "x",
                                      encoding="utf-8")
    (tmp_path / "verify-evidence.json").write_text(
        json.dumps({"verified": verify_count, "quarantined": 0}),
        encoding="utf-8")
    (tmp_path / "findings.json").write_text(json.dumps({
        "metadata": {"repo": "test", "scan_date": "2026-05-04",
                     "scan_scope": "full-repo"},
        "findings": findings,
    }), encoding="utf-8")
    (tmp_path / "final-report.md").write_text(report_text, encoding="utf-8")
    findings_dir = tmp_path / "findings"
    findings_dir.mkdir(exist_ok=True)
    (findings_dir / "FIND-001.md").write_text("x", encoding="utf-8")
    if timings_mode is not None:
        timings: dict = {
            "schema_version": "1.0",
            "scan_mode": "full-repo",
            "reviewer_execution_mode": timings_mode,
            "phases": {},
            "reviewers": {},
        }
        if timings_variants is not None:
            timings["reviewers"] = {
                f"reviewer_{i}": {"variant": v, "status": "ok", "seconds": 1}
                for i, v in enumerate(timings_variants)
            }
        (tmp_path / "phase-timings.json").write_text(
            json.dumps(timings), encoding="utf-8")


def test_run_complete_detects_evidence_count_mismatch(tmp_path):
    """intake.evidence_verified_count must equal verify-evidence.verified."""
    _stage_complete_run(
        tmp_path,
        findings=[{"id": "FIND-001", "verdict": "confirmed",
                   "merged_priority": "low"}],
        report_text="Severity counts: 0 critical, 0 high, 0 medium, 1 low",
        verify_count=17,
        intake_evidence_count=16,
    )
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 1
    assert "evidence_verified mismatch" in r.stdout
    assert "intake.json=16" in r.stdout
    assert "verify-evidence.json=17" in r.stdout


def test_run_complete_detects_severity_count_mismatch(tmp_path):
    """final-report.md severity counts must match findings.json's actual
    confirmed-or-all-candidate tally - neither cut would tolerate an
    off-by-one."""
    findings = [
        {"id": "F1", "verdict": "confirmed", "merged_priority": "critical",
         "exploit_chain": "1. attacker reaches X 2. ..."},
        {"id": "F2", "verdict": "confirmed", "merged_priority": "high",
         "exploit_chain": "1. ..."},
        {"id": "F3", "verdict": "confirmed", "merged_priority": "medium"},
    ]
    _stage_complete_run(
        tmp_path, findings=findings,
        # Report claims 5/5/5/4 - neither confirmed (1/1/1/0) nor candidates
        report_text="Severity counts: 5 critical, 5 high, 5 medium, 4 low",
        verify_count=3, intake_evidence_count=3,
    )
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 1
    assert "severity counts" in r.stdout


def test_run_complete_accepts_confirmed_only_severity_line(tmp_path):
    findings = [
        {"id": "F1", "verdict": "confirmed", "merged_priority": "critical",
         "exploit_chain": "1. attacker reaches X 2. ..."},
        {"id": "F2", "verdict": "dismissed", "merged_priority": "low"},
    ]
    _stage_complete_run(
        tmp_path, findings=findings,
        report_text="Severity counts: 1 critical, 0 high, 0 medium, 0 low",
        verify_count=2, intake_evidence_count=2,
    )
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 0, r.stdout


def test_run_complete_accepts_all_candidates_severity_line(tmp_path):
    findings = [
        {"id": "F1", "verdict": "confirmed", "merged_priority": "critical",
         "exploit_chain": "1. attacker reaches X 2. ..."},
        {"id": "F2", "verdict": "dismissed", "merged_priority": "low"},
    ]
    _stage_complete_run(
        tmp_path, findings=findings,
        report_text="Severity counts: 1 critical, 0 high, 0 medium, 1 low",
        verify_count=2, intake_evidence_count=2,
    )
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 0, r.stdout


def test_run_complete_detects_phase_timings_mode_lying(tmp_path):
    """phase-timings reviewer_execution_mode=sub-agent-parallel with every
    reviewer at variant=inline is contradictory state - must be caught by the cross-artefact gate."""
    findings = [{"id": "F1", "verdict": "confirmed",
                 "merged_priority": "low"}]
    _stage_complete_run(
        tmp_path, findings=findings,
        report_text="Severity counts: 0 critical, 0 high, 0 medium, 1 low",
        verify_count=1, intake_evidence_count=1,
        timings_mode="sub-agent-parallel",
        timings_variants=["inline", "inline", "inline"],
    )
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 1
    assert "reviewer_execution_mode" in r.stdout
    assert "contradicts" in r.stdout


# ---- validate-run-complete: path-scope artefact naming ----

def _stage_path_scope_run(tmp_path: Path, *, findings: list,
                          findings_filename: str = "findings.json") -> None:
    """Stage a complete path-scope run. Path scans MAY namespace
    findings/judge-verdicts/dedupe-results outputs (e.g. `custom-findings.json`)
    to avoid clobbering a previous full-repo scan's artefacts."""
    (tmp_path / "INTAKE.md").write_text(
        "---\nrepo_name: test\nthreat_context_status: skipped-off\n---\n",
        encoding="utf-8")
    confirmed_count = sum(
        1 for f in findings if f.get("verdict") == "confirmed"
    )
    (tmp_path / "intake.json").write_text(json.dumps({
        "scan_mode": "path",
        "threat_context_ok": False,
        "pattern_audit_ok": True,
        "reviewers_ok": True,
        "evidence_verified_count": confirmed_count,
        "degradation_flags": ["threat-context skipped: mode=off"],
    }), encoding="utf-8")
    (tmp_path / "phase4-errors.json").write_text("{}", encoding="utf-8")
    (tmp_path / "verify-evidence.json").write_text(
        json.dumps({"verified": confirmed_count, "quarantined": 0}),
        encoding="utf-8")
    # Build a report severity line that matches the staged findings exactly so
    # the cross-artefact integrity gate doesn't fire on test fixtures.
    by_sev = {s: 0 for s in ("critical", "high", "medium", "low")}
    for f in findings:
        sev = f.get("merged_priority")
        if sev in by_sev and f.get("verdict") == "confirmed":
            by_sev[sev] += 1
    (tmp_path / "final-report.md").write_text(
        f"Severity counts: {by_sev['critical']} critical, "
        f"{by_sev['high']} high, {by_sev['medium']} medium, "
        f"{by_sev['low']} low",
        encoding="utf-8")
    (tmp_path / "engineering-summary.md").write_text("x", encoding="utf-8")
    (tmp_path / "security-summary.md").write_text("x", encoding="utf-8")
    (tmp_path / findings_filename).write_text(json.dumps({
        "metadata": {"repo": "test", "scan_date": "2026-05-07",
                     "scan_scope": "path"},
        "findings": findings,
    }), encoding="utf-8")
    judge_name = findings_filename.replace("findings.json",
                                           "judge-verdicts.json")
    dedupe_name = findings_filename.replace("findings.json",
                                            "dedupe-results.json")
    (tmp_path / judge_name).write_text("{}", encoding="utf-8")
    (tmp_path / dedupe_name).write_text("{}", encoding="utf-8")
    findings_dir = tmp_path / "findings"
    findings_dir.mkdir(exist_ok=True)
    (findings_dir / "JKR-001.md").write_text("x", encoding="utf-8")


def test_run_complete_path_scope_canonical_names(tmp_path):
    """Path scans that DO use the canonical findings.json must still pass."""
    _stage_path_scope_run(
        tmp_path,
        findings=[{"id": "FIND-001", "verdict": "confirmed",
                   "merged_priority": "low"}],
    )
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 0, r.stdout


def test_run_complete_path_scope_namespaced_findings_accepted(tmp_path):
    """Path scans MAY namespace outputs as `<scope>-findings.json` to avoid
    clobbering a prior full-repo scan's artefacts in the same dir."""
    _stage_path_scope_run(
        tmp_path,
        findings=[{"id": "FIND-001", "verdict": "confirmed",
                   "merged_priority": "low"}],
        findings_filename="custom-findings.json",
    )
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 0, r.stdout


def test_run_complete_path_scope_skips_security_context_check(tmp_path):
    """security-context.md and pattern-index.json are full-repo concerns -
    path scans don't build them and shouldn't be flagged for missing them."""
    _stage_path_scope_run(
        tmp_path,
        findings=[],
    )
    # Confirm security-context.md is NOT staged
    assert not (tmp_path / "security-context.md").exists()
    assert not (tmp_path / "pattern-index.json").exists()
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 0, r.stdout


# ---- validate-run-complete: reviewer accountability ----

def test_run_complete_detects_phantom_reviewers(tmp_path):
    """If intake claims `reviewers_planned = [a, b, c]` but phase4-errors.json
    only has entries for `a`, the gate must fail. Catches scans that claim
    parallel reviewers but actually ran inline-single-agent without delegating."""
    _stage_complete_run(
        tmp_path,
        findings=[{"id": "FIND-001", "verdict": "confirmed",
                   "merged_priority": "low"}],
        report_text="Severity counts: 0 critical, 0 high, 0 medium, 1 low",
        verify_count=1, intake_evidence_count=1,
    )
    # Patch intake.json to declare reviewers planned, but phase4-errors only
    # records one of them.
    intake_path = tmp_path / "intake.json"
    data = json.loads(intake_path.read_text())
    data["reviewers_planned"] = ["java-kotlin-reviewer", "api-authz-reviewer",
                                 "secrets-crypto-reviewer"]
    data["reviewers_completed"] = ["java-kotlin-reviewer"]
    intake_path.write_text(json.dumps(data))
    (tmp_path / "phase4-errors.json").write_text(json.dumps({
        "phase": "scan",
        "started_at": "2026-05-07T00:00:00Z",
        "orchestrator_mode": "inline-single-agent",
        "reviewers": [
            {"reviewer": "java-kotlin-reviewer", "status": "ok",
             "findings_written": 1},
        ],
    }))
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 1, r.stdout
    assert "missing entries for planned reviewers" in r.stdout
    assert "api-authz-reviewer" in r.stdout
    assert "secrets-crypto-reviewer" in r.stdout
    assert "not accounted for" in r.stdout


def test_run_complete_passes_when_planned_matches_recorded(tmp_path):
    """Sanity: when every planned reviewer has a phase4-errors entry AND is
    accounted for in completed/skipped/failed, the gate passes."""
    _stage_complete_run(
        tmp_path,
        findings=[{"id": "FIND-001", "verdict": "confirmed",
                   "merged_priority": "low"}],
        report_text="Severity counts: 0 critical, 0 high, 0 medium, 1 low",
        verify_count=1, intake_evidence_count=1,
    )
    intake_path = tmp_path / "intake.json"
    data = json.loads(intake_path.read_text())
    data["reviewers_planned"] = ["java-kotlin-reviewer", "api-authz-reviewer"]
    data["reviewers_completed"] = ["java-kotlin-reviewer", "api-authz-reviewer"]
    data["reviewers_skipped"] = []
    data["reviewers_failed"] = []
    intake_path.write_text(json.dumps(data))
    (tmp_path / "phase4-errors.json").write_text(json.dumps({
        "phase": "scan",
        "started_at": "2026-05-07T00:00:00Z",
        "orchestrator_mode": "sub-agent",
        "reviewers": [
            {"reviewer": "java-kotlin-reviewer", "status": "ok",
             "findings_written": 1},
            {"reviewer": "api-authz-reviewer", "status": "ok",
             "findings_written": 0},
        ],
    }))
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 0, r.stdout


# ---- validate-run-complete: validation-vs-verification + exploit_chain ----

def test_run_complete_detects_validated_count_mismatch(tmp_path):
    """intake.findings_validated_count must equal findings.json's confirmed
    tally. Catches conflation of evidence_verified (anchors) with semantic
    judge-confirmed (validation-vs-verification parity)."""
    _stage_complete_run(
        tmp_path,
        findings=[
            {"id": "F1", "verdict": "confirmed", "merged_priority": "low"},
            {"id": "F2", "verdict": "dismissed", "merged_priority": "low"},
        ],
        report_text="Severity counts: 0 critical, 0 high, 0 medium, 1 low",
        verify_count=2, intake_evidence_count=2,
    )
    intake_path = tmp_path / "intake.json"
    data = json.loads(intake_path.read_text())
    data["findings_validated_count"] = 2  # claims 2 confirmed but only 1 is
    intake_path.write_text(json.dumps(data))
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 1
    assert "findings_validated_count mismatch" in r.stdout
    assert "intake.json=2" in r.stdout
    assert "confirmed-tally=1" in r.stdout


def test_run_complete_passes_when_validated_count_matches(tmp_path):
    _stage_complete_run(
        tmp_path,
        findings=[
            {"id": "F1", "verdict": "confirmed", "merged_priority": "low"},
            {"id": "F2", "verdict": "dismissed", "merged_priority": "low"},
        ],
        report_text="Severity counts: 0 critical, 0 high, 0 medium, 1 low",
        verify_count=2, intake_evidence_count=2,
    )
    intake_path = tmp_path / "intake.json"
    data = json.loads(intake_path.read_text())
    data["findings_validated_count"] = 1  # matches confirmed count
    intake_path.write_text(json.dumps(data))
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 0, r.stdout


def test_run_complete_detects_high_finding_missing_exploit_chain(tmp_path):
    """High/critical findings without exploit_chain must be flagged - the
    judge is supposed to downgrade or supply the chain (unproven-impact guard)."""
    _stage_complete_run(
        tmp_path,
        findings=[
            {"id": "F1", "verdict": "confirmed", "merged_priority": "high"},
            # ↑ deliberately no exploit_chain
        ],
        report_text="Severity counts: 0 critical, 1 high, 0 medium, 0 low",
        verify_count=1, intake_evidence_count=1,
    )
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 1
    assert "missing exploit_chain" in r.stdout
    assert "F1" in r.stdout


def test_run_complete_full_repo_still_requires_canonical(tmp_path):
    """Full-repo scans must still ship the canonical findings.json - namespaced
    variants alone are NOT enough outside path-scope mode."""
    _stage_path_scope_run(
        tmp_path,
        findings=[{"id": "FIND-001", "verdict": "confirmed",
                   "merged_priority": "low"}],
        findings_filename="custom-findings.json",
    )
    # Patch intake.json to claim full-repo
    intake_path = tmp_path / "intake.json"
    data = json.loads(intake_path.read_text())
    data["scan_mode"] = "full-repo"
    intake_path.write_text(json.dumps(data))
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 1, r.stdout
    assert "missing: findings.json" in r.stdout


def test_run_complete_detects_findings_missing_verdict(tmp_path):
    findings = [
        {"id": "F1", "verdict": "confirmed", "merged_priority": "low"},
        {"id": "F2", "merged_priority": "low"},  # no verdict
    ]
    _stage_complete_run(
        tmp_path, findings=findings,
        report_text="Severity counts: 0 critical, 0 high, 0 medium, 2 low",
        verify_count=2, intake_evidence_count=2,
    )
    r = run("validate-run-complete.py", str(tmp_path))
    assert r.returncode == 1
    assert "missing verdict" in r.stdout


# ---- migrate-legacy-report-names ----

def test_migrate_renames_REPORT_md(tmp_path):
    (tmp_path / "REPORT.md").write_text("x", encoding="utf-8")
    (tmp_path / "REPORT-v3.md").write_text("y", encoding="utf-8")
    r = run("migrate-legacy-report-names.py", str(tmp_path))
    assert r.returncode == 0
    assert (tmp_path / "final-report.md").exists()
    assert (tmp_path / "final-report-v3.md").exists()
    assert not (tmp_path / "REPORT.md").exists()


def test_migrate_is_noop_when_final_report_exists(tmp_path):
    (tmp_path / "final-report.md").write_text("x", encoding="utf-8")
    r = run("migrate-legacy-report-names.py", str(tmp_path))
    assert r.returncode == 0


def test_migrate_conflict_exits_1(tmp_path):
    (tmp_path / "REPORT.md").write_text("x", encoding="utf-8")
    (tmp_path / "final-report-v2.md").write_text("y", encoding="utf-8")
    (tmp_path / "REPORT-v2.md").write_text("z", encoding="utf-8")
    r = run("migrate-legacy-report-names.py", str(tmp_path))
    assert r.returncode == 1


# ---- emit-scan-complete ----

def test_emit_scan_complete_exit0_clean(tmp_path):
    (tmp_path / "INTAKE.md").write_text(
        '---\nrepo_name: test\nscan_mode: full-repo\n---\n', encoding="utf-8")
    (tmp_path / "findings.json").write_text(json.dumps({
        "metadata": {"repo": "test", "scan_scope": "full-repo"},
        "findings": [{"merged_priority": "low", "verdict": "confirmed"}],
    }), encoding="utf-8")
    r = run("emit-scan-complete.py", str(tmp_path))
    assert r.returncode == 0
    assert "PARVSEC_SCAN_COMPLETE" in r.stdout
    assert "exit_code=0" in r.stdout


def test_emit_scan_complete_exit1_critical(tmp_path):
    (tmp_path / "INTAKE.md").write_text(
        '---\nrepo_name: test\nscan_mode: full-repo\n---\n', encoding="utf-8")
    (tmp_path / "findings.json").write_text(json.dumps({
        "metadata": {"repo": "test", "scan_scope": "full-repo"},
        "findings": [{"merged_priority": "critical", "verdict": "confirmed"}],
    }), encoding="utf-8")
    r = run("emit-scan-complete.py", str(tmp_path))
    assert r.returncode == 1
    assert "exit_code=1" in r.stdout
    assert "critical=1" in r.stdout


# ---- write-reeval-fingerprints ----

def test_fingerprints_backfill(tmp_path):
    (tmp_path / "INTAKE.md").write_text(
        "---\nrepo_name: test\nhistory_cache_hash: pending\n"
        "accepted_risk_hash: pending\nthreat_context_hash: pending\n---\n",
        encoding="utf-8")
    (tmp_path / "intake.json").write_text('{"schema_version": "1.0"}', encoding="utf-8")
    r = run("write-reeval-fingerprints.py", str(tmp_path), str(PLUGIN_ROOT),
            "--history-cache-dir", "/nonexistent")
    assert r.returncode == 0
    intake = (tmp_path / "INTAKE.md").read_text()
    assert "history_cache_hash: missing" in intake
    assert "pending" not in intake
    j = json.loads((tmp_path / "intake.json").read_text())
    assert j["history_cache_hash"] == "missing"


# ---- check-pattern-wiring ----

def test_check_pattern_wiring_passes_on_main_plugin():
    r = run("check-pattern-wiring.py")
    assert r.returncode == 0, r.stdout


# ---- check-harness-capabilities ----

def test_harness_check_succeeds_on_happy_path():
    r = run("check-harness-capabilities.py",
            "--orchestrator-mode", "inline-single-agent")
    assert r.returncode == 0
    report = json.loads(r.stdout)
    assert report["ok"] is True
    assert report["orchestrator_mode"] == "inline-single-agent"


def test_harness_check_reports_slug_mismatch(tmp_path):
    env = {"CLAUDE_PLUGIN_DATA": str(tmp_path / "wrong-slug")}
    r = run("check-harness-capabilities.py",
            "--expected-plugin-slug", "parvsec", env=env)
    assert r.returncode == 0
    report = json.loads(r.stdout)
    assert report["slug_check"]["match"] is False
    assert report["ok"] is True
    assert any("plugin slug mismatch" in w for w in report["warnings"])


# ---- emit-intake-json ----

def test_emit_intake_json_writes_valid(tmp_path):
    # Neutralize the non-interactive env-var fallback (CI/PARVSEC_NON_INTERACTIVE/
    # PARVSEC_CI) so the assertion below holds in CI environments where CI=true.
    r = run("emit-intake-json.py", str(tmp_path),
            "--repo", "test", "--scan-mode", "full-repo",
            "--scan-date", "2026-04-23",
            "--plugin-root", str(PLUGIN_ROOT),
            "--orchestrator-mode", "inline-single-agent",
            "--threat-context-ok", "true",
            "--pattern-audit-ok", "true",
            "--reviewers-ok", "true",
            "--history-cache-hit", "false",
            "--evidence-verified", "0",
            "--partial-scan", "false",
            env={"PARVSEC_NON_INTERACTIVE": "", "CI": "", "PARVSEC_CI": ""})
    assert r.returncode == 0
    data = json.loads((tmp_path / "intake.json").read_text())
    assert data["schema_version"] == "1.0"
    assert data["threat_context_ok"] is True
    # With env vars neutralized and no --non-interactive flag, intake records false.
    assert data["non_interactive"] is False
    # Validate against schema
    r2 = run("validate-outputs.py", str(tmp_path),
             "--skip", "findings.json",
             "--skip", "dedupe-results.json",
             "--skip", "judge-verdicts.json",
             "--skip", "verify-evidence.json",
             "--skip", "phase4-errors.json")
    assert r2.returncode == 0, r2.stdout


# ---- summarize-pattern-activations ----

def test_summarize_pattern_activations_ok(tmp_path):
    (tmp_path / "pattern-activations").mkdir()
    (tmp_path / "pattern-activations" / "java-kotlin-reviewer.json").write_text(json.dumps({
        "reviewer": "java-kotlin-reviewer",
        "loaded_skills": [
            {"name": "api-gateway-header-strip-audit",
             "path": "/abs/path/SKILL.md",
             "trigger_reason": "repo has X-Admin-* header consumers"},
        ],
        "missing_skills": [],
    }), encoding="utf-8")
    r = run("summarize-pattern-activations.py", str(tmp_path),
            "java-kotlin-reviewer")
    assert r.returncode == 0
    summary = json.loads((tmp_path / "pattern-activation-summary.json").read_text())
    assert summary["missing_reviewers"] == []
    assert len(summary["loaded_patterns"]) == 1


def test_summarize_pattern_activations_canonical_keys(tmp_path):
    """The canonical record shape uses loaded_patterns / missing_patterns.

    test_summarize_pattern_activations_ok above deliberately feeds the LEGACY
    loaded_skills / missing_skills names, so between the two tests both read
    paths of the summariser are pinned.
    """
    (tmp_path / "pattern-activations").mkdir()
    (tmp_path / "pattern-activations" / "api-authz-reviewer.json").write_text(json.dumps({
        "reviewer": "api-authz-reviewer",
        "roots_searched": ["/abs/plugin/data/patterns"],
        "loaded_patterns": [
            {"name": "step-up-auth-on-money-movement",
             "path": "/abs/path/SKILL.md",
             "provenance": "generic",
             "trigger_reason": "src/tools/withdrawals.py:165"},
        ],
        "skipped_patterns": [],
        "missing_patterns": [],
    }), encoding="utf-8")
    r = run("summarize-pattern-activations.py", str(tmp_path), "api-authz-reviewer")
    assert r.returncode == 0
    summary = json.loads((tmp_path / "pattern-activation-summary.json").read_text())
    assert summary["missing_reviewers"] == []
    assert len(summary["loaded_patterns"]) == 1
    # provenance must survive normalisation
    assert summary["loaded_patterns"][0]["provenance"] == "generic"


def test_summarize_pattern_activations_detects_missing(tmp_path):
    (tmp_path / "pattern-activations").mkdir()
    # No records at all
    r = run("summarize-pattern-activations.py", str(tmp_path),
            "java-kotlin-reviewer", "api-authz-reviewer")
    assert r.returncode == 1
    summary = json.loads((tmp_path / "pattern-activation-summary.json").read_text())
    assert set(summary["missing_reviewers"]) == {
        "java-kotlin-reviewer", "api-authz-reviewer"}
