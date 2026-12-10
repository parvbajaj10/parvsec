"""Tests for scripts/bench-score.py -- accuracy benchmark scorer.

Validates the matching algorithm, TPR/FPR computation, and regression detection.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "bench-score.py"
spec = importlib.util.spec_from_file_location("bench_score", SCRIPT)
bench_score = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench_score)


# -- Matching algorithm tests -----------------------------------------------

def test_match_finding_cwe_keyword():
    """Finding with matching CWE + keyword should match."""
    finding = {"cwe": "CWE-639", "title": "BOLA on service_request endpoint", "description": "IDOR found"}
    vuln = {
        "id": "V1", "cwe": "CWE-639",
        "match_rules": {
            "cwe_match": ["CWE-639"],
            "endpoint_pattern": "service_request",
            "any_keyword": ["BOLA", "IDOR"],
        },
    }
    result = bench_score.match_finding_to_vuln(finding, vuln)
    assert result is not None
    assert result in ("keyword", "endpoint")


def test_match_finding_cwe_no_keyword():
    """Matching CWE but no keyword or endpoint should NOT match."""
    finding = {"cwe": "CWE-639", "title": "Some unrelated access control issue", "description": "generic"}
    vuln = {
        "id": "V1", "cwe": "CWE-639",
        "match_rules": {
            "cwe_match": ["CWE-639"],
            "endpoint_pattern": "service_request",
            "any_keyword": ["BOLA", "IDOR"],
        },
    }
    result = bench_score.match_finding_to_vuln(finding, vuln)
    assert result is None


def test_match_finding_wrong_cwe():
    """Wrong CWE should NOT match even if keywords match."""
    finding = {"cwe": "CWE-89", "title": "BOLA on service_request", "description": "IDOR found"}
    vuln = {
        "id": "V1", "cwe": "CWE-639",
        "match_rules": {
            "cwe_match": ["CWE-639"],
            "endpoint_pattern": "service_request",
            "any_keyword": ["BOLA", "IDOR"],
        },
    }
    result = bench_score.match_finding_to_vuln(finding, vuln)
    assert result is None


def test_match_finding_endpoint_in_evidence():
    """Endpoint pattern in serialized evidence (not just title/desc) should match."""
    finding = {
        "cwe": "CWE-918",
        "title": "Server request forgery",
        "description": "An SSRF was found",
        "requests": [{"path": "/workshop/api/merchant/contact_mechanic"}],
    }
    vuln = {
        "id": "V1", "cwe": "CWE-918",
        "match_rules": {
            "cwe_match": ["CWE-918"],
            "endpoint_pattern": "contact_mechanic",
            "any_keyword": ["SSRF"],
        },
    }
    result = bench_score.match_finding_to_vuln(finding, vuln)
    assert result is not None


def test_match_finding_cwe_case_insensitive():
    """CWE matching should be case-insensitive."""
    finding = {"cwe": "cwe-639", "title": "BOLA vulnerability"}
    vuln = {
        "id": "V1", "cwe": "CWE-639",
        "match_rules": {
            "cwe_match": ["CWE-639"],
            "endpoint_pattern": "",
            "any_keyword": ["BOLA"],
        },
    }
    result = bench_score.match_finding_to_vuln(finding, vuln)
    assert result == "keyword"


# -- Scoring tests ----------------------------------------------------------

def _make_manifest(vulns):
    return {"app": "test", "lane": "blackbox", "known_vulns": vulns}


def _make_finding(fid, cwe, title="", desc="", verdict="confirmed", reviewer="test"):
    return {
        "finding_id": fid,
        "cwe": cwe,
        "title": title,
        "description": desc,
        "verdict": verdict,
        "reviewer": reviewer,
    }


def test_score_perfect():
    """All vulns matched -> TPR = 1.0."""
    manifest = _make_manifest([
        {"id": "V1", "cwe": "CWE-639", "description": "BOLA",
         "match_rules": {"cwe_match": ["CWE-639"], "endpoint_pattern": "", "any_keyword": ["BOLA"]}},
        {"id": "V2", "cwe": "CWE-918", "description": "SSRF",
         "match_rules": {"cwe_match": ["CWE-918"], "endpoint_pattern": "", "any_keyword": ["SSRF"]}},
    ])
    findings = [
        _make_finding("F1", "CWE-639", title="BOLA on endpoint"),
        _make_finding("F2", "CWE-918", title="SSRF via parameter"),
    ]
    result = bench_score.score(manifest, findings)
    assert result["summary"]["tpr"] == 1.0
    assert result["summary"]["missed"] == 0
    assert result["summary"]["matched"] == 2
    assert len(result["missed_vulns"]) == 0
    assert len(result["unmatched_findings"]) == 0


def test_score_with_misses():
    """Some missed vulns -> correct TPR < 1.0."""
    manifest = _make_manifest([
        {"id": "V1", "cwe": "CWE-639", "description": "BOLA",
         "match_rules": {"cwe_match": ["CWE-639"], "endpoint_pattern": "", "any_keyword": ["BOLA"]}},
        {"id": "V2", "cwe": "CWE-918", "description": "SSRF",
         "match_rules": {"cwe_match": ["CWE-918"], "endpoint_pattern": "", "any_keyword": ["SSRF"]}},
        {"id": "V3", "cwe": "CWE-79", "description": "XSS",
         "match_rules": {"cwe_match": ["CWE-79"], "endpoint_pattern": "", "any_keyword": ["XSS"]}},
    ])
    findings = [
        _make_finding("F1", "CWE-639", title="BOLA on endpoint"),
    ]
    result = bench_score.score(manifest, findings)
    # 1 of 3 known vulns matched
    assert result["summary"]["tpr"] == round(1 / 3, 3)
    assert result["summary"]["missed"] == 2
    assert result["summary"]["matched"] == 1
    assert len(result["missed_vulns"]) == 2


def test_score_with_false_positives():
    """Unmatched findings are counted and reflected in FPR."""
    manifest = _make_manifest([
        {"id": "V1", "cwe": "CWE-639", "description": "BOLA",
         "match_rules": {"cwe_match": ["CWE-639"], "endpoint_pattern": "", "any_keyword": ["BOLA"]}},
    ])
    findings = [
        _make_finding("F1", "CWE-639", title="BOLA on endpoint"),
        _make_finding("F2", "CWE-89", title="SQL injection somewhere"),
        _make_finding("F3", "CWE-79", title="Reflected XSS"),
    ]
    result = bench_score.score(manifest, findings)
    assert result["summary"]["matched"] == 1
    assert len(result["unmatched_findings"]) == 2
    # FPR = unmatched / total_findings = 2/3
    assert result["summary"]["fpr"] == round(2 / 3, 3)


def test_score_verdict_breakdown():
    """Confirmed/downgraded/dismissed counts are correct."""
    manifest = _make_manifest([
        {"id": "V1", "cwe": "CWE-639", "description": "BOLA",
         "match_rules": {"cwe_match": ["CWE-639"], "endpoint_pattern": "", "any_keyword": ["BOLA"]}},
    ])
    findings = [
        _make_finding("F1", "CWE-639", title="BOLA", verdict="confirmed"),
        _make_finding("F2", "CWE-613", title="Session issue", verdict="downgraded"),
        _make_finding("F3", "CWE-200", title="Info leak", verdict="dismissed"),
    ]
    result = bench_score.score(manifest, findings)
    assert result["summary"]["confirmed"] == 1
    assert result["summary"]["downgraded"] == 1
    assert result["summary"]["dismissed"] == 1


# -- Compare tests ----------------------------------------------------------

def test_compare_no_regression():
    """Within threshold -> no regression."""
    baseline = {
        "summary": {"tpr": 0.889},
        "matches": [{"vuln_id": "V1"}, {"vuln_id": "V2"}],
        "missed_vulns": [],
    }
    current = {
        "summary": {"tpr": 0.860},
        "matches": [{"vuln_id": "V1"}, {"vuln_id": "V2"}],
        "missed_vulns": [],
    }
    result = bench_score.compare(baseline, current, threshold=0.05)
    assert result["is_regression"] is False


def test_compare_regression_tpr_drop():
    """TPR drop > threshold -> regression detected."""
    baseline = {
        "summary": {"tpr": 0.900},
        "matches": [{"vuln_id": "V1"}, {"vuln_id": "V2"}],
        "missed_vulns": [],
    }
    current = {
        "summary": {"tpr": 0.700},
        "matches": [{"vuln_id": "V1"}],
        "missed_vulns": [{"id": "V2", "cwe": "CWE-639", "severity": "high"}],
    }
    result = bench_score.compare(baseline, current, threshold=0.05)
    assert result["is_regression"] is True
    assert result["tpr_regressed"] is True


def test_compare_regression_missed_critical():
    """A previously-found critical vuln now missed -> regression even if TPR is within threshold."""
    baseline = {
        "summary": {"tpr": 0.900},
        "matches": [{"vuln_id": "V1"}, {"vuln_id": "V2"}, {"vuln_id": "V3"}],
        "missed_vulns": [],
    }
    current = {
        "summary": {"tpr": 0.870},
        "matches": [{"vuln_id": "V1"}, {"vuln_id": "V3"}],
        "missed_vulns": [{"id": "V2", "cwe": "CWE-347", "severity": "critical"}],
    }
    result = bench_score.compare(baseline, current, threshold=0.05)
    assert result["is_regression"] is True
    assert len(result["critical_high_regressions"]) == 1
    assert result["critical_high_regressions"][0]["id"] == "V2"


# -- CLI entry point test ---------------------------------------------------

def test_main_no_command():
    """No subcommand -> exit 2."""
    rc = bench_score.main([])
    assert rc == 2


def test_main_score_writes_output(tmp_path):
    """The score subcommand writes valid JSON output."""
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps({
        "app": "test", "lane": "blackbox",
        "known_vulns": [
            {"id": "V1", "cwe": "CWE-639", "description": "BOLA",
             "match_rules": {"cwe_match": ["CWE-639"], "endpoint_pattern": "", "any_keyword": ["BOLA"]}},
        ],
    }))

    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    (scan_dir / "findings.json").write_text(json.dumps([
        {"finding_id": "F1", "cwe": "CWE-639", "title": "BOLA on endpoint",
         "verdict": "confirmed", "reviewer": "test"},
    ]))

    out_path = tmp_path / "result.json"
    rc = bench_score.main([
        "score",
        "--manifest", str(manifest_path),
        "--scan-dir", str(scan_dir),
        "--out", str(out_path),
    ])
    assert rc == 0
    result = json.loads(out_path.read_text())
    assert result["summary"]["tpr"] == 1.0
    assert result["schema_version"] == "1.0"
