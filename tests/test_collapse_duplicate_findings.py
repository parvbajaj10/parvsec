"""Tests for scripts/collapse-duplicate-findings.py."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "collapse-duplicate-findings.py"


def write_finding(findings_dir: Path, name: str, fm: dict) -> Path:
    fm_lines = "\n".join(f'{k}: "{v}"' for k, v in fm.items())
    content = f"---\n{fm_lines}\n---\n\nbody\n"
    p = findings_dir / name
    p.write_text(content, encoding="utf-8")
    return p


def run(output_dir: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(output_dir)],
        capture_output=True, text=True, check=False,
    )


def test_cross_reviewer_same_source_cwe_owner_wins(tmp_path):
    output = tmp_path / "security-review"
    findings = output / "findings"; findings.mkdir(parents=True)

    # Same file:line, different reviewer lanes. SCR owns CWE-1111
    # (from patterns table); TFR does not. SCR should win.
    common_src = {
        "source_file": ".gitleaksignore", "source_line": "1",
        "source_snippet": "suppressed", "sink_file": ".gitleaksignore",
        "sink_line": "1", "sink_snippet": "suppressed",
    }
    write_finding(findings, "SCR-aaa-gitleaks.md", {
        "finding_id": "SCR-aaa", "reviewer_original_id": "SCR-001",
        "cwe": "CWE-1111", "title": "Stale gitleaks ignore",
        "reviewer": "secrets-crypto-reviewer",
        **common_src,
    })
    write_finding(findings, "TFR-bbb-gitleaks.md", {
        "finding_id": "TFR-bbb", "reviewer_original_id": "TFR-005",
        "cwe": "CWE-710", "title": "Stale gitleaks ignore entry",
        "reviewer": "terraform-reviewer",
        **common_src,
    })

    result = run(output)
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads((output / "collapse-duplicate-findings.json").read_text())
    assert report["total_collapsed"] == 1
    action = report["actions"][0]
    assert action["layer"] == "cwe_owner"
    assert action["winner"].startswith("SCR-")
    assert action["loser"].startswith("TFR-")

    # Winner's frontmatter records both reviewer_original_ids
    winner_text = (findings / action["winner"]).read_text(encoding="utf-8")
    assert "SCR-001" in winner_text and "TFR-005" in winner_text


def test_same_finding_id_layer1(tmp_path):
    output = tmp_path / "security-review"
    findings = output / "findings"; findings.mkdir(parents=True)
    common = {
        "source_file": "a.tf", "source_line": "5", "source_snippet": "x",
        "sink_file": "a.tf", "sink_line": "5", "sink_snippet": "x",
        "cwe": "CWE-1188",
    }
    write_finding(findings, "TFR-zzz-first.md", {
        "finding_id": "TFR-zzz", "reviewer_original_id": "TFR-001",
        "title": "first", **common,
    })
    import time; time.sleep(0.02)
    write_finding(findings, "TFR-zzz-second.md", {
        "finding_id": "TFR-zzz", "reviewer_original_id": "TFR-002",
        "title": "second", **common,
    })
    result = run(output)
    assert result.returncode == 0
    report = json.loads((output / "collapse-duplicate-findings.json").read_text())
    assert any(a["layer"] == "same_canonical_id" for a in report["actions"])


def test_no_collisions_is_noop(tmp_path):
    output = tmp_path / "security-review"
    findings = output / "findings"; findings.mkdir(parents=True)
    write_finding(findings, "JKR-a-x.md", {
        "finding_id": "JKR-a", "reviewer_original_id": "JKR-001",
        "title": "x", "cwe": "CWE-89",
        "source_file": "a.py", "source_line": "1", "source_snippet": "x",
        "sink_file": "a.py", "sink_line": "1", "sink_snippet": "x",
    })
    write_finding(findings, "JKR-b-y.md", {
        "finding_id": "JKR-b", "reviewer_original_id": "JKR-002",
        "title": "y", "cwe": "CWE-918",
        "source_file": "b.py", "source_line": "1", "source_snippet": "y",
        "sink_file": "b.py", "sink_line": "1", "sink_snippet": "y",
    })
    result = run(output)
    assert result.returncode == 0
    report = json.loads((output / "collapse-duplicate-findings.json").read_text())
    assert report["total_collapsed"] == 0
