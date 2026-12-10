"""Tests for scripts/verify-evidence.py.

Covers:
  - evidence verification (pass + quarantine of hallucinated file:line)
  - deterministic slug from title
  - canonical ID collision → merge with reviewer_original_ids
  - non-conformant file sweep
"""
from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from pathlib import Path


SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "verify-evidence.py"


def write_finding(findings_dir: Path, name: str, fm: dict, body: str = "body") -> Path:
    """Write a finding .md file with YAML frontmatter."""
    fm_lines = "\n".join(f'{k}: "{v}"' for k, v in fm.items())
    content = f"---\n{fm_lines}\n---\n\n{body}\n"
    p = findings_dir / name
    p.write_text(content, encoding="utf-8")
    return p


def make_repo_file(repo_root: Path, rel: str, lines: list[str]) -> Path:
    p = repo_root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def run(repo_root: Path, output_dir: Path,
        *extra_args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(repo_root), str(output_dir),
         *extra_args],
        capture_output=True, text=True, check=False,
    )


def test_verifies_real_snippet_and_canonicalises(tmp_path):
    repo = tmp_path / "repo"; repo.mkdir()
    output = tmp_path / "security-review"
    findings = output / "findings"; findings.mkdir(parents=True)

    make_repo_file(repo, "src/User.kt",
                   ["package com.example",
                    "fun getUser(id: String) {",
                    "    db.query(\"SELECT * FROM users WHERE id = \" + id)",
                    "}"])

    write_finding(findings, "JKR-001-sql-injection.md", {
        "finding_id": "JKR-001",
        "title": "SQL Injection in getUser via id parameter",
        "cwe": "CWE-89",
        "source_file": "src/User.kt", "source_line": "2",
        "source_snippet": "fun getUser(id: String)",
        "sink_file": "src/User.kt", "sink_line": "3",
        "sink_snippet": "SELECT * FROM users",
    })

    result = run(repo, output)
    assert result.returncode == 0, result.stdout + result.stderr
    summary = json.loads((output / "verify-evidence.json").read_text())
    assert summary["verified"] == 1 and summary["quarantined"] == 0

    # Deterministic slug from title
    expected_stem_prefix = "JKR-"
    finals = list(findings.glob("JKR-*.md"))
    assert len(finals) == 1
    name = finals[0].name
    assert name.startswith(expected_stem_prefix)
    assert "sql-injection-in-getuser" in name


def test_quarantines_hallucinated_evidence(tmp_path):
    repo = tmp_path / "repo"; repo.mkdir()
    output = tmp_path / "security-review"
    findings = output / "findings"; findings.mkdir(parents=True)
    make_repo_file(repo, "src/a.py", ["import os", "print('ok')"])

    write_finding(findings, "PYR-001-fake.md", {
        "finding_id": "PYR-001",
        "title": "Hallucinated claim",
        "cwe": "CWE-20",
        "source_file": "src/a.py", "source_line": "1",
        "source_snippet": "THIS IS NOT IN THE FILE",
        "sink_file": "src/a.py", "sink_line": "2",
        "sink_snippet": "print('ok')",
    })
    result = run(repo, output)
    assert result.returncode == 1  # some quarantined
    assert (findings / "_rejected-hallucinated").exists()
    quarantined = list((findings / "_rejected-hallucinated").glob("*.md"))
    assert len(quarantined) == 1


def test_reanchors_drifted_line_instead_of_quarantining(tmp_path):
    # A real bug whose snippet exists at a DIFFERENT line than cited (line drift):
    # must be reanchored (kept + line corrected), NOT quarantined/deleted.
    repo = tmp_path / "repo"; repo.mkdir()
    output = tmp_path / "security-review"
    findings = output / "findings"; findings.mkdir(parents=True)

    make_repo_file(repo, "src/User.kt",
                   ["package com.example",          # 1
                    "// a comment inserted later",   # 2  (pushes the code down)
                    "// another comment",            # 3
                    "fun getUser(id: String) {",     # 4  (snippet really here)
                    "    db.query(\"SELECT * FROM users WHERE id = \" + id)",  # 5
                    "}"])

    # Reviewer cited line 2 for the source snippet, but it is really at line 4.
    write_finding(findings, "JKR-001-sqli.md", {
        "finding_id": "JKR-001",
        "title": "SQL Injection in getUser via id parameter",
        "cwe": "CWE-89",
        "source_file": "src/User.kt", "source_line": "2",
        "source_snippet": "fun getUser(id: String)",
        "sink_file": "src/User.kt", "sink_line": "5",
        "sink_snippet": "SELECT * FROM users",
    })

    result = run(repo, output)
    assert result.returncode == 0, result.stdout + result.stderr
    summary = json.loads((output / "verify-evidence.json").read_text())
    assert summary["verified"] == 1 and summary["quarantined"] == 0
    assert not (findings / "_rejected-hallucinated").exists() or \
        not list((findings / "_rejected-hallucinated").glob("*.md"))
    # The kept finding's source_line was corrected to 4.
    final = list(findings.glob("JKR-*.md"))[0]
    assert 'source_line: "4"' in final.read_text() or "source_line: 4" in final.read_text()


def test_true_hallucination_still_quarantined(tmp_path):
    # A snippet that exists NOWHERE in the file is a real hallucination -> quarantine.
    repo = tmp_path / "repo"; repo.mkdir()
    output = tmp_path / "security-review"
    findings = output / "findings"; findings.mkdir(parents=True)
    make_repo_file(repo, "src/a.py", ["import os", "print('ok')"])

    write_finding(findings, "PYR-001-fake.md", {
        "finding_id": "PYR-001",
        "title": "Invented sink",
        "cwe": "CWE-20",
        "source_file": "src/a.py", "source_line": "1",
        "source_snippet": "import os",
        "sink_file": "src/a.py", "sink_line": "2",
        "sink_snippet": "os.system(user_input)",  # nowhere in the file
    })
    result = run(repo, output)
    assert result.returncode == 1
    assert len(list((findings / "_rejected-hallucinated").glob("*.md"))) == 1


def test_collapses_same_canonical_id(tmp_path):
    repo = tmp_path / "repo"; repo.mkdir()
    output = tmp_path / "security-review"
    findings = output / "findings"; findings.mkdir(parents=True)

    make_repo_file(repo, ".github/workflows/ci.yaml", [
        "name: ci",
        "jobs:",
        "  a:",
        "    steps:",
        "      - uses: some/action@latest",  # line 5
    ])

    # Two reviewers file the same issue at the same source/sink line with
    # different titles - different deterministic slugs but identical canonical ID.
    common = {
        "cwe": "CWE-1357",
        "source_file": ".github/workflows/ci.yaml", "source_line": "5",
        "source_snippet": "uses: some/action@latest",
        "sink_file": ".github/workflows/ci.yaml", "sink_line": "5",
        "sink_snippet": "uses: some/action@latest",
    }
    write_finding(findings, "DPR-001-first.md", {
        "finding_id": "DPR-001",
        "title": "mutable action reference @latest",
        "reviewer_original_id": "DPR-001",
        **common,
    })
    # Give second file a later mtime so the first is the winner
    import time; time.sleep(0.02)
    write_finding(findings, "DPR-002-second.md", {
        "finding_id": "DPR-002",
        "title": "GitHub Actions uses floating tag",
        "reviewer_original_id": "DPR-002",
        **common,
    })

    result = run(repo, output)
    assert result.returncode == 0, result.stdout + result.stderr
    summary = json.loads((output / "verify-evidence.json").read_text())
    assert summary["collapsed"] == 1
    remaining = list(findings.glob("DPR-*.md"))
    assert len(remaining) == 1
    collapsed = list((findings / "_collapsed").glob("*.md"))
    assert len(collapsed) == 1
    # Winner has reviewer_original_ids with both DPR-001 and DPR-002
    winner_text = remaining[0].read_text(encoding="utf-8")
    assert "DPR-001" in winner_text and "DPR-002" in winner_text
    assert "reviewer_original_ids" in winner_text


def test_sweeps_non_conformant_files(tmp_path):
    repo = tmp_path / "repo"; repo.mkdir()
    output = tmp_path / "security-review"
    findings = output / "findings"; findings.mkdir(parents=True)
    # Rogue rollup JSON that older runs emitted
    (findings / "java-kotlin-findings.json").write_text("{}", encoding="utf-8")
    (findings / "notes.txt").write_text("notes", encoding="utf-8")
    make_repo_file(repo, "a.py", ["x = 1"])

    result = run(repo, output)
    assert result.returncode == 0
    summary = json.loads((output / "verify-evidence.json").read_text())
    assert summary["non_conformant"] == 2
    swept = sorted(p.name for p in (findings / "_non-conformant").iterdir())
    assert swept == ["java-kotlin-findings.json", "notes.txt"]


def test_scope_prefix_limits_verification_to_current_run(tmp_path):
    """A path-scope scan that shares security-review/ with a previous full-repo
    scan must be able to claim "N/N verified" for ITS findings only - not
    inflate the count by re-verifying the prior run's findings."""
    repo = tmp_path / "repo"; repo.mkdir()
    output = tmp_path / "security-review"
    findings = output / "findings"; findings.mkdir(parents=True)

    make_repo_file(repo, "src/X.kt",
                   ["package com.example",
                    "fun current(id: String) {",
                    "    db.query(\"SELECT * WHERE id=\" + id)",
                    "}"])

    # Pre-existing finding from a prior full-repo run (out of scope for this run)
    write_finding(findings, "AZR-prior-finding.md", {
        "finding_id": "AZR-001",
        "title": "Prior run finding kept in tree",
        "cwe": "CWE-862",
        "source_file": "src/X.kt", "source_line": "2",
        "source_snippet": "fun current",
        "sink_file": "src/X.kt", "sink_line": "3",
        "sink_snippet": "SELECT * WHERE",
    })
    # New finding from this scan
    write_finding(findings, "JKR-001-current-run.md", {
        "finding_id": "JKR-001",
        "title": "Current run finding",
        "cwe": "CWE-89",
        "source_file": "src/X.kt", "source_line": "2",
        "source_snippet": "fun current",
        "sink_file": "src/X.kt", "sink_line": "3",
        "sink_snippet": "SELECT * WHERE",
    })

    result = run(repo, output, "--scope-prefix=JKR-")
    assert result.returncode == 0, result.stdout + result.stderr
    summary = json.loads((output / "verify-evidence.json").read_text())
    # Only the JKR finding was processed; the prior AZR file is untouched.
    assert summary["scope_prefix"] == "JKR-"
    assert summary["total_findings"] == 1
    assert summary["verified"] == 1
    # The prior finding must remain in findings/ - not moved, not collapsed.
    assert (findings / "AZR-prior-finding.md").exists()
    assert "scope: JKR-" in result.stdout


def test_no_scope_prefix_processes_everything(tmp_path):
    """Backward-compat: omitting --scope-prefix verifies all findings."""
    repo = tmp_path / "repo"; repo.mkdir()
    output = tmp_path / "security-review"
    findings = output / "findings"; findings.mkdir(parents=True)

    make_repo_file(repo, "src/X.kt",
                   ["package com.example",
                    "fun foo() {",
                    "}"])
    for fid in ("AZR-001", "JKR-001"):
        write_finding(findings, f"{fid}-name.md", {
            "finding_id": fid,
            "title": f"Finding {fid}",
            "cwe": "CWE-89",
            "source_file": "src/X.kt", "source_line": "2",
            "source_snippet": "fun foo",
            "sink_file": "src/X.kt", "sink_line": "2",
            "sink_snippet": "fun foo",
        })

    result = run(repo, output)
    assert result.returncode == 0, result.stdout + result.stderr
    summary = json.loads((output / "verify-evidence.json").read_text())
    assert summary["scope_prefix"] is None
    assert summary["total_findings"] == 2


def test_single_quoted_snippet_with_inner_quotes_verifies(tmp_path):
    """YAML doubles an inner single quote; the parser must undo that.

    Regression: snippets from JavaScript/Ruby routinely contain single quotes,
    so a reviewer correctly writes 'get(\'\'app\'\')'. Before the unescape fix
    the parser compared the doubled form against the file and quarantined a
    perfectly valid finding - silently losing findings on those languages.
    """
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.js").write_text(
        "const x = 1;\n"
        "  const appName = url.searchParams.get('app');\n",
        encoding="utf-8")
    out = tmp_path / "security-review"
    findings = out / "findings"
    findings.mkdir(parents=True)
    (findings / "TSR-001-x.md").write_text(
        "---\n"
        'finding_id: "TSR-001"\n'
        'title: "single quoted snippet"\n'
        'cwe: "CWE-863"\n'
        'source_file: "src/a.js"\n'
        "source_line: 2\n"
        "source_snippet: 'const appName = url.searchParams.get(''app'');'\n"
        'sink_file: "src/a.js"\n'
        "sink_line: 2\n"
        "sink_snippet: 'url.searchParams.get(''app'')'\n"
        "---\nbody\n", encoding="utf-8")
    r = run(repo, out)
    assert r.returncode == 0, r.stderr
    data = json.loads((out / "verify-evidence.json").read_text())
    assert data["verified"] == 1, data
    assert data["quarantined"] == 0, data


def test_path_traversal_finding_is_refused_not_read(tmp_path):
    """A crafted finding whose source_file escapes repo_root must be quarantined
    and must NOT be used to read a file outside the tree (blind-oracle guard)."""
    repo = tmp_path / "repo"; repo.mkdir()
    output = tmp_path / "security-review"
    findings = output / "findings"; findings.mkdir(parents=True)

    # a secret file OUTSIDE the repo tree
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET-CANARY\n", encoding="utf-8")

    # attacker-planted finding that tries to traverse out to it
    write_finding(findings, "PYR-666-evil.md", {
        "finding_id": "PYR-666",
        "title": "traversal attempt",
        "source_file": "../secret.txt",
        "source_line": "1",
        "source_snippet": "TOP-SECRET-CANARY",
        "sink_file": "../secret.txt",
        "sink_line": "1",
        "sink_snippet": "TOP-SECRET-CANARY",
    })

    r = run(repo, output)
    # exit 1 = something quarantined (not a clean pass)
    assert r.returncode == 1, r.stdout
    result = json.loads((output / "verify-evidence.json").read_text())
    rec = next(x for x in result["results"] if x["original_file"] == "PYR-666-evil.md")
    assert rec["verified"] is False
    assert "escapes" in rec["reason"] or "absolute" in rec["reason"], rec["reason"]
    # and it must have been physically quarantined, never treated as a real finding
    assert (findings / "_rejected-hallucinated" / "PYR-666-evil.md").exists()


def test_absolute_path_finding_is_refused(tmp_path):
    repo = tmp_path / "repo"; repo.mkdir()
    output = tmp_path / "security-review"
    findings = output / "findings"; findings.mkdir(parents=True)
    write_finding(findings, "PYR-667-abs.md", {
        "finding_id": "PYR-667",
        "title": "absolute path attempt",
        "source_file": "/etc/hostname",
        "source_line": "1",
        "source_snippet": "x",
        "sink_file": "/etc/hostname",
        "sink_line": "1",
        "sink_snippet": "x",
    })
    r = run(repo, output)
    assert r.returncode == 1, r.stdout
    result = json.loads((output / "verify-evidence.json").read_text())
    rec = next(x for x in result["results"] if x["original_file"] == "PYR-667-abs.md")
    assert rec["verified"] is False
    assert "absolute" in rec["reason"], rec["reason"]
