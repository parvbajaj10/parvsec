#!/usr/bin/env python3
"""assert-report-manifest.py - fail-closed check for Phase 7's output manifest.

report-generator.md declares these four files MANDATORY:
    final-report.md
    engineering-summary.md
    security-summary.md
    findings.json

This script verifies their presence (and that findings.json is valid JSON with
a `findings` array) so the orchestrator's HALT guard is enforced by a script,
not by prompt convention.

Usage:
    assert-report-manifest.py <output-dir>

Exit codes:
    0 - all four artefacts present and findings.json parseable
    1 - one or more artefacts missing or findings.json unparseable
    2 - argument/filesystem error
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REQUIRED_FILES = [
    "final-report.md",
    "engineering-summary.md",
    "security-summary.md",
    "findings.json",
]


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2

    output_dir = Path(argv[1]).resolve()
    if not output_dir.is_dir():
        print(f"output-dir not found: {output_dir}", file=sys.stderr)
        return 2

    missing = []
    failed = []
    for fname in REQUIRED_FILES:
        path = output_dir / fname
        if not path.exists():
            missing.append(fname)
            continue
        if path.stat().st_size == 0:
            failed.append(f"{fname} is empty")

    findings_path = output_dir / "findings.json"
    if findings_path.exists():
        try:
            data = json.loads(findings_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or "findings" not in data:
                failed.append("findings.json: missing top-level 'findings' array")
            elif not isinstance(data.get("findings"), list):
                failed.append("findings.json: 'findings' is not an array")
        except json.JSONDecodeError as exc:
            failed.append(f"findings.json: invalid JSON - {exc}")

    if missing or failed:
        print("REPORT_VERIFICATION_FAILED")
        for m in missing:
            print(f"  MISS  {m}")
        for f in failed:
            print(f"  FAIL  {f}")
        return 1

    print("REPORT_VERIFICATION_OK: all four canonical artefacts present")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
