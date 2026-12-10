#!/usr/bin/env python3
"""emit-scan-complete.py - print the PARVSEC_SCAN_COMPLETE block for CI.

Reads INTAKE.md / intake.json / findings.json and prints the documented
machine-parseable summary. Exit code is non-zero when any confirmed finding
is critical or high (merged_priority), matching the gating semantics of
scan-repo and re-evaluate.

Usage:
    emit-scan-complete.py <output-dir>

Exit codes:
    0 - scan complete, no confirmed critical/high
    1 - scan complete, at least one confirmed critical/high
    2 - argument/filesystem error
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path


FM_RE = re.compile(r"^---\n(.*?)\n---\n", re.DOTALL)


def parse_md_frontmatter(path: Path) -> dict:
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8", errors="replace")
    m = FM_RE.match(text)
    if not m:
        return {}
    out: dict[str, str] = {}
    for line in m.group(1).splitlines():
        mm = re.match(r'^(\w+):\s*(.*?)\s*$', line)
        if mm:
            out[mm.group(1)] = mm.group(2).strip().strip('"').strip("'")
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    output_dir = Path(argv[1]).resolve()
    if not output_dir.is_dir():
        print(f"output-dir not found: {output_dir}", file=sys.stderr)
        return 2

    intake_md = parse_md_frontmatter(output_dir / "INTAKE.md")
    try:
        intake_json = json.loads((output_dir / "intake.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        intake_json = {}

    try:
        findings_data = json.loads((output_dir / "findings.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        findings_data = {"findings": []}

    # Optional timing artefact - absence is not an error
    try:
        timings = json.loads((output_dir / "phase-timings.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        timings = {}

    findings = findings_data.get("findings", [])
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    by_verdict = {"confirmed": 0, "downgraded": 0, "dismissed": 0, "needs-investigation": 0}
    patterns: list[str] = intake_json.get("patterns_loaded", [])
    if not patterns:
        loaded_raw = intake_md.get("patterns_loaded", "")
        if loaded_raw and loaded_raw not in ("[]", "pending"):
            patterns = [s.strip() for s in loaded_raw.strip("[]").split(",") if s.strip()]

    confirmed_blocker = 0
    for f in findings:
        sev = f.get("merged_priority") or f.get("technical_severity", "")
        if sev in by_sev:
            by_sev[sev] += 1
        v = f.get("verdict", "")
        if v in by_verdict:
            by_verdict[v] += 1
        if v == "confirmed" and sev in ("critical", "high"):
            confirmed_blocker += 1

    repo = (findings_data.get("metadata", {}).get("repo")
            or intake_json.get("repo")
            or intake_md.get("repo_name", "unknown"))
    scan_mode = (findings_data.get("metadata", {}).get("scan_scope")
                 or intake_json.get("scan_mode")
                 or intake_md.get("scan_mode", "unknown"))

    exit_code = 1 if confirmed_blocker > 0 else 0
    lines = [
        "PARVSEC_SCAN_COMPLETE",
        f"repo={repo}",
        f"scan_mode={scan_mode}",
        f"critical={by_sev['critical']} high={by_sev['high']} "
        f"medium={by_sev['medium']} low={by_sev['low']} info={by_sev['informational']}",
        f"confirmed={by_verdict['confirmed']} downgraded={by_verdict['downgraded']} "
        f"dismissed={by_verdict['dismissed']}",
        f"patterns_loaded={','.join(patterns) if patterns else '[]'}",
        f"report={output_dir / 'final-report.md'}",
        f"findings_json={output_dir / 'findings.json'}",
    ]

    if timings:
        total = timings.get("total_seconds", 0)
        mode = timings.get("reviewer_execution_mode", "unknown")
        lines.append(f"total_seconds={total}")
        lines.append(f"reviewer_execution_mode={mode}")
        if timings.get("scan_mode") == "pr-diff":
            lines.append(f"pr_context_cache_status={timings.get('pr_context_cache_status', 'n/a')}")
            lines.append(f"pr_fast_reviewers={str(timings.get('pr_fast_reviewers_flag', False)).lower()}")
        # Per-reviewer seconds, sorted slowest first, for quick eyeballing in CI
        reviewers = timings.get("reviewers", {}) or {}
        if reviewers:
            ranked = sorted(
                reviewers.items(),
                key=lambda kv: kv[1].get("seconds", 0),
                reverse=True,
            )
            for name, entry in ranked[:7]:
                lines.append(
                    f"reviewer_timing={name} "
                    f"seconds={entry.get('seconds', 0)} "
                    f"variant={entry.get('variant', 'default')} "
                    f"status={entry.get('status', 'unknown')}"
                )

    lines.append(f"exit_code={exit_code}")
    print("\n".join(lines))
    return exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
