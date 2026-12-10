#!/usr/bin/env python3
"""validate-run-complete.py - Phase 8 gate against silent partial runs.

A run is "complete" iff every load-bearing artefact is present and every
machine-readable `intake.json` boolean is set. The example-router failure mode
(INTAKE fields left as 'pending', no phase4-errors.json, empty findings/, no
Degradation flag) is precisely what this script detects.

Usage:
    validate-run-complete.py <output-dir>

Exit codes:
    0 - run is complete (all files present, no pending fields)
    1 - run is incomplete; details printed
    2 - argument/filesystem error
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational")

# Files required for every scan, regardless of mode.
REQUIRED_FILES_ALWAYS = [
    "INTAKE.md",
    "intake.json",
    "phase4-errors.json",
    "verify-evidence.json",
    "final-report.md",
    "engineering-summary.md",
    "security-summary.md",
]

# Files whose canonical name is required for full-repo / pr-diff scans, but
# whose path-scope equivalents (e.g. `<scope>-findings.json`) are accepted
# when intake.scan_mode == "path". Path scans frequently share a repo's
# security-review/ directory with a previous full-repo run - namespacing
# the non-canonical outputs prevents clobbering the prior artefacts.
REQUIRED_FILES_NAMESPACED = [
    "findings.json",
    "judge-verdicts.json",
    "dedupe-results.json",
]

# Files only required when scan_mode != "path" (full-repo / pr-diff scans
# that build a complete repo-wide context).
REQUIRED_FILES_NON_PATH = [
    "security-context.md",
    "pattern-index.json",
]

PENDING_PATTERN = re.compile(r":\s*pending\b", re.IGNORECASE)

REPORT_SEVERITY_LINE = re.compile(
    r"Severity counts:\s*"
    r"(\d+)\s*critical[,\s]+"
    r"(\d+)\s*high[,\s]+"
    r"(\d+)\s*medium[,\s]+"
    r"(\d+)\s*low",
    re.IGNORECASE,
)


def _load_json(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def _confirmed_severity_counts(findings: list) -> Counter:
    return Counter(
        f.get("merged_priority", "unknown")
        for f in findings
        if f.get("verdict") == "confirmed"
    )


def _all_candidate_severity_counts(findings: list) -> Counter:
    return Counter(f.get("merged_priority", "unknown") for f in findings)


def _cross_artefact_checks(output_dir: Path) -> list[str]:
    """Compare counts and identifiers across the four release-blocking
    artefacts (intake.json, verify-evidence.json, findings.json, final-report.md)
    Catches contradictory state that file-presence checks alone
    would let through."""
    issues: list[str] = []

    intake = _load_json(output_dir / "intake.json")
    verify = _load_json(output_dir / "verify-evidence.json")
    findings = _load_json(output_dir / "findings.json")

    # 1. Evidence counter parity - intake.evidence_verified_count must equal
    #    verify-evidence.verified.
    if intake is not None and verify is not None:
        ic = intake.get("evidence_verified_count")
        vc = verify.get("verified")
        if ic is not None and vc is not None and ic != vc:
            issues.append(
                f"evidence_verified mismatch: intake.json={ic} vs "
                f"verify-evidence.json={vc}"
            )

    # 1b. Validation-vs-verification parity - when
    #     intake records findings_validated_count, it must equal the count of
    #     findings with verdict=confirmed in findings.json. Catches reports
    #     that conflate "snippet anchor verified" with "judge confirmed".
    if intake is not None and findings is not None:
        validated = intake.get("findings_validated_count")
        if validated is not None and isinstance(findings.get("findings"), list):
            confirmed = sum(
                1 for f in findings["findings"]
                if f.get("verdict") == "confirmed"
            )
            if validated != confirmed:
                issues.append(
                    f"findings_validated_count mismatch: intake.json="
                    f"{validated} vs findings.json confirmed-tally={confirmed}"
                )

    # 1c. High/critical findings missing exploit_chain (unproven-impact guard).
    #     Surface as an issue - the judge prompt is supposed to downgrade or
    #     require an exploit_chain for high+, so seeing a high/critical
    #     without one in the shipped report means the judge silently let it
    #     through.
    if findings is not None and isinstance(findings.get("findings"), list):
        unsupported = [
            f.get("id", "<no-id>")
            for f in findings["findings"]
            if f.get("verdict") == "confirmed"
            and f.get("merged_priority") in ("critical", "high")
            and not (f.get("exploit_chain") or "").strip()
        ]
        if unsupported:
            issues.append(
                f"high/critical findings missing exploit_chain: "
                f"{unsupported[:5]}"
                + (" ..." if len(unsupported) > 5 else "")
                + " (judge must downgrade or supply chain per rec #2)"
            )

    # 2. Severity-count parity - final-report.md "Severity counts" line must
    #    match the confirmed-finding tally computed from findings.json.
    report_path = output_dir / "final-report.md"
    if findings is not None and report_path.exists():
        report_text = report_path.read_text(encoding="utf-8", errors="replace")
        match = REPORT_SEVERITY_LINE.search(report_text)
        arr = findings.get("findings") if isinstance(findings, dict) else None
        if match and isinstance(arr, list):
            confirmed_counts = _confirmed_severity_counts(arr)
            all_counts = _all_candidate_severity_counts(arr)
            rep = tuple(int(g) for g in match.groups())  # (crit, high, med, low)
            confirmed_tup = tuple(
                confirmed_counts.get(s, 0) for s in SEVERITY_ORDER[:4]
            )
            all_tup = tuple(all_counts.get(s, 0) for s in SEVERITY_ORDER[:4])
            # The report line may legitimately show either confirmed-only or
            # all-candidates totals; flag only if it matches NEITHER.
            if rep != confirmed_tup and rep != all_tup:
                issues.append(
                    f"final-report.md severity counts {rep} match neither the "
                    f"confirmed-finding tally {confirmed_tup} nor the "
                    f"all-candidate tally {all_tup} from findings.json"
                )

    # 3. Findings-array sanity - every finding must carry a verdict that
    #    drives the severity counter; a missing verdict is a silent drop.
    if findings is not None and isinstance(findings.get("findings"), list):
        missing_verdict = [
            f.get("id", "<no-id>")
            for f in findings["findings"]
            if not f.get("verdict")
        ]
        if missing_verdict:
            issues.append(
                f"findings.json: {len(missing_verdict)} finding(s) missing "
                f"verdict: {missing_verdict[:5]}"
                + (" ..." if len(missing_verdict) > 5 else "")
            )

    # 4. Phase-timings consistency - if reviewer_execution_mode says
    #    sub-agent-* but every reviewer ran inline, the artefact lies.
    timings = _load_json(output_dir / "phase-timings.json")
    if timings is not None:
        mode = timings.get("reviewer_execution_mode")
        reviewers = timings.get("reviewers", {})
        variants = {
            r.get("variant") for r in reviewers.values() if r.get("variant")
        }
        sub_agent_modes = {
            "sub-agent-parallel",
            "sub-agent-fast-parallel",
            "sub-agent-serial",
        }
        if mode in sub_agent_modes and variants == {"inline"}:
            issues.append(
                f"phase-timings.json: reviewer_execution_mode={mode!r} "
                f"contradicts every reviewer's variant=inline"
            )
        if mode == "inline-single-agent" and variants - {"inline"}:
            issues.append(
                f"phase-timings.json: mode=inline-single-agent but reviewer "
                f"variants include {sorted(variants - {'inline'})}"
            )

    return issues


def _scan_mode(output_dir: Path) -> str | None:
    """Read intake.json's scan_mode (full-repo / pr-diff / path). Falls back
    to None if intake.json is absent or malformed - the per-file check that
    runs after this will flag the missing intake.json separately."""
    data = _load_json(output_dir / "intake.json")
    if not isinstance(data, dict):
        return None
    return data.get("scan_mode")


def _present_with_namespace(output_dir: Path, canonical: str) -> bool:
    """True if either the canonical file is present, or any
    `<prefix>-<canonical>` namespaced variant is present (e.g.
    `custom-findings.json` for `findings.json`)."""
    if (output_dir / canonical).exists():
        return True
    matches = list(output_dir.glob(f"*-{canonical}"))
    return len(matches) > 0


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2

    output_dir = Path(argv[1]).resolve()
    if not output_dir.is_dir():
        print(f"output-dir not found: {output_dir}", file=sys.stderr)
        return 2

    issues: list[str] = []
    scan_mode = _scan_mode(output_dir)
    is_path_scope = scan_mode in ("path", "directory")
    is_multi_repo = scan_mode == "multi-repo"

    for fname in REQUIRED_FILES_ALWAYS:
        if not (output_dir / fname).exists():
            issues.append(f"missing: {fname}")

    for fname in REQUIRED_FILES_NAMESPACED:
        if is_path_scope:
            if not _present_with_namespace(output_dir, fname):
                issues.append(
                    f"missing: {fname} (or any *-{fname} namespaced variant)"
                )
        else:
            if not (output_dir / fname).exists():
                issues.append(f"missing: {fname}")

    # Multi-repo scans produce per-repo security contexts, not a single one.
    # They require service-interaction-graph.json instead.
    if is_multi_repo:
        sig = "service-interaction-graph.json"
        if not (output_dir / sig).exists():
            issues.append(f"missing: {sig} (required for multi-repo scans)")
    elif not is_path_scope:
        for fname in REQUIRED_FILES_NON_PATH:
            if not (output_dir / fname).exists():
                issues.append(f"missing: {fname}")

    # INTAKE.md must not contain any `foo: pending` entries
    intake_md = output_dir / "INTAKE.md"
    if intake_md.exists():
        text = intake_md.read_text(encoding="utf-8", errors="replace")
        pending_lines = [
            line.strip()
            for line in text.splitlines()
            if PENDING_PATTERN.search(line) and not line.strip().startswith("#")
        ]
        if pending_lines:
            issues.append(
                "INTAKE.md has unresolved 'pending' fields: "
                + "; ".join(pending_lines[:5])
                + (f" (+{len(pending_lines) - 5} more)" if len(pending_lines) > 5 else "")
            )

    # intake.json structured flags must be true (or explicitly false w/ a degradation flag)
    intake_json = output_dir / "intake.json"
    intake_data: dict = {}
    if intake_json.exists():
        try:
            intake_data = json.loads(intake_json.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            issues.append(f"intake.json invalid JSON: {exc}")
            intake_data = {}
        required_bools = [
            "threat_context_ok", "pattern_audit_ok", "reviewers_ok",
        ]
        for key in required_bools:
            if key not in intake_data:
                issues.append(f"intake.json missing key: {key}")
                continue
            if intake_data[key] is False and not intake_data.get("degradation_flags"):
                issues.append(
                    f"intake.json.{key}=false but no degradation_flags recorded"
                )

    # Reviewer accountability: every reviewer in intake.reviewers_planned must
    # appear in phase4-errors.json with a recorded status. Catches the failure
    # mode where a scan claims "ran java-kotlin / api-authz / secrets-crypto"
    # but actually ran inline-single-agent without delegating, leaving phantom
    # reviewers in intake but no phase4-errors entry. (reviewer-error accounting.)
    phase4 = _load_json(output_dir / "phase4-errors.json")
    if intake_data and isinstance(phase4, dict):
        planned = intake_data.get("reviewers_planned") or []
        recorded = {
            r.get("reviewer")
            for r in (phase4.get("reviewers") or [])
            if isinstance(r, dict) and r.get("reviewer")
        }
        missing = [r for r in planned if r not in recorded]
        if missing:
            issues.append(
                f"phase4-errors.json missing entries for planned reviewers: "
                f"{missing} (planned={planned}, recorded={sorted(recorded)})"
            )
        # Also: every planned reviewer must end up in completed / skipped / failed.
        completed = set(intake_data.get("reviewers_completed") or [])
        skipped = set(intake_data.get("reviewers_skipped") or [])
        failed = set(intake_data.get("reviewers_failed") or [])
        accounted = completed | skipped | failed
        unaccounted = [r for r in planned if r not in accounted]
        if unaccounted:
            issues.append(
                f"intake.json: planned reviewers not accounted for in "
                f"completed/skipped/failed: {unaccounted}"
            )

    # findings/ must exist, with either .md findings OR final-report declaring 0 findings
    findings_dir = output_dir / "findings"
    if not findings_dir.is_dir():
        issues.append("findings/ directory missing")
    else:
        md_files = [
            p for p in findings_dir.glob("*.md")
            if p.parent == findings_dir
        ]
        findings_json = output_dir / "findings.json"
        declared_zero = False
        if findings_json.exists():
            try:
                j = json.loads(findings_json.read_text(encoding="utf-8"))
                if isinstance(j, dict) and isinstance(j.get("findings"), list):
                    declared_zero = len(j["findings"]) == 0
            except json.JSONDecodeError:
                pass
        if not md_files and not declared_zero:
            issues.append(
                "findings/ is empty AND findings.json does not declare 0 findings"
            )

    # Cross-artefact integrity - runs only when the per-file checks above
    # have not already failed for missing files. A run can pass file presence
    # but still ship contradictory counts; that's a release blocker.
    issues.extend(_cross_artefact_checks(output_dir))

    if issues:
        print("RUN_INCOMPLETE")
        for issue in issues:
            print(f"  - {issue}")
        return 1

    print("RUN_COMPLETE")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
