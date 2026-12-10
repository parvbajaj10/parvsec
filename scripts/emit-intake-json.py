#!/usr/bin/env python3
"""emit-intake-json.py - build the machine-readable intake.json from the
orchestrator's state.

Usage:
    emit-intake-json.py <output-dir> \
        --repo <name> --repo-path <path> --scan-mode <mode> --scan-date <iso> \
        --plugin-root <path> [--plugin-data-dir <path>] \
        [--orchestrator-mode sub-agent|inline-single-agent] \
        [--threat-context-ok true|false] [--history-cache-hit true|false] \
        [--pattern-audit-ok true|false] [--reviewers-ok true|false] \
        [--evidence-verified N] [--evidence-quarantined N] \
        [--partial-scan true|false] \
        [--patterns-loaded name1,name2] [--patterns-failed name1,name2] \
        [--reviewers-planned a,b,c] [--reviewers-completed a,b] \
        [--reviewers-skipped a,b,c] [--reviewers-failed a] \
        [--degradation-flag "..."] ... \
        [--iteration N] [--non-interactive true|false]

The script also merges existing fingerprints from intake.json if it already
exists - so the caller can run it twice: once with most fields, then after
write-reeval-fingerprints fills in the hashes.

Exit codes:
    0 - wrote intake.json
    2 - argument error
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

SCHEMA_VERSION = "1.0"

NON_INTERACTIVE_ENV_VARS = ("PARVSEC_NON_INTERACTIVE", "CI", "PARVSEC_CI")


def to_bool(v: str | None) -> bool | None:
    if v is None:
        return None
    return v.lower() in ("true", "1", "yes", "t")


def resolve_non_interactive(arg_value: str | None) -> bool:
    """Resolve non_interactive from --flag, falling back to env vars per
    agents/parvsec.md:50 (PARVSEC_NON_INTERACTIVE, CI, PARVSEC_CI). Any truthy
    value in the chain wins; absence resolves to False."""
    if arg_value is not None:
        return bool(to_bool(arg_value))
    for var in NON_INTERACTIVE_ENV_VARS:
        if to_bool(os.environ.get(var)):
            return True
    return False


def csv(v: str | None) -> list[str]:
    if not v:
        return []
    return [s.strip() for s in v.split(",") if s.strip()]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("output_dir")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--repo-path", default="")
    ap.add_argument("--scan-mode", required=True,
                    choices=["full-repo", "pr-diff", "directory", "path", "re-evaluate", "multi-repo"])
    ap.add_argument("--scan-date", required=True)
    ap.add_argument("--plugin-root", required=True)
    ap.add_argument("--plugin-data-dir", default="")
    ap.add_argument("--parvsec-version", default="")
    ap.add_argument("--orchestrator-mode", default="sub-agent",
                    choices=["sub-agent", "inline-single-agent"])
    ap.add_argument("--threat-context-mode", default=None,
                    choices=["auto", "refresh", "load", "off"])
    ap.add_argument("--threat-context-ok", default=None)
    ap.add_argument("--history-mode", default=None, choices=["cache-only", "off"])
    ap.add_argument("--history-cache-hit", default=None)
    ap.add_argument("--cache-timestamp", default=None)
    ap.add_argument("--cache-dir", default="")
    ap.add_argument("--pattern-audit-ok", default=None)
    ap.add_argument("--patterns-loaded", default="")
    ap.add_argument("--patterns-failed", default="")
    ap.add_argument("--reviewers-planned", default="")
    ap.add_argument("--reviewers-completed", default="")
    ap.add_argument("--reviewers-skipped", default="")
    ap.add_argument("--reviewers-failed", default="")
    ap.add_argument("--reviewers-ok", default=None)
    ap.add_argument("--evidence-verified", type=int, default=0,
                    help="Findings whose snippets verify-evidence.py confirmed "
                         "at the cited lines. ANCHOR verification only.")
    ap.add_argument("--findings-validated", type=int, default=None,
                    help="Findings whose judge verdict is `confirmed`. SEMANTIC "
                         "validation, distinct from anchor verification. "
                         "Defaults to None when not provided so consumers can "
                         "detect a run where the judge phase didn't write back.")
    ap.add_argument("--run-id", default=None,
                    help="UUID for this run. Auto-generated if omitted; "
                         "preserved across multiple emit-intake-json calls in "
                         "the same run via the existing-intake merge.")
    ap.add_argument("--evidence-quarantined", type=int, default=0)
    ap.add_argument("--partial-scan", default="false")
    ap.add_argument("--iteration", type=int, default=1)
    ap.add_argument("--non-interactive", default=None)
    ap.add_argument("--degradation-flag", action="append", default=[])
    args = ap.parse_args(argv[1:])

    out_dir = Path(args.output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    intake_path = out_dir / "intake.json"

    # plugin_data_dir fallback: $CLAUDE_PLUGIN_DATA, else ~/.cache/parvsec
    plugin_data_dir = args.plugin_data_dir
    if not plugin_data_dir:
        plugin_data_dir = os.environ.get("CLAUDE_PLUGIN_DATA") or \
            str(Path.home() / ".cache" / "parvsec")

    existing: dict = {}
    if intake_path.exists():
        try:
            existing = json.loads(intake_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            existing = {}

    def resolved(new, key, default=None):
        if new is not None:
            return new
        return existing.get(key, default)

    data = {
        "schema_version": SCHEMA_VERSION,
        "repo": args.repo,
        "repo_path": args.repo_path or existing.get("repo_path", ""),
        "scan_mode": args.scan_mode,
        "scan_date": args.scan_date,
        "parvsec_version": args.parvsec_version or existing.get("parvsec_version", ""),
        "plugin_root": args.plugin_root,
        "plugin_data_dir": plugin_data_dir or existing.get("plugin_data_dir", ""),
        "orchestrator_mode": args.orchestrator_mode,
        "threat_context_mode": resolved(args.threat_context_mode, "threat_context_mode"),
        "threat_context_ok": resolved(to_bool(args.threat_context_ok), "threat_context_ok", False),
        "history_mode": resolved(args.history_mode, "history_mode"),
        "history_cache_hit": resolved(to_bool(args.history_cache_hit), "history_cache_hit", False),
        "cache_timestamp": resolved(args.cache_timestamp, "cache_timestamp"),
        "cache_dir": args.cache_dir or existing.get("cache_dir", ""),
        "pattern_audit_ok": resolved(to_bool(args.pattern_audit_ok), "pattern_audit_ok", False),
        "patterns_loaded": csv(args.patterns_loaded) or existing.get("patterns_loaded", []),
        "patterns_failed": csv(args.patterns_failed) or existing.get("patterns_failed", []),
        "reviewers_planned": csv(args.reviewers_planned) or existing.get("reviewers_planned", []),
        "reviewers_completed": csv(args.reviewers_completed) or existing.get("reviewers_completed", []),
        "reviewers_skipped": csv(args.reviewers_skipped) or existing.get("reviewers_skipped", []),
        "reviewers_failed": csv(args.reviewers_failed) or existing.get("reviewers_failed", []),
        "reviewers_ok": resolved(to_bool(args.reviewers_ok), "reviewers_ok", False),
        "evidence_verified_count": args.evidence_verified,
        "findings_validated_count": (
            args.findings_validated
            if args.findings_validated is not None
            else existing.get("findings_validated_count")
        ),
        "evidence_quarantined_count": args.evidence_quarantined,
        "run_id": (
            args.run_id
            or existing.get("run_id")
            or str(uuid.uuid4())
        ),
        "partial_scan": to_bool(args.partial_scan) or False,
        "degradation_flags": args.degradation_flag or existing.get("degradation_flags", []),
        "history_cache_hash": existing.get("history_cache_hash"),
        "accepted_risk_hash": existing.get("accepted_risk_hash"),
        "threat_context_hash": existing.get("threat_context_hash"),
        "iteration": args.iteration,
        "non_interactive": resolve_non_interactive(args.non_interactive),
    }

    intake_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {intake_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
