#!/usr/bin/env python3
"""emit-phase-timings.py - build/merge phase-timings.json.

Called by parvsec once per phase transition (and once at scan start / end) to
record wall-clock telemetry. The file accumulates across a single run:
  - `--init` writes the top-level envelope (scan_mode, started_at, mode).
    `--started-at` is optional - current UTC time is used when omitted.
  - `--phase-start <name>` records an in-progress phase timestamp
  - `--phase-end <name>` closes the open phase, writing seconds automatically
  - `--phase <name> --seconds <N>` records a single phase entry in one shot
    (use this when you already know the duration, e.g. passthrough)
  - `--reviewer-start <name>` records an in-progress reviewer timestamp
  - `--reviewer-end <name> --variant <v> --status <s>` closes the open reviewer
  - `--reviewer <name> --seconds <N> --variant <v> --status <s>` one-shot form
  - `--finalize` seals the file, computes total_seconds.
    `--finished-at` is optional - current UTC time is used when omitted.

The artefact is optional (not required by validate-outputs.py). A scan that
doesn't emit one is still a valid scan; downstream consumers must handle
absence gracefully. This script NEVER relies on shell `date` arithmetic -
every timestamp is computed in Python so it works identically on GNU and
BSD (macOS) systems.

Usage examples:

    # Init - started-at auto-populated
    emit-phase-timings.py <output-dir> --init \\
        --scan-mode pr-diff \\
        --repo backend \\
        --reviewer-execution-mode sub-agent-parallel \\
        --pr-fast-reviewers false

    # Phase timing via start/end pair (recommended - no shell date math)
    emit-phase-timings.py <output-dir> --phase-start scan
    # ... phase body ...
    emit-phase-timings.py <output-dir> --phase-end scan

    # Phase timing via one-shot (when duration is already known)
    emit-phase-timings.py <output-dir> --phase scan --seconds 45.6

    # Reviewer timing via start/end pair
    emit-phase-timings.py <output-dir> --reviewer-start java-kotlin-reviewer
    # ... reviewer completes ...
    emit-phase-timings.py <output-dir> --reviewer-end java-kotlin-reviewer \\
        --variant default --status ok --findings-written 3

    # Finalize - finished-at auto-populated
    emit-phase-timings.py <output-dir> --finalize

Exit codes:
    0 - wrote phase-timings.json
    2 - argument error
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = "1.0"

INLINE_VARIANT = "inline"
SUB_AGENT_MODES = (
    "sub-agent-parallel",
    "sub-agent-fast-parallel",
    "sub-agent-serial",
)


def to_bool(v: str | None) -> bool | None:
    if v is None:
        return None
    return v.lower() in ("true", "1", "yes", "t")


def normalize_name(name: str | None) -> str | None:
    """Canonicalize phase / reviewer names so `verify-evidence` and
    `verify_evidence` cannot create separate keys in the same artefact."""
    if name is None:
        return None
    return name.strip().lower().replace("-", "_")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> datetime:
    """Parse an ISO 8601 timestamp, tolerating a trailing Z."""
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def load(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}


def write(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _strip_transient(data: dict) -> dict:
    """Remove in-progress tracker keys before the file is considered `done`.

    Keeps _open_phases / _open_reviewers alive during a run, but we don't want
    them in the finalized artefact (they aren't part of the schema).
    """
    out = dict(data)
    out.pop("_open_phases", None)
    out.pop("_open_reviewers", None)
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("output_dir")
    # Mutually-exclusive action flags:
    ap.add_argument("--init", action="store_true")
    ap.add_argument("--finalize", action="store_true")
    ap.add_argument("--phase", default=None,
                    help="Phase name (one-shot form - use with --seconds)")
    ap.add_argument("--phase-start", default=None,
                    help="Phase name - record start timestamp")
    ap.add_argument("--phase-end", default=None,
                    help="Phase name - close the matching --phase-start")
    ap.add_argument("--reviewer", default=None,
                    help="Reviewer agent name (one-shot form - use with --seconds)")
    ap.add_argument("--reviewer-start", default=None,
                    help="Reviewer name - record start timestamp")
    ap.add_argument("--reviewer-end", default=None,
                    help="Reviewer name - close the matching --reviewer-start")
    # Envelope fields (--init):
    ap.add_argument("--scan-mode", default=None,
                    choices=["full-repo", "pr-diff", "directory", "re-evaluate"])
    ap.add_argument("--repo", default=None)
    ap.add_argument("--reviewer-execution-mode", default=None,
                    choices=[
                        "sub-agent-parallel",
                        "sub-agent-fast-parallel",
                        "sub-agent-serial",
                        "inline-single-agent",
                    ])
    ap.add_argument("--pr-context-cache-status", default=None,
                    choices=["hit", "miss", "disabled", "n/a"])
    ap.add_argument("--pr-fast-reviewers", default=None)
    # Timing fields:
    ap.add_argument("--started-at", default=None)
    ap.add_argument("--finished-at", default=None)
    ap.add_argument("--seconds", type=float, default=None)
    # Phase-specific:
    ap.add_argument("--skipped", default=None)
    ap.add_argument("--skip-reason", default=None)
    # Reviewer-specific:
    ap.add_argument("--variant", default=None,
                    choices=["default", "fast", "inline"])
    ap.add_argument("--status", default=None,
                    choices=["ok", "skipped", "timeout", "error"])
    ap.add_argument("--findings-written", type=int, default=None)
    ap.add_argument("--force", action="store_true",
                    help="Allow overwriting an existing phase/reviewer entry. "
                         "Without this flag, re-recording a phase that already "
                         "has non-zero seconds is rejected.")
    args = ap.parse_args(argv[1:])

    # Normalize all phase/reviewer name args once, so callers using either
    # `--phase verify_evidence` or `--phase verify-evidence` collapse to the
    # same key in the artefact.
    args.phase = normalize_name(args.phase)
    args.phase_start = normalize_name(args.phase_start)
    args.phase_end = normalize_name(args.phase_end)
    args.reviewer = normalize_name(args.reviewer)
    args.reviewer_start = normalize_name(args.reviewer_start)
    args.reviewer_end = normalize_name(args.reviewer_end)

    actions = [args.init, args.finalize, args.phase, args.phase_start,
               args.phase_end, args.reviewer, args.reviewer_start,
               args.reviewer_end]
    action_count = sum(1 for a in actions if a)
    if action_count != 1:
        print("exactly one of --init / --finalize / --phase / --phase-start /"
              " --phase-end / --reviewer / --reviewer-start / --reviewer-end"
              " is required",
              file=sys.stderr)
        return 2

    out_dir = Path(args.output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "phase-timings.json"

    data = load(path)

    # ---- INIT ----
    if args.init:
        if not args.scan_mode or not args.reviewer_execution_mode:
            print("--init requires --scan-mode and --reviewer-execution-mode",
                  file=sys.stderr)
            return 2
        started_at = args.started_at or now_iso()
        data = {
            "schema_version": SCHEMA_VERSION,
            "scan_mode": args.scan_mode,
            "repo": args.repo or data.get("repo", ""),
            "started_at": started_at,
            "finished_at": "",
            "total_seconds": 0.0,
            "reviewer_execution_mode": args.reviewer_execution_mode,
            "phases": data.get("phases", {}),
            "reviewers": data.get("reviewers", {}),
            # Transient trackers - stripped at finalize
            "_open_phases": data.get("_open_phases", {}),
            "_open_reviewers": data.get("_open_reviewers", {}),
        }
        if args.pr_context_cache_status:
            data["pr_context_cache_status"] = args.pr_context_cache_status
        if args.pr_fast_reviewers is not None:
            data["pr_fast_reviewers_flag"] = to_bool(args.pr_fast_reviewers) or False
        write(path, data)
        print(f"init: {path} started_at={started_at}")
        return 0

    # ---- FINALIZE ----
    if args.finalize:
        if not data:
            print("no existing phase-timings.json to finalize; run --init first",
                  file=sys.stderr)
            return 2

        # Cross-check: reviewer_execution_mode must match recorded variants.
        # Without this gate, mode can be set
        # to sub-agent-parallel at --init while every reviewer actually runs
        # inline; the artefact would then ship contradictory state.
        mode = data.get("reviewer_execution_mode")
        reviewers = data.get("reviewers", {})
        variants = {r.get("variant") for r in reviewers.values() if r.get("variant")}
        if reviewers and variants:
            inline_only = variants == {INLINE_VARIANT}
            if mode in SUB_AGENT_MODES and inline_only:
                print(
                    f"FATAL: reviewer_execution_mode={mode!r} but every reviewer "
                    f"recorded variant={INLINE_VARIANT!r}. Update the mode to "
                    f"'inline-single-agent' before --finalize, or re-emit reviewers "
                    f"with their actual variant.",
                    file=sys.stderr)
                return 4
            if mode == "inline-single-agent" and variants - {INLINE_VARIANT}:
                non_inline = sorted(v for v in variants if v != INLINE_VARIANT)
                print(
                    f"FATAL: reviewer_execution_mode='inline-single-agent' but "
                    f"reviewers recorded non-inline variants: {non_inline}.",
                    file=sys.stderr)
                return 4

        finished_at = args.finished_at or now_iso()
        data["finished_at"] = finished_at
        try:
            started = parse_iso(data["started_at"])
            finished = parse_iso(finished_at)
            data["total_seconds"] = round(
                (finished - started).total_seconds(), 3)
        except (KeyError, ValueError):
            # Fall back to the sum of phase times if timestamps are malformed
            data["total_seconds"] = round(
                sum(p.get("seconds", 0.0) for p in data.get("phases", {}).values()),
                3)
        data = _strip_transient(data)
        write(path, data)
        print(f"finalized: {path} total_seconds={data['total_seconds']}")
        return 0

    # ---- PHASE START / END ----
    if args.phase_start:
        data.setdefault("_open_phases", {})
        data["_open_phases"][args.phase_start] = args.started_at or now_iso()
        write(path, data)
        print(f"phase-start: {args.phase_start} "
              f"at={data['_open_phases'][args.phase_start]}")
        return 0

    if args.phase_end:
        open_map = data.setdefault("_open_phases", {})
        started_at = open_map.pop(args.phase_end, None)
        if not started_at:
            print(f"no open --phase-start for '{args.phase_end}'; "
                  "emitting 0-second phase",
                  file=sys.stderr)
            started_at = args.finished_at or now_iso()
        finished_at = args.finished_at or now_iso()
        try:
            seconds = round(
                (parse_iso(finished_at) - parse_iso(started_at)).total_seconds(), 3)
        except ValueError:
            seconds = 0.0
        data.setdefault("phases", {})
        existing = data["phases"].get(args.phase_end)
        if existing and existing.get("seconds", 0.0) > 0 and seconds == 0.0 and not args.force:
            print(
                f"FATAL: refusing to overwrite phase {args.phase_end!r} "
                f"(existing seconds={existing.get('seconds')}) with a 0-second "
                f"entry. Pass --force to override.",
                file=sys.stderr)
            return 5
        entry = {
            "seconds": seconds,
            "started_at": started_at,
            "finished_at": finished_at,
        }
        if args.skipped is not None:
            entry["skipped"] = to_bool(args.skipped) or False
        if args.skip_reason:
            entry["skip_reason"] = args.skip_reason
        data["phases"][args.phase_end] = entry
        write(path, data)
        print(f"phase-end: {args.phase_end} seconds={seconds}")
        return 0

    # ---- PHASE ONE-SHOT ----
    if args.phase:
        if args.seconds is None:
            print("--phase requires --seconds", file=sys.stderr)
            return 2
        data.setdefault("phases", {})
        existing = data["phases"].get(args.phase)
        if existing and existing.get("seconds", 0.0) > 0 and args.seconds == 0.0 and not args.force:
            print(
                f"FATAL: refusing to overwrite phase {args.phase!r} "
                f"(existing seconds={existing.get('seconds')}) with a 0-second "
                f"entry. Pass --force to override.",
                file=sys.stderr)
            return 5
        entry = {"seconds": round(args.seconds, 3)}
        if args.started_at:
            entry["started_at"] = args.started_at
        if args.finished_at:
            entry["finished_at"] = args.finished_at
        if args.skipped is not None:
            entry["skipped"] = to_bool(args.skipped) or False
        if args.skip_reason:
            entry["skip_reason"] = args.skip_reason
        data["phases"][args.phase] = entry
        write(path, data)
        print(f"phase: {args.phase} seconds={entry['seconds']}")
        return 0

    # ---- REVIEWER START / END ----
    if args.reviewer_start:
        data.setdefault("_open_reviewers", {})
        data["_open_reviewers"][args.reviewer_start] = args.started_at or now_iso()
        write(path, data)
        print(f"reviewer-start: {args.reviewer_start} "
              f"at={data['_open_reviewers'][args.reviewer_start]}")
        return 0

    if args.reviewer_end:
        if not args.variant or not args.status:
            print("--reviewer-end requires --variant and --status",
                  file=sys.stderr)
            return 2
        open_map = data.setdefault("_open_reviewers", {})
        started_at = open_map.pop(args.reviewer_end, None)
        if not started_at:
            print(f"no open --reviewer-start for '{args.reviewer_end}'; "
                  "emitting 0-second reviewer",
                  file=sys.stderr)
            started_at = args.finished_at or now_iso()
        finished_at = args.finished_at or now_iso()
        try:
            seconds = round(
                (parse_iso(finished_at) - parse_iso(started_at)).total_seconds(), 3)
        except ValueError:
            seconds = 0.0
        data.setdefault("reviewers", {})
        entry = {
            "seconds": seconds,
            "variant": args.variant,
            "status": args.status,
            "started_at": started_at,
            "finished_at": finished_at,
        }
        if args.findings_written is not None:
            entry["findings_written"] = args.findings_written
        data["reviewers"][args.reviewer_end] = entry
        write(path, data)
        print(f"reviewer-end: {args.reviewer_end} seconds={seconds} "
              f"variant={args.variant} status={args.status}")
        return 0

    # ---- REVIEWER ONE-SHOT ----
    if args.reviewer:
        if args.seconds is None:
            print("--reviewer requires --seconds", file=sys.stderr)
            return 2
        if not args.variant or not args.status:
            print("--reviewer requires --variant and --status", file=sys.stderr)
            return 2
        data.setdefault("reviewers", {})
        entry = {
            "seconds": round(args.seconds, 3),
            "variant": args.variant,
            "status": args.status,
        }
        if args.started_at:
            entry["started_at"] = args.started_at
        if args.finished_at:
            entry["finished_at"] = args.finished_at
        if args.findings_written is not None:
            entry["findings_written"] = args.findings_written
        data["reviewers"][args.reviewer] = entry
        write(path, data)
        print(f"reviewer: {args.reviewer} seconds={entry['seconds']} "
              f"variant={args.variant}")
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
