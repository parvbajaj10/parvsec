#!/usr/bin/env python3
"""check-harness-capabilities.py - Phase 1 harness probe.

Verifies that the runtime harness exposes the capabilities parvsec needs and
emits a structured report for the orchestrator to consume.

What this probe actually checks:
  * python3   - this script ran, so Python is available
  * git       - available on PATH
  * CLAUDE_PLUGIN_DATA / CLAUDE_PLUGIN_ROOT presence
  * Expected plugin slug in CLAUDE_PLUGIN_DATA

What we can NOT check from Python:
  * Whether the Agent / Task sub-agent tool is exposed to Claude at runtime.
    The orchestrator itself must probe this at Phase 1 and set
    orchestrator_mode accordingly. This script records the mode the
    orchestrator DECLARED (via --orchestrator-mode) so it lands in intake.json.

Usage:
    check-harness-capabilities.py [--plugin-root <path>]
                                  [--orchestrator-mode sub-agent|inline-single-agent]
                                  [--expected-plugin-slug <name>]
                                  [--emit <path>]   # write report JSON here

Exit codes:
    0 - probe complete
    1 - a hard capability check failed (git missing, etc.)
    2 - argument error
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--plugin-root", default=None)
    ap.add_argument("--orchestrator-mode",
                    choices=["sub-agent", "inline-single-agent"],
                    default=None,
                    help="Mode the orchestrator declared at Phase 1")
    ap.add_argument("--expected-plugin-slug", default=None)
    ap.add_argument("--emit", default=None)
    args = ap.parse_args(argv[1:])

    plugin_data = os.environ.get("CLAUDE_PLUGIN_DATA", "")
    plugin_root_env = os.environ.get("CLAUDE_PLUGIN_ROOT", "")

    # Auto-resolve plugin root by walking up from this script if not passed
    if args.plugin_root:
        plugin_root = Path(args.plugin_root).resolve()
    elif plugin_root_env:
        plugin_root = Path(plugin_root_env).resolve()
    else:
        plugin_root = Path(__file__).resolve().parent.parent

    git_ok = shutil.which("git") is not None
    python_ok = sys.version_info >= (3, 8)

    slug_check: dict | None = None
    if args.expected_plugin_slug:
        actual_slug = ""
        if plugin_data:
            actual_slug = Path(plugin_data).name
        slug_check = {
            "expected": args.expected_plugin_slug,
            "actual": actual_slug,
            "match": actual_slug == args.expected_plugin_slug,
        }

    schemas_ok = (plugin_root / "schemas").is_dir()
    scripts_ok = (plugin_root / "scripts").is_dir()
    data_patterns_ok = (plugin_root / "data" / "patterns").is_dir()

    report = {
        "capabilities": {
            "python_ok": python_ok,
            "git_ok": git_ok,
        },
        "paths": {
            "plugin_root": str(plugin_root),
            "plugin_data": plugin_data,
            "plugin_root_env": plugin_root_env,
        },
        "layout": {
            "schemas_dir_present": schemas_ok,
            "scripts_dir_present": scripts_ok,
            "patterns_dir_present": data_patterns_ok,
        },
        "orchestrator_mode": args.orchestrator_mode,
        "slug_check": slug_check,
    }

    hard_fails = []
    if not python_ok:
        hard_fails.append("python >= 3.8 required")
    if not git_ok:
        hard_fails.append("git not on PATH")
    if not schemas_ok:
        hard_fails.append(f"schemas/ missing under {plugin_root}")
    if not scripts_ok:
        hard_fails.append(f"scripts/ missing under {plugin_root}")
    warnings = []
    if slug_check and not slug_check["match"]:
        warnings.append(
            f"plugin slug mismatch: expected={slug_check['expected']!r} "
            f"actual={slug_check['actual']!r} (CLAUDE_PLUGIN_DATA={plugin_data!r})"
        )

    report["hard_fails"] = hard_fails
    report["warnings"] = warnings
    report["ok"] = not hard_fails

    out = json.dumps(report, indent=2)
    if args.emit:
        Path(args.emit).write_text(out + "\n", encoding="utf-8")
    print(out)
    return 0 if not hard_fails else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
