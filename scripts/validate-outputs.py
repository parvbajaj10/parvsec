#!/usr/bin/env python3
"""validate-outputs.py - fail-closed schema validator for parvsec scan outputs.

Validates every canonical output file in <output-dir>/ against the matching
schema in <plugin-root>/schemas/. Missing-but-required files are reported. Extra
files are allowed. Prints a summary and exits non-zero on any schema failure.

Usage:
    validate-outputs.py <output-dir> [--plugin-root <path>]
                                     [--strict]     # require every optional file too
                                     [--skip <file>] ...

Exit codes:
    0 - all present files valid and all required files present
    1 - schema failures or required files missing
    2 - argument/parse error
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from _minischema import validate  # noqa: E402


# (filename, schema name, required_always)
ARTIFACTS = [
    ("findings.json",                     "findings.schema.json",                     True),
    ("intake.json",                       "intake.schema.json",                       False),
    ("verify-evidence.json",              "verify-evidence.schema.json",              True),
    ("phase4-errors.json",                "phase4-errors.schema.json",                True),
    ("pattern-activation-summary.json", "pattern-activation-summary.schema.json", False),
    ("dedupe-results.json",               "dedupe-results.schema.json",               True),
    ("judge-verdicts.json",               "judge-verdicts.schema.json",               True),
    ("phase-timings.json",                "phase-timings.schema.json",                False),
]


def resolve_plugin_root(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).resolve()
    # Walk up from this script to find schemas/
    here = Path(__file__).resolve().parent.parent
    if (here / "schemas").is_dir():
        return here
    raise SystemExit(f"Could not locate plugin root (no schemas/ dir above {here})")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("output_dir")
    ap.add_argument("--plugin-root", default=None)
    ap.add_argument("--strict", action="store_true",
                    help="require every optional file too")
    ap.add_argument("--skip", action="append", default=[],
                    help="skip a specific filename (repeatable)")
    args = ap.parse_args(argv[1:])

    output_dir = Path(args.output_dir).resolve()
    if not output_dir.is_dir():
        print(f"output-dir not found: {output_dir}", file=sys.stderr)
        return 2

    plugin_root = resolve_plugin_root(args.plugin_root)
    schemas_dir = plugin_root / "schemas"

    failures: list[str] = []
    missing_required: list[str] = []
    validated: list[str] = []
    skipped_present: list[str] = []

    for fname, schema_name, required in ARTIFACTS:
        if fname in args.skip:
            skipped_present.append(fname)
            continue
        artefact_path = output_dir / fname
        if not artefact_path.exists():
            if required or args.strict:
                missing_required.append(fname)
            continue

        try:
            data = json.loads(artefact_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            failures.append(f"{fname}: invalid JSON - {exc}")
            continue

        schema_path = schemas_dir / schema_name
        try:
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            failures.append(f"{fname}: cannot load schema {schema_name} - {exc}")
            continue

        errs = validate(data, schema)
        if errs:
            failures.append(f"{fname}: " + "; ".join(errs[:5]) +
                            (f" (+{len(errs) - 5} more)" if len(errs) > 5 else ""))
        else:
            validated.append(fname)

    print(f"validate-outputs: validated={len(validated)} "
          f"failures={len(failures)} missing_required={len(missing_required)} "
          f"skipped={len(skipped_present)}")
    for fname in validated:
        print(f"  OK    {fname}")
    for fname in missing_required:
        print(f"  MISS  {fname} (required)")
    for msg in failures:
        print(f"  FAIL  {msg}")

    return 0 if not failures and not missing_required else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
