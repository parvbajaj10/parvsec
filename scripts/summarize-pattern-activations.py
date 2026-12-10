#!/usr/bin/env python3
"""Aggregate reviewer pattern activation records into one summary file.

Usage:
    summarize-pattern-activations.py <output-dir> [expected-reviewer ...]

Reads JSON records from:
    <output-dir>/pattern-activations/*.json

Writes:
    <output-dir>/pattern-activation-summary.json

Exit codes:
    0 - summary written; all expected reviewer records present and valid
    1 - summary written; one or more reviewer records missing or invalid
    2 - fatal usage or filesystem error
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def normalise_skill(item: object, require_error: bool = False) -> tuple[dict | None, str | None]:
    if not isinstance(item, dict):
        return None, "pattern record is not an object"

    name = str(item.get("name", "")).strip()
    path = str(item.get("path", "")).strip()
    trigger_reason = str(item.get("trigger_reason", "")).strip()
    error = str(item.get("error", "")).strip()

    if not name:
        return None, "pattern record missing name"
    if not path:
        return None, f"{name}: pattern record missing path"
    if not trigger_reason:
        return None, f"{name}: pattern record missing trigger_reason"
    if require_error and not error:
        return None, f"{name}: missing_patterns record missing error"

    out = {
        "name": name,
        "path": path,
        "trigger_reason": trigger_reason,
    }
    provenance = str(item.get("provenance", "")).strip()
    if provenance:
        out["provenance"] = provenance
    if error:
        out["error"] = error
    return out, None


def load_record(path: Path) -> tuple[dict | None, str | None]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"{path.name}: could not parse JSON: {exc}"

    if not isinstance(raw, dict):
        return None, f"{path.name}: root object must be a JSON object"

    reviewer = str(raw.get("reviewer", "")).strip()
    if not reviewer:
        return None, f"{path.name}: missing reviewer"

    # Canonical keys are loaded_patterns / missing_patterns. The older
    # legacy loaded_skills / missing_skills names are still accepted so a record
    # written by an out-of-date reviewer prompt does not fail the run.
    loaded = raw.get("loaded_patterns", raw.get("loaded_skills"))
    missing = raw.get("missing_patterns",
                      raw.get("missing_or_unreadable", raw.get("missing_skills")))
    if loaded is None:
        loaded = []
    if missing is None:
        missing = []
    if not isinstance(loaded, list):
        return None, f"{path.name}: loaded_patterns must be a list"
    if not isinstance(missing, list):
        return None, f"{path.name}: missing_patterns must be a list"

    loaded_out = []
    missing_out = []
    for item in loaded:
        normalised, error = normalise_skill(item, require_error=False)
        if error:
            return None, f"{path.name}: {error}"
        loaded_out.append(normalised)

    for item in missing:
        normalised, error = normalise_skill(item, require_error=True)
        if error:
            return None, f"{path.name}: {error}"
        missing_out.append(normalised)

    return {
        "reviewer": reviewer,
        "source_file": path.name,
        "loaded_patterns": loaded_out,
        "missing_patterns": missing_out,
    }, None


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2

    output_dir = Path(argv[1]).resolve()
    expected_reviewers = argv[2:]
    if not output_dir.is_dir():
        print(f"output-dir not found: {output_dir}", file=sys.stderr)
        return 2

    activation_dir = output_dir / "pattern-activations"
    activation_dir.mkdir(parents=True, exist_ok=True)

    valid_records: list[dict] = []
    invalid_records: list[dict] = []
    seen_reviewers: set[str] = set()

    for path in sorted(activation_dir.glob("*.json")):
        record, error = load_record(path)
        if error:
            invalid_records.append({
                "reviewer": path.stem,
                "source_file": path.name,
                "error": error,
            })
            continue

        seen_reviewers.add(record["reviewer"])
        valid_records.append(record)

    loaded_patterns = sorted(
        [
            {"reviewer": record["reviewer"], **skill}
            for record in valid_records
            for skill in record["loaded_patterns"]
        ],
        key=lambda item: (item["reviewer"], item["name"], item["path"]),
    )
    failed_patterns = sorted(
        [
            {"reviewer": record["reviewer"], **skill}
            for record in valid_records
            for skill in record["missing_patterns"]
        ],
        key=lambda item: (item["reviewer"], item["name"], item["path"]),
    )
    missing_reviewers = sorted(set(expected_reviewers) - seen_reviewers)

    summary = {
        "produced_at": datetime.now(timezone.utc).isoformat(),
        "output_dir": str(output_dir),
        "activation_dir": str(activation_dir),
        "expected_reviewers": expected_reviewers,
        "reviewers_with_records": sorted(seen_reviewers),
        "missing_reviewers": missing_reviewers,
        "invalid_records": invalid_records,
        "loaded_patterns": loaded_patterns,
        "failed_patterns": failed_patterns,
    }

    (output_dir / "pattern-activation-summary.json").write_text(
        json.dumps(summary, indent=2) + "\n",
        encoding="utf-8",
    )

    print(
        "pattern-activation-summary: "
        f"records={len(valid_records)} loaded={len(loaded_patterns)} "
        f"failed={len(failed_patterns)} missing_reviewers={len(missing_reviewers)} "
        f"invalid_records={len(invalid_records)}"
    )
    return 1 if missing_reviewers or invalid_records else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
