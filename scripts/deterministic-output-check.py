#!/usr/bin/env python3
"""deterministic-output-check.py - verify that two scan runs on the same commit
produce identical findings.json content (timestamps excluded).

Compares two `findings.json` files. Normalises both by stripping known
timestamp-like fields, then compares for byte-equality.

Usage:
    deterministic-output-check.py <run1.findings.json> <run2.findings.json>

Exit codes:
    0 - identical (determinism holds)
    1 - divergence detected (shows diff summary)
    2 - file-loading or parse error
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


TIMESTAMP_KEYS = {
    "scan_date", "analyzed_at", "judged_at", "produced_at",
    "verified_at", "generated_at", "report_date",
}


def normalise(obj):
    """Recursively drop timestamp keys from JSON-like structures."""
    if isinstance(obj, dict):
        return {
            k: normalise(v)
            for k, v in obj.items()
            if k not in TIMESTAMP_KEYS
        }
    if isinstance(obj, list):
        return [normalise(x) for x in obj]
    return obj


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2

    try:
        a = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        b = json.loads(Path(argv[2]).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"load error: {exc}", file=sys.stderr)
        return 2

    na = json.dumps(normalise(a), sort_keys=True)
    nb = json.dumps(normalise(b), sort_keys=True)

    if na == nb:
        print("deterministic: findings.json identical (timestamps excluded)")
        return 0

    # Show a minimal diff clue: differing top-level keys and count of findings.
    def summary(tag: str, payload: dict) -> str:
        fs = payload.get("findings", [])
        return f"{tag}: findings={len(fs)} keys={sorted(payload.keys())}"

    print("DIVERGENCE DETECTED")
    print(summary("run-a", a))
    print(summary("run-b", b))

    # Show first differing finding_id pair
    try:
        ids_a = [f.get("finding_id") for f in a.get("findings", [])]
        ids_b = [f.get("finding_id") for f in b.get("findings", [])]
        only_a = set(ids_a) - set(ids_b)
        only_b = set(ids_b) - set(ids_a)
        if only_a:
            print(f"only in run-a: {sorted(only_a)[:5]}")
        if only_b:
            print(f"only in run-b: {sorted(only_b)[:5]}")
    except Exception:
        pass

    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
