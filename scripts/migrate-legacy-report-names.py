#!/usr/bin/env python3
"""migrate-legacy-report-names.py - rename REPORT*.md to the canonical form.

Handles the backend/security-review-style pre-rename artefacts where the
primary report was called REPORT.md and versioned iterations used REPORT-vN.md
instead of the canonical final-report.md / final-report-vN.md.

Strategy:
  1. If final-report.md already exists, do nothing to it.
  2. Otherwise:
     - Prefer REPORT.md if present → rename to final-report.md
     - Otherwise prefer the highest REPORT-vN.md → rename to final-report.md
  3. Rename every remaining REPORT-vN.md to final-report-vN.md.

Usage:
    migrate-legacy-report-names.py <output-dir> [--dry-run]

Exit codes:
    0 - migration complete (or no-op)
    1 - unresolvable conflict (e.g. both final-report.md and REPORT.md exist with
        different content - user decision required)
    2 - argument error
"""
from __future__ import annotations

import re
import sys
from pathlib import Path


VERSIONED_RE = re.compile(r"^REPORT-v(\d+)\.md$")


def main(argv: list[str]) -> int:
    if len(argv) < 2 or len(argv) > 3:
        print(__doc__, file=sys.stderr)
        return 2
    dry_run = "--dry-run" in argv[2:]
    output_dir = Path(argv[1]).resolve()
    if not output_dir.is_dir():
        print(f"output-dir not found: {output_dir}", file=sys.stderr)
        return 2

    actions: list[tuple[str, Path, Path]] = []

    final_report = output_dir / "final-report.md"
    report_md = output_dir / "REPORT.md"
    versioned = sorted(
        ((int(VERSIONED_RE.match(p.name).group(1)), p)  # type: ignore[union-attr]
         for p in output_dir.iterdir()
         if VERSIONED_RE.match(p.name)),
        reverse=True,
    )

    if not final_report.exists():
        if report_md.exists():
            actions.append(("rename", report_md, final_report))
        elif versioned:
            _, highest = versioned[0]
            actions.append(("rename", highest, final_report))
            versioned = versioned[1:]

    for _n, vpath in versioned:
        new = output_dir / f"final-report-v{VERSIONED_RE.match(vpath.name).group(1)}.md"  # type: ignore[union-attr]
        if vpath != new:
            actions.append(("rename", vpath, new))

    if not actions:
        print("migrate-legacy-report-names: nothing to do")
        return 0

    for kind, src, dst in actions:
        if dst.exists() and dst.resolve() != src.resolve():
            print(f"CONFLICT: {dst.name} already exists; refusing to overwrite {src.name}",
                  file=sys.stderr)
            return 1
        print(f"{kind}: {src.name} → {dst.name}")
        if not dry_run:
            src.rename(dst)

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
