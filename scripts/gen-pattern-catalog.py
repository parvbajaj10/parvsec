#!/usr/bin/env python3
"""gen-pattern-catalog.py - regenerate the pattern catalog in data/patterns/README.md.

The catalog is DERIVED from the patterns on disk, so it can never drift from the
corpus the way a hand-maintained list does. Adding a pattern stays "drop a file
in a directory"; running this (or CI's `--check`) keeps the README honest.

It rewrites everything between the BEGIN/END GENERATED CATALOG markers and the
trailing "N shipped patterns across M lanes" line. Nothing else is touched.

Usage:
    gen-pattern-catalog.py [--plugin-root PATH]         # rewrite the README
    gen-pattern-catalog.py [--plugin-root PATH] --check # exit 1 if stale (CI)
Exit: 0 ok / written, 1 stale (with --check), 2 usage error.
"""
from __future__ import annotations
import argparse
import re
import sys
from pathlib import Path

BEGIN = "<!-- BEGIN GENERATED CATALOG -->"
END = "<!-- END GENERATED CATALOG -->"
FM = re.compile(r"\A---\n(.*?)\n---", re.S)


def frontmatter(text: str) -> dict[str, str]:
    m = FM.match(text)
    out: dict[str, str] = {}
    if m:
        for line in m.group(1).splitlines():
            km = re.match(r"^([a-z_]+):\s*(.*)$", line)
            if km:
                out[km.group(1)] = km.group(2).strip()
    return out


def description_of(text: str) -> str:
    """Extract the description, joining a folded (`>-`) block into one line."""
    m = FM.match(text)
    block = m.group(1) if m else ""
    folded = re.search(r"^description:\s*>-?\n((?:[ \t]+.*\n?)+)", block, re.M)
    if folded:
        return re.sub(r"\s+", " ",
                      " ".join(l.strip() for l in folded.group(1).splitlines())).strip()
    inline = re.search(r"^description:\s*(.+)$", block, re.M)
    return inline.group(1).strip().strip("\"'") if inline else ""


def render(patterns_dir: Path) -> tuple[str, int, int]:
    lanes: dict[str, list[tuple[str, str, str]]] = {}
    for d in sorted(p for p in patterns_dir.iterdir() if p.is_dir()):
        f = d / "SKILL.md"
        if not f.exists():
            continue
        fm = frontmatter(f.read_text(encoding="utf-8"))
        if fm.get("status", "").strip("\"'") != "active":
            continue
        lane = fm.get("reviewer_lane", "?").strip("\"'")
        desc = description_of(f.read_text(encoding="utf-8"))
        # the first sentence is plenty for a catalog line
        first = desc.split(". ")[0].rstrip(".") + "." if desc else ""
        cwe = fm.get("cwe", "").strip()
        lanes.setdefault(lane, []).append((d.name, first, cwe))
        for extra in re.findall(r"[\'\"]([a-z][a-z0-9-]+)[\'\"]", fm.get("also_lanes", "")):
            lanes.setdefault(extra, []).append((d.name, first, cwe))

    lines = [BEGIN, ""]
    for lane in sorted(lanes):
        lines.append(f"### `{lane}`")
        lines.append("")
        for name, desc, cwe in lanes[lane]:
            lines.append(f"- **`{name}`** - {desc}")
            if cwe:
                lines.append(f"  <br>CWE: {cwe}")
        lines.append("")
    lines.append(END)
    n = len({name for v in lanes.values() for (name, _d, _c) in v})  # distinct patterns (a pattern may appear under several lanes via also_lanes)
    return "\n".join(lines), n, len(lanes)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--plugin-root", default=None)
    ap.add_argument("--check", action="store_true",
                    help="exit 1 if the README catalog is out of date")
    a = ap.parse_args(argv[1:])
    root = Path(a.plugin_root).resolve() if a.plugin_root else \
        Path(__file__).resolve().parent.parent
    readme = root / "data" / "patterns" / "README.md"
    patterns_dir = root / "data" / "patterns"
    if not readme.exists() or not patterns_dir.is_dir():
        print(f"expected data/patterns/README.md under {root}", file=sys.stderr)
        return 2

    catalog, n, lanes = render(patterns_dir)
    old = readme.read_text(encoding="utf-8")
    if BEGIN not in old or END not in old:
        print("README.md is missing the BEGIN/END GENERATED CATALOG markers",
              file=sys.stderr)
        return 2

    new = re.sub(re.escape(BEGIN) + r".*?" + re.escape(END), catalog, old, flags=re.S)
    new = re.sub(r"\n\d+ shipped patterns across \d+ lanes\.\n",
                 f"\n{n} shipped patterns across {lanes} lanes.\n", new)

    if a.check:
        if new != old:
            print(f"pattern catalog is STALE - run gen-pattern-catalog.py "
                  f"(expected {n} patterns / {lanes} lanes)", file=sys.stderr)
            return 1
        print(f"pattern catalog current: {n} patterns across {lanes} lanes")
        return 0

    readme.write_text(new, encoding="utf-8")
    print(f"wrote catalog: {n} patterns across {lanes} lanes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
