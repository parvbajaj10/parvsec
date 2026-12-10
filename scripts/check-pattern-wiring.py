#!/usr/bin/env python3
"""check-pattern-wiring.py - enforce the pattern discovery contract.

parvsec reviewers discover patterns by LANE, not from a hardcoded list. This
gate validates that invariant from both directions:

  1. Every pattern under data/patterns/ declares a complete, valid frontmatter
     contract, and its `reviewer_lane` names a real agent.
  2. No reviewer prompt has reintroduced a hardcoded `<name>/SKILL.md`
     reference. That regression is what this gate exists to prevent - it is how
     the corpus became unswappable in the first place.

Exit codes: 0 = contract holds, 1 = violation, 2 = usage/parse error.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REQUIRED = ("name", "reviewer_lane", "status", "cwe",
            "applicable_languages", "applicable_frameworks", "provenance")
VALID_STATUS = {"active", "draft", "retired"}
VALID_PROVENANCE = {"generic", "pack"}

# A hardcoded pattern reference in a reviewer prompt: "- `some-name/SKILL.md`"
HARDCODED_RE = re.compile(r'^\s*-\s+`([a-z][a-z0-9-]+)/SKILL\.md`', re.M)
FM_RE = re.compile(r'\A---\n(.*?)\n---', re.S)


def parse_frontmatter(text: str) -> dict[str, str] | None:
    m = FM_RE.match(text)
    if not m:
        return None
    out: dict[str, str] = {}
    for line in m.group(1).splitlines():
        km = re.match(r'^([a-z_]+):\s*(.*)$', line)
        if km:
            out[km.group(1)] = km.group(2).strip()
    return out


def _lane_list(raw: str) -> list[str]:
    """Lane names from an also_lanes value like ["a-reviewer","b-reviewer"]."""
    return re.findall(r"[\'\"]([a-z][a-z0-9-]+)[\'\"]", raw or "")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--plugin-root", default=None)
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv[1:])

    root = Path(args.plugin_root).resolve() if args.plugin_root else \
        Path(__file__).resolve().parent.parent
    agents_dir = root / "agents"
    patterns_dir = root / "data" / "patterns"
    skills_dir = root / "skills"

    if not agents_dir.is_dir() or not patterns_dir.is_dir():
        print(f"expected agents/ and data/patterns/ under {root}", file=sys.stderr)
        return 2

    known_agents = {p.stem for p in agents_dir.glob("*.md")}
    issues: list[str] = []
    lanes_seen: dict[str, int] = {}
    n = 0

    # --- 1. pattern frontmatter contract ---
    for d in sorted(p for p in patterns_dir.iterdir() if p.is_dir()):
        f = d / "SKILL.md"
        if not f.exists():
            issues.append(f"{d.name}: no SKILL.md")
            continue
        n += 1
        fm = parse_frontmatter(f.read_text(encoding="utf-8"))
        if fm is None:
            issues.append(f"{d.name}: no YAML frontmatter")
            continue

        for key in REQUIRED:
            if key not in fm or not fm[key]:
                issues.append(f"{d.name}: missing required frontmatter `{key}`")

        name = fm.get("name", "").strip('"\'')
        if name and name != d.name:
            issues.append(f"{d.name}: name `{name}` != directory name")

        status = fm.get("status", "").strip('"\'')
        if status and status not in VALID_STATUS:
            issues.append(f"{d.name}: status `{status}` not in {sorted(VALID_STATUS)}")

        prov = fm.get("provenance", "").strip('"\'')
        if prov and prov not in VALID_PROVENANCE:
            issues.append(f"{d.name}: provenance `{prov}` not in {sorted(VALID_PROVENANCE)}")

        lane = fm.get("reviewer_lane", "").strip('"\'')
        if lane:
            if lane not in known_agents:
                issues.append(f"{d.name}: reviewer_lane `{lane}` is not an agent in agents/")
            if lane.endswith("-fast"):
                issues.append(f"{d.name}: reviewer_lane `{lane}` targets a -fast variant; "
                              "fast variants resolve their parent lane")
            if status == "active":
                lanes_seen[lane] = lanes_seen.get(lane, 0) + 1
        for extra in _lane_list(fm.get("also_lanes", "")):
            if extra not in known_agents:
                issues.append(f"{d.name}: also_lanes `{extra}` is not an agent in agents/")
            elif extra.endswith("-fast"):
                issues.append(f"{d.name}: also_lanes `{extra}` targets a -fast variant")
            elif status == "active":
                lanes_seen[extra] = lanes_seen.get(extra, 0) + 1

    # --- 2. no hardcoded pattern names in reviewer prompts (regression guard) ---
    for f in sorted(agents_dir.glob("*.md")):
        hits = HARDCODED_RE.findall(f.read_text(encoding="utf-8"))
        # Only flag names that actually correspond to a pattern directory or look
        # like one; a bulleted `foo/SKILL.md` in a reviewer prompt is the exact
        # anti-pattern regardless of whether the file currently exists.
        for h in sorted(set(hits)):
            issues.append(f"agents/{f.name}: hardcoded pattern reference `{h}/SKILL.md` "
                          "- reviewers must discover by reviewer_lane instead")

    # --- 3. no pattern left behind in the old location ---
    if skills_dir.is_dir():
        for d in skills_dir.iterdir():
            if d.is_dir() and (d / "SKILL.md").exists():
                fm = parse_frontmatter((d / "SKILL.md").read_text(encoding="utf-8")) or {}
                if "reviewer_lane" in fm:
                    issues.append(f"skills/{d.name}: pattern lives under skills/ "
                                  "- move it to data/patterns/")

    # --- 4. orphan versioned files ---
    for f in patterns_dir.rglob("SKILL-v*.md"):
        issues.append(f"{f.relative_to(root)}: orphan versioned pattern file")

    if not args.quiet:
        print(f"check-pattern-wiring: patterns={n} lanes={len(lanes_seen)} issues={len(issues)}")
        for lane in sorted(lanes_seen):
            print(f"  lane {lane}: {lanes_seen[lane]} active")

    if issues:
        print("\nVIOLATIONS:", file=sys.stderr)
        for i in issues:
            print(f"  {i}", file=sys.stderr)
        return 1

    if not args.quiet:
        print("contract OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
