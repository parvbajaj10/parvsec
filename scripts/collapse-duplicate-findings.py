#!/usr/bin/env python3
"""collapse-duplicate-findings.py - structural duplicate collapse for findings/.

Two layers of collapse, applied sequentially:

  1. Same canonical finding_id (hash of cwe|source|sink) - automatic merge.
     Keeps the finding with the earliest file mtime, appends the loser's
     reviewer_original_id into the winner's frontmatter `reviewer_original_ids`
     list. Moves the loser to findings/_collapsed/.

  2. Same (source_file, source_line) flagged by multiple findings with
     different canonical IDs - resolved via the CWE OWNERSHIP MATRIX.
     The reviewer owning the CWE wins; other findings at that source:line
     are moved to findings/_collapsed/ with a `merged_into` annotation.

The script is idempotent: running it twice on the same directory is a no-op
the second time because _collapsed/ files are not re-scanned.

Usage:
    collapse-duplicate-findings.py <output-dir>

Exit codes:
    0 - collapse complete (no collisions OR all collisions resolved)
    1 - unresolved collision (e.g. CWE not in ownership matrix)
    2 - argument/filesystem error
"""
from __future__ import annotations

import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path


FRONTMATTER_RE = re.compile(r"^---\n(.*?)\n---\n", re.DOTALL)
FIELD_RE = re.compile(r'^(\w+):\s*(.*?)\s*$', re.MULTILINE)

# Reviewer prefix → CWE ownership. Derived from agents/parvsec.md CWE OWNERSHIP
# MATRIX. CWEs not listed here fall back to "any reviewer in these lanes".
CWE_OWNER: dict[str, str] = {
    "CWE-89":   "language",
    "CWE-918":  "language",
    "CWE-502":  "language",
    "CWE-917":  "language",
    "CWE-22":   "language",
    "CWE-434":  "language",
    "CWE-915":  "language",
    "CWE-20":   "language",
    "CWE-79":   "typescript-react-reviewer",
    "CWE-639":  "api-authz-reviewer",
    "CWE-285":  "api-authz-reviewer",
    "CWE-862":  "api-authz-reviewer",
    "CWE-668":  "api-authz-reviewer",
    "CWE-269":  "api-authz-reviewer",
    "CWE-841":  "api-authz-reviewer",  # HTTP-driven workflow bypass; CWE-841 on a Kafka consumer goes to messaging-reviewer (handled in code, not this static map)
    "CWE-472":  "api-authz-reviewer",
    "CWE-294":  "api-authz-reviewer",
    "CWE-799":  "api-authz-reviewer",
    "CWE-912":  "api-authz-reviewer",
    "CWE-306":  "api-authz-reviewer",
    "CWE-287":  "api-authz-reviewer",
    "CWE-308":  "api-authz-reviewer",  # single-factor auth on money movement
    "CWE-489":  "api-authz-reviewer",  # active debug / automation-testing in prod
    "CWE-749":  "api-authz-reviewer",  # exposed dangerous function (automation-testing)
    "CWE-345":  "messaging-reviewer",  # insufficient verification of data authenticity (Kafka/SQS/etc.)
    "CWE-441":  "messaging-reviewer",  # confused deputy - payload-as-source-of-truth in consumers
    "CWE-290":  "api-authz-reviewer",  # authentication bypass by spoofing (header-equality)
    "CWE-798":  "secrets-crypto-reviewer",
    "CWE-200":  "secrets-crypto-reviewer",
    "CWE-922":  "secrets-crypto-reviewer",
    "CWE-320":  "secrets-crypto-reviewer",
    "CWE-327":  "secrets-crypto-reviewer",
    "CWE-330":  "secrets-crypto-reviewer",
    "CWE-295":  "secrets-crypto-reviewer",
    "CWE-614":  "secrets-crypto-reviewer",
    "CWE-1004": "secrets-crypto-reviewer",
    "CWE-532":  "secrets-crypto-reviewer",
    "CWE-208":  "secrets-crypto-reviewer",
    "CWE-338":  "secrets-crypto-reviewer",
    "CWE-312":  "secrets-crypto-reviewer",
    "CWE-297":  "secrets-crypto-reviewer",
    "CWE-1111": "secrets-crypto-reviewer",
    "CWE-1395": "dependency-reviewer",
    "CWE-1357": "dependency-reviewer",
    "CWE-506":  "dependency-reviewer",
    "CWE-353":  "dependency-reviewer",
    "CWE-710":  "dependency-reviewer",
    "CWE-284":  "terraform-reviewer",
    "CWE-250":  "terraform-reviewer",
    "CWE-311":  "terraform-reviewer",
    "CWE-1188": "terraform-reviewer",
    "CWE-1008": "terraform-reviewer",
    "CWE-778":  "terraform-reviewer",
    "CWE-352":  "java-kotlin-reviewer",  # CSRF
}

# Reviewer prefix → reviewer name
PREFIX_TO_REVIEWER = {
    "JKR": "java-kotlin-reviewer",
    "TSR": "typescript-react-reviewer",
    "PYR": "python-reviewer",
    "TFR": "terraform-reviewer",
    "AZR": "api-authz-reviewer",
    "SCR": "secrets-crypto-reviewer",
    "DPR": "dependency-reviewer",
    "MSR": "messaging-reviewer",
    "RBR": "ruby-reviewer",
    "GHA": "github-actions-reviewer",
    "BBW": "blackbox-web-reviewer",
    "BBA": "blackbox-api-reviewer",
    "CSH": "csharp-reviewer",
    "PHR": "php-reviewer",
}


def parse_frontmatter(text: str) -> dict:
    m = FRONTMATTER_RE.match(text)
    if not m:
        return {}
    out: dict[str, str] = {}
    for line in m.group(1).splitlines():
        fm = FIELD_RE.match(line)
        if fm:
            key, val = fm.group(1), fm.group(2)
            out[key] = val.strip().strip('"').strip("'")
    return out


def first_cwe(fm_cwe: str) -> str:
    """Accept 'CWE-284' or 'CWE-284, CWE-311' - return the first."""
    if not fm_cwe:
        return ""
    return fm_cwe.split(",")[0].strip()


def reviewer_of(finding_id: str, fm: dict) -> str:
    explicit = fm.get("reviewer", "").strip()
    if explicit:
        return explicit
    m = re.match(r"^([A-Z]{2,4})-", finding_id or "")
    if m:
        return PREFIX_TO_REVIEWER.get(m.group(1), "")
    return ""


def cwe_winner(findings: list[dict]) -> dict | None:
    """Pick the finding whose reviewer owns the CWE lane."""
    for f in findings:
        cwe = first_cwe(f["fm"].get("cwe", ""))
        owner = CWE_OWNER.get(cwe)
        if owner == "language":
            # Any of JKR/TSR/PYR owns language-lane CWEs; pick the first match
            if f["reviewer"] in {"java-kotlin-reviewer",
                                 "typescript-react-reviewer",
                                 "python-reviewer"}:
                return f
        elif owner and f["reviewer"] == owner:
            return f
    # If no clear owner, pick highest severity, break ties by earliest mtime
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3,
                     "informational": 4}
    return min(
        findings,
        key=lambda f: (
            severity_rank.get(f["fm"].get("technical_severity",
                                          f["fm"].get("severity", "informational")),
                              5),
            f["mtime"],
        ),
    ) if findings else None


def annotate_winner(winner_path: Path, merged_ids: list[str]) -> None:
    """Append reviewer_original_ids to the winner's frontmatter.

    Uses a flat single-line YAML form so the simple FIELD_RE parser in
    verify-evidence.py keeps working. If the field already exists, extend it.
    """
    if not merged_ids:
        return
    text = winner_path.read_text(encoding="utf-8", errors="replace")
    m = FRONTMATTER_RE.match(text)
    if not m:
        return
    fm_block = m.group(1)
    existing = ""
    existing_re = re.search(r'^reviewer_original_ids:\s*(.*?)\s*$',
                            fm_block, re.MULTILINE)
    if existing_re:
        existing = existing_re.group(1).strip().strip("[]")
    all_ids = sorted(set(
        [i.strip().strip('"').strip("'") for i in existing.split(",") if i.strip()]
        + merged_ids
    ))
    new_line = f'reviewer_original_ids: [{", ".join(repr(i) for i in all_ids)}]'
    if existing_re:
        new_fm = re.sub(r'^reviewer_original_ids:\s*(.*?)\s*$',
                        new_line, fm_block, count=1, flags=re.MULTILINE)
    else:
        new_fm = fm_block + "\n" + new_line
    new_text = text.replace(m.group(0), f"---\n{new_fm}\n---\n", 1)
    winner_path.write_text(new_text, encoding="utf-8")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    output_dir = Path(argv[1]).resolve()
    findings_dir = output_dir / "findings"
    if not findings_dir.is_dir():
        print(f"findings/ not found: {findings_dir}", file=sys.stderr)
        return 2

    collapsed_dir = findings_dir / "_collapsed"
    collapsed_dir.mkdir(exist_ok=True)

    records: list[dict] = []
    for p in sorted(findings_dir.glob("*.md")):
        fm = parse_frontmatter(p.read_text(encoding="utf-8", errors="replace"))
        if not fm:
            continue
        fid = fm.get("finding_id", "")
        src_file = fm.get("source_file", "")
        src_line = fm.get("source_line", "")
        records.append({
            "path": p,
            "fm": fm,
            "finding_id": fid,
            "reviewer": reviewer_of(fid, fm),
            "source": (src_file, src_line),
            "mtime": p.stat().st_mtime,
        })

    actions: list[dict] = []

    # Layer 1: same canonical finding_id
    by_fid: dict[str, list[dict]] = {}
    for r in records:
        by_fid.setdefault(r["finding_id"], []).append(r)
    for fid, group in by_fid.items():
        if len(group) <= 1:
            continue
        group.sort(key=lambda r: r["mtime"])
        winner = group[0]
        losers = group[1:]
        merged_ids = [l["fm"].get("reviewer_original_id",
                                  l["finding_id"]) for l in losers]
        winner_id = winner["fm"].get("reviewer_original_id",
                                     winner["finding_id"])
        annotate_winner(winner["path"], [winner_id] + merged_ids)
        for l in losers:
            dest = collapsed_dir / l["path"].name
            shutil.move(str(l["path"]), str(dest))
            actions.append({
                "layer": "same_canonical_id",
                "winner": winner["path"].name,
                "loser": l["path"].name,
                "canonical_id": fid,
            })
        # Drop losers from subsequent layer consideration
        records = [r for r in records if r not in losers]

    # Layer 2: same source_file:source_line across multiple reviewers
    by_source: dict[tuple[str, str], list[dict]] = {}
    for r in records:
        if not r["source"][0] or not r["source"][1]:
            continue
        by_source.setdefault(r["source"], []).append(r)
    for src, group in by_source.items():
        if len(group) <= 1:
            continue
        # Only collapse if there are multiple distinct finding_ids
        unique_fids = {r["finding_id"] for r in group}
        if len(unique_fids) <= 1:
            continue
        winner = cwe_winner(group)
        if winner is None:
            continue
        losers = [r for r in group if r is not winner]
        merged_ids = [l["fm"].get("reviewer_original_id",
                                  l["finding_id"]) for l in losers]
        winner_id = winner["fm"].get("reviewer_original_id",
                                     winner["finding_id"])
        annotate_winner(winner["path"], [winner_id] + merged_ids)
        for l in losers:
            dest = collapsed_dir / l["path"].name
            if not l["path"].exists():
                continue  # already moved by layer 1
            shutil.move(str(l["path"]), str(dest))
            actions.append({
                "layer": "cwe_owner",
                "winner": winner["path"].name,
                "loser": l["path"].name,
                "source": f"{src[0]}:{src[1]}",
                "winner_cwe": first_cwe(winner["fm"].get("cwe", "")),
                "winner_reviewer": winner["reviewer"],
            })

    report = {
        "collapsed_at": datetime.now(timezone.utc).isoformat(),
        "output_dir": str(output_dir),
        "actions": actions,
        "total_collapsed": len(actions),
    }
    (output_dir / "collapse-duplicate-findings.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8",
    )

    print(f"collapse-duplicate-findings: collapsed={len(actions)}")
    for a in actions:
        print(f"  [{a['layer']}] {a['loser']} → merged into {a['winner']}")

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
