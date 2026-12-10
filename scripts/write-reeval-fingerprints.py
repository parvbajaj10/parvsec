#!/usr/bin/env python3
"""write-reeval-fingerprints.py - backfill re-evaluate short-circuit fingerprints.

Computes three hashes and writes them into INTAKE.md's frontmatter (replacing
any 'pending' values) and into intake.json. Called at end of Phase 7 so
subsequent /parvsec:re-evaluate runs can no-op when nothing upstream changed.

Fingerprints:
  history_cache_hash       - sha256 of ${PARVSEC_HISTORY_CACHE_DIR}/all-findings.json
                          (or 'missing' if file absent)
  accepted_risk_hash    - sha256 of data/accepted-risk-patterns.md
  threat_context_hash   - sha256 of the sorted concatenation of every file
                          under <output-dir>/threat-context/ (or 'missing')

Usage:
    write-reeval-fingerprints.py <output-dir> <plugin-root>
                                 [--history-cache-dir <path>]

Exit codes:
    0 - fingerprints written
    2 - argument/filesystem error
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path


def file_sha(path: Path) -> str:
    if not path.exists() or not path.is_file():
        return "missing"
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def dir_sha(path: Path) -> str:
    if not path.exists() or not path.is_dir():
        return "missing"
    files = sorted(p for p in path.rglob("*") if p.is_file())
    if not files:
        return "empty"
    h = hashlib.sha256()
    for f in files:
        h.update(f.relative_to(path).as_posix().encode("utf-8"))
        h.update(b"\0")
        with f.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        h.update(b"\0")
    return h.hexdigest()


def update_intake_md(intake_path: Path, hist_h: str, ar_h: str,
                     tc_h: str) -> None:
    text = intake_path.read_text(encoding="utf-8", errors="replace")
    fm_match = re.match(r"^---\n(.*?)\n---\n", text, re.DOTALL)
    if not fm_match:
        return
    fm = fm_match.group(1)

    def upsert(block: str, key: str, value: str) -> str:
        pat = re.compile(rf'^{re.escape(key)}:\s*.*$', re.MULTILINE)
        if pat.search(block):
            return pat.sub(f"{key}: {value}", block, count=1)
        return block.rstrip() + f"\n{key}: {value}"

    fm = upsert(fm, "history_cache_hash", hist_h)
    fm = upsert(fm, "accepted_risk_hash", ar_h)
    fm = upsert(fm, "threat_context_hash", tc_h)
    new_text = text.replace(fm_match.group(0), f"---\n{fm}\n---\n", 1)
    intake_path.write_text(new_text, encoding="utf-8")


def update_intake_json(intake_json: Path, hist_h: str, ar_h: str,
                       tc_h: str) -> None:
    if not intake_json.exists():
        return
    try:
        data = json.loads(intake_json.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return
    data["history_cache_hash"] = hist_h
    data["accepted_risk_hash"] = ar_h
    data["threat_context_hash"] = tc_h
    intake_json.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("output_dir")
    ap.add_argument("plugin_root")
    ap.add_argument("--history-cache-dir", default=None)
    args = ap.parse_args(argv[1:])

    output_dir = Path(args.output_dir).resolve()
    plugin_root = Path(args.plugin_root).resolve()
    if not output_dir.is_dir():
        print(f"output-dir not found: {output_dir}", file=sys.stderr)
        return 2
    if not plugin_root.is_dir():
        print(f"plugin-root not found: {plugin_root}", file=sys.stderr)
        return 2

    history_cache_dir = args.history_cache_dir or os.environ.get("PARVSEC_HISTORY_CACHE_DIR")
    if not history_cache_dir:
        cpd = os.environ.get("CLAUDE_PLUGIN_DATA")
        if cpd:
            history_cache_dir = str(Path(cpd) / "history-cache")
        else:
            history_cache_dir = str(Path.home() / ".cache" / "parvsec" / "history-cache")

    hist_h = file_sha(Path(history_cache_dir) / "all-findings.json")
    ar_h = file_sha(plugin_root / "data" / "accepted-risk-patterns.md")
    tc_h = dir_sha(output_dir / "threat-context")

    intake_md = output_dir / "INTAKE.md"
    intake_json = output_dir / "intake.json"

    if intake_md.exists():
        update_intake_md(intake_md, hist_h, ar_h, tc_h)
    update_intake_json(intake_json, hist_h, ar_h, tc_h)

    print(json.dumps({
        "history_cache_hash": hist_h,
        "accepted_risk_hash": ar_h,
        "threat_context_hash": tc_h,
        "history_cache_dir": history_cache_dir,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
