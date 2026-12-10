#!/usr/bin/env python3
"""bench-score.py -- accuracy benchmark for parvsec against known-vulnerable apps.

Compares parvsec scan results against ground-truth vulnerability manifests to
compute TPR, FPR, per-CWE breakdown, and per-reviewer breakdown. Designed for
CI gating: `compare` exits non-zero on regressions.

Subcommands:
  score    --manifest M.json --scan-dir DIR [--out RESULT.json]
  compare  --baseline A.json --current B.json [--threshold 0.05]
  trend    --history HISTORY.jsonl

Exit codes: 0 ok, 1 regression/error, 2 usage.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


# ---------------------------------------------------------------------------
# Loading helpers
# ---------------------------------------------------------------------------

def _load_json(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _load_findings(scan_dir: str) -> list[dict]:
    """Load findings from a parvsec scan output directory.

    Tries these locations in order:
    1. scan-dir/findings.json  (flat list or {"findings": [...]})
    2. scan-dir/judge-verdicts.json  (verdicts array with finding metadata)
       combined with individual finding files in scan-dir/findings/*.md
    """
    root = Path(scan_dir)

    # Strategy 1: flat findings.json
    findings_json = root / "findings.json"
    if findings_json.exists():
        data = json.loads(findings_json.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and "findings" in data:
            return data["findings"]

    # Strategy 2: judge-verdicts.json + finding markdown files
    verdicts_json = root / "judge-verdicts.json"
    if verdicts_json.exists():
        data = json.loads(verdicts_json.read_text(encoding="utf-8"))
        verdicts = data.get("verdicts", [])
        findings = []
        for v in verdicts:
            finding = _load_finding_md(root / "findings" / v.get("finding_file", ""))
            finding["verdict"] = v.get("verdict", "unknown")
            finding["technical_severity"] = v.get("technical_severity", v.get("original_severity", ""))
            if "finding_id" not in finding:
                finding["finding_id"] = v.get("finding_id", "")
            findings.append(finding)
        return findings

    print(
        f"error: no findings.json or judge-verdicts.json in {scan_dir}",
        file=sys.stderr,
    )
    sys.exit(1)


def _load_finding_md(path: Path) -> dict:
    """Extract YAML frontmatter fields from a finding markdown file."""
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8")
    result: dict = {}
    in_frontmatter = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == "---":
            if in_frontmatter:
                break
            in_frontmatter = True
            continue
        if in_frontmatter and ":" in stripped:
            key, _, val = stripped.partition(":")
            val = val.strip().strip('"').strip("'")
            result[key.strip()] = val
    return result


# ---------------------------------------------------------------------------
# Matching algorithm
# ---------------------------------------------------------------------------

def match_finding_to_vuln(finding: dict, vuln: dict) -> str | None:
    """Return match type if finding matches vuln, else None.

    Match requires:
      1. CWE must match (exact or any in cwe_match list)
      AND
      2. At least one of:
         - endpoint_pattern appears in the serialized finding evidence
         - any keyword from any_keyword appears in title, description, or evidence
    """
    rules = vuln.get("match_rules", {})

    # CWE gate
    finding_cwe = finding.get("cwe", "").upper()
    cwe_list = [c.upper() for c in rules.get("cwe_match", [])]
    if not any(finding_cwe == c for c in cwe_list):
        return None

    # Secondary match: endpoint or keyword
    title = finding.get("title", "").lower()
    desc = finding.get("description", "").lower()
    evidence = json.dumps(finding).lower()

    ep = rules.get("endpoint_pattern", "").lower()
    if ep and ep in evidence:
        return "endpoint"

    for kw in rules.get("any_keyword", []):
        if kw.lower() in title or kw.lower() in desc or kw.lower() in evidence:
            return "keyword"

    return None


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def score(manifest: dict, findings: list[dict]) -> dict:
    """Score findings against manifest, returning a structured result."""
    known_vulns = manifest.get("known_vulns", [])
    app = manifest.get("app", "unknown")
    lane = manifest.get("lane", "unknown")

    # Match each finding to at most one vuln (greedy, first match wins)
    matched_vulns: dict[str, dict] = {}       # vuln_id -> match info
    matched_findings: set[str] = set()         # finding_ids that matched
    matches: list[dict] = []

    for vuln in known_vulns:
        for finding in findings:
            fid = finding.get("finding_id", finding.get("id", ""))
            if fid in matched_findings:
                continue
            match_type = match_finding_to_vuln(finding, vuln)
            if match_type is not None:
                matched_vulns[vuln["id"]] = {
                    "vuln_id": vuln["id"],
                    "finding_id": fid,
                    "match_type": match_type,
                }
                matched_findings.add(fid)
                matches.append(matched_vulns[vuln["id"]])
                break

    # Missed vulns
    missed_vulns = []
    for vuln in known_vulns:
        if vuln["id"] not in matched_vulns:
            missed_vulns.append({
                "id": vuln["id"],
                "cwe": vuln["cwe"],
                "severity": vuln.get("severity", ""),
                "description": vuln["description"],
            })

    # Unmatched findings (potential false positives)
    unmatched_findings = []
    for finding in findings:
        fid = finding.get("finding_id", finding.get("id", ""))
        if fid not in matched_findings:
            unmatched_findings.append({
                "finding_id": fid,
                "cwe": finding.get("cwe", ""),
                "title": finding.get("title", ""),
                "verdict": finding.get("verdict", ""),
            })

    # Verdict breakdown
    confirmed = sum(1 for f in findings if f.get("verdict") == "confirmed")
    downgraded = sum(1 for f in findings if f.get("verdict") == "downgraded")
    dismissed = sum(1 for f in findings if f.get("verdict") == "dismissed")

    total_known = len(known_vulns)
    total_matched = len(matched_vulns)
    total_findings = len(findings)
    total_unmatched = len(unmatched_findings)

    tpr = total_matched / total_known if total_known > 0 else 0.0
    fpr = total_unmatched / total_findings if total_findings > 0 else 0.0

    # Per-CWE TPR
    cwe_known: dict[str, int] = defaultdict(int)
    cwe_found: dict[str, int] = defaultdict(int)
    for vuln in known_vulns:
        cwe_known[vuln["cwe"]] += 1
    for vuln in known_vulns:
        if vuln["id"] in matched_vulns:
            cwe_found[vuln["cwe"]] += 1

    tpr_by_cwe = {}
    for cwe in sorted(cwe_known):
        k = cwe_known[cwe]
        f = cwe_found.get(cwe, 0)
        tpr_by_cwe[cwe] = {
            "known": k,
            "found": f,
            "tpr": round(f / k, 3) if k > 0 else 0.0,
        }

    # Per-reviewer breakdown
    reviewer_counts: dict[str, dict] = defaultdict(lambda: {"total": 0, "matched": 0})
    for finding in findings:
        reviewer = finding.get("reviewer", "unknown")
        fid = finding.get("finding_id", finding.get("id", ""))
        reviewer_counts[reviewer]["total"] += 1
        if fid in matched_findings:
            reviewer_counts[reviewer]["matched"] += 1

    tpr_by_reviewer = {}
    for reviewer, counts in sorted(reviewer_counts.items()):
        tpr_by_reviewer[reviewer] = {
            "total_findings": counts["total"],
            "matched": counts["matched"],
        }

    return {
        "schema_version": "1.0",
        "app": app,
        "run_date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lane": lane,
        "summary": {
            "tpr": round(tpr, 3),
            "fpr": round(fpr, 3),
            "total_known_vulns": total_known,
            "matched": total_matched,
            "missed": total_known - total_matched,
            "total_findings": total_findings,
            "confirmed": confirmed,
            "downgraded": downgraded,
            "dismissed": dismissed,
        },
        "tpr_by_cwe": tpr_by_cwe,
        "tpr_by_reviewer": tpr_by_reviewer,
        "missed_vulns": missed_vulns,
        "unmatched_findings": unmatched_findings,
        "matches": matches,
    }


# ---------------------------------------------------------------------------
# Compare
# ---------------------------------------------------------------------------

def compare(baseline: dict, current: dict, threshold: float = 0.05) -> dict:
    """Compare current score against baseline. Returns regression info.

    A regression is detected if:
      - TPR drops by more than threshold
      - Any previously-found critical/high vuln is now missed
    """
    b_summary = baseline.get("summary", {})
    c_summary = current.get("summary", {})

    tpr_baseline = b_summary.get("tpr", 0.0)
    tpr_current = c_summary.get("tpr", 0.0)
    tpr_delta = tpr_current - tpr_baseline

    # Check for newly missed critical/high vulns
    baseline_matched_ids = {m["vuln_id"] for m in baseline.get("matches", [])}
    current_matched_ids = {m["vuln_id"] for m in current.get("matches", [])}
    newly_missed = baseline_matched_ids - current_matched_ids

    # Cross-reference with baseline manifest to get severity of missed vulns
    baseline_missed_vulns = current.get("missed_vulns", [])
    critical_high_regressions = []
    for mv in baseline_missed_vulns:
        if mv["id"] in newly_missed and mv.get("severity", "") in ("critical", "high"):
            critical_high_regressions.append(mv)

    tpr_regressed = tpr_delta < -threshold
    has_critical_regression = len(critical_high_regressions) > 0
    is_regression = tpr_regressed or has_critical_regression

    return {
        "is_regression": is_regression,
        "tpr_baseline": round(tpr_baseline, 3),
        "tpr_current": round(tpr_current, 3),
        "tpr_delta": round(tpr_delta, 3),
        "threshold": threshold,
        "tpr_regressed": tpr_regressed,
        "newly_missed_vulns": list(newly_missed),
        "critical_high_regressions": critical_high_regressions,
    }


# ---------------------------------------------------------------------------
# Trend
# ---------------------------------------------------------------------------

def trend(history_path: str) -> str:
    """Read a JSONL history file and print a table of TPR/FPR across runs."""
    path = Path(history_path)
    if not path.exists():
        print(f"error: history file not found: {history_path}", file=sys.stderr)
        sys.exit(1)

    lines = []
    for raw_line in path.read_text(encoding="utf-8").strip().splitlines():
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        lines.append(json.loads(raw_line))

    if not lines:
        return "No entries in history file."

    # Header
    header = f"{'Date':<22} {'App':<10} {'TPR':>6} {'FPR':>6} {'Matched':>8} {'Missed':>7} {'Findings':>9}"
    separator = "-" * len(header)
    rows = [header, separator]

    for entry in lines:
        s = entry.get("summary", {})
        rows.append(
            f"{entry.get('run_date', 'N/A'):<22} "
            f"{entry.get('app', '?'):<10} "
            f"{s.get('tpr', 0.0):>6.3f} "
            f"{s.get('fpr', 0.0):>6.3f} "
            f"{s.get('matched', 0):>8} "
            f"{s.get('missed', 0):>7} "
            f"{s.get('total_findings', 0):>9}"
        )

    return "\n".join(rows)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bench-score",
        description="Accuracy benchmark for parvsec against known-vulnerable apps.",
    )
    sub = p.add_subparsers(dest="command")

    # score
    sp = sub.add_parser("score", help="Score scan results against a ground-truth manifest.")
    sp.add_argument("--manifest", required=True, help="Path to manifest.json (ground truth)")
    sp.add_argument("--scan-dir", required=True, help="Path to parvsec scan output directory")
    sp.add_argument("--out", default=None, help="Write result JSON to this file (default: stdout)")

    # compare
    cp = sub.add_parser("compare", help="Compare current results against a baseline.")
    cp.add_argument("--baseline", required=True, help="Path to baseline score result JSON")
    cp.add_argument("--current", required=True, help="Path to current score result JSON")
    cp.add_argument("--threshold", type=float, default=0.05, help="TPR regression threshold (default: 0.05)")

    # trend
    tp = sub.add_parser("trend", help="Print a trend table from a JSONL history file.")
    tp.add_argument("--history", required=True, help="Path to history JSONL file")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help(sys.stderr)
        return 2

    if args.command == "score":
        manifest = _load_json(args.manifest)
        findings = _load_findings(args.scan_dir)
        result = score(manifest, findings)

        out_text = json.dumps(result, indent=2)
        if args.out:
            Path(args.out).write_text(out_text + "\n", encoding="utf-8")
            print(f"wrote {args.out}", file=sys.stderr)
        else:
            print(out_text)

        # Summary to stderr for human readers
        s = result["summary"]
        print(
            f"\nTPR: {s['tpr']:.3f}  ({s['matched']}/{s['total_known_vulns']})"
            f"  |  FPR: {s['fpr']:.3f}  ({len(result['unmatched_findings'])}/{s['total_findings']})",
            file=sys.stderr,
        )
        if result["missed_vulns"]:
            print(f"Missed ({s['missed']}):", file=sys.stderr)
            for mv in result["missed_vulns"]:
                print(f"  - {mv['id']} [{mv['cwe']}] {mv['description'][:80]}", file=sys.stderr)
        return 0

    if args.command == "compare":
        baseline = _load_json(args.baseline)
        current = _load_json(args.current)
        result = compare(baseline, current, args.threshold)

        print(json.dumps(result, indent=2))

        if result["is_regression"]:
            print("\nREGRESSION DETECTED", file=sys.stderr)
            if result["tpr_regressed"]:
                print(
                    f"  TPR dropped: {result['tpr_baseline']:.3f} -> {result['tpr_current']:.3f}"
                    f"  (delta {result['tpr_delta']:+.3f}, threshold {result['threshold']:.3f})",
                    file=sys.stderr,
                )
            if result["critical_high_regressions"]:
                print("  Newly missed critical/high vulns:", file=sys.stderr)
                for v in result["critical_high_regressions"]:
                    print(f"    - {v['id']} [{v.get('cwe', '')}]", file=sys.stderr)
            return 1
        else:
            print(
                f"\nNo regression."
                f"  TPR: {result['tpr_baseline']:.3f} -> {result['tpr_current']:.3f}"
                f"  (delta {result['tpr_delta']:+.3f})",
                file=sys.stderr,
            )
            return 0

    if args.command == "trend":
        table = trend(args.history)
        print(table)
        return 0

    parser.print_help(sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
