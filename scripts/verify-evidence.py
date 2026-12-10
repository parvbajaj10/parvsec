#!/usr/bin/env python3
"""verify-evidence.py - evidence verification + canonical-ID gate for findings.

For each finding `.md` under <findings-dir>:
  1. Parse YAML frontmatter.
  2. Confirm `source_snippet` / `sink_snippet` are literal substrings at the
     claimed `source_file:source_line` / `sink_file:sink_line`.
  3. Compute the canonical content-addressed finding_id:
       {PREFIX}-{first-12-chars(sha1(first-cwe || source_file:source_line ||
                                     sink_file:sink_line))}
     where PREFIX is derived from the existing finding_id prefix (JKR/TSR/…).
  4. Rename the finding file to `{canonical_id}-{deterministic-slug}.md` where
     the slug is derived from the frontmatter `title` (lowercased, non-ascii
     stripped, truncated to 40 chars). This makes BOTH the id and the filename
     deterministic across runs.
  5. If two findings canonicalise to the exact same target filename, merge them:
     keep the earliest mtime as the winner, collect every loser's
     reviewer_original_id into the winner's `reviewer_original_ids` array,
     and move the loser to `_collapsed/`.

A finding whose cited snippet is not at the cited line is FIRST auto-reanchored:
if the snippet exists ELSEWHERE in the same file (line drift), the line number is
corrected in place and the finding is kept (quarantine-and-requeue, not
quarantine-and-delete). Only a snippet that exists NOWHERE in the file is a true
hallucination and is MOVED to `<findings-dir>/_rejected-hallucinated/`. This stops
the gate from silently deleting a correctly-found bug over an off-by-a-few citation.
Files whose name does not match the reviewer-prefix pattern are MOVED to
`<findings-dir>/_non-conformant/` (cleanup of stray JSON rollups etc).

Usage:
    verify-evidence.py <repo-path> <output-dir>

Exit codes:
    0 - all findings verified (no quarantines)
    1 - some findings quarantined (orchestrator may still proceed)
    2 - fatal error (parser failure, missing dir)
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path


FRONTMATTER_RE = re.compile(r"^---\n(.*?)\n---\n", re.DOTALL)
FIELD_RE = re.compile(r'^(\w+):\s*(.*?)\s*$', re.MULTILINE)
PREFIX_RE = re.compile(r'^([A-Z]{2,4})-')
CONFORMANT_NAME_RE = re.compile(r'^[A-Z]{2,4}-.+\.md$')


def canonical_finding_id(prefix: str, cwe: str, source_file: str,
                         source_line: str, sink_file: str,
                         sink_line: str) -> str:
    """Produce a stable content-addressed finding ID.

    Uses only the FIRST cwe token - multi-CWE strings like 'CWE-284, CWE-311'
    no longer produce different hashes than the bare 'CWE-284' form.
    """
    first_cwe = cwe.split(",")[0].strip() if cwe else ""
    payload = "|".join([
        first_cwe,
        source_file.strip(),
        str(source_line).strip(),
        sink_file.strip(),
        str(sink_line).strip(),
    ])
    digest = hashlib.sha1(payload.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


def deterministic_slug(title: str, max_len: int = 40) -> str:
    """Derive a stable slug from the finding's title.

    Lowercases, keeps only [a-z0-9-], collapses runs of non-slug chars to a
    single hyphen, and truncates. Stable across reviewer phrasing as long as
    the title is stable.
    """
    if not title:
        return "untitled"
    # Strip frontmatter quotes if any leaked through
    title = title.strip().strip('"').strip("'").lower()
    slug = re.sub(r'[^a-z0-9]+', '-', title).strip('-')
    if not slug:
        return "untitled"
    if len(slug) > max_len:
        slug = slug[:max_len].rstrip('-')
    return slug or "untitled"


def rewrite_finding(finding_path: Path, new_id: str, fm: dict) -> Path:
    """Rewrite frontmatter finding_id and rename to the canonical form."""
    text = finding_path.read_text(encoding="utf-8", errors="replace")
    new_text = re.sub(
        r'^(finding_id:\s*)"?[^"\n]+"?\s*$',
        f'\\g<1>"{new_id}"',
        text,
        count=1,
        flags=re.MULTILINE,
    )

    slug = deterministic_slug(fm.get("title", ""))
    new_path = finding_path.with_name(f"{new_id}-{slug}.md")
    if new_path == finding_path:
        if new_text != text:
            finding_path.write_text(new_text, encoding="utf-8")
        return finding_path

    # If target exists, the caller decides whether to merge - we just return
    # the intended path and let the merge layer handle it.
    if new_path.exists():
        return new_path

    new_path.write_text(new_text, encoding="utf-8")
    finding_path.unlink()
    return new_path


def unquote_scalar(val: str) -> str:
    """Strip YAML quoting AND apply the matching unescape rule.

    This parser is line-based rather than a full YAML implementation, but it
    still has to honour the escaping the quote style implies, or a snippet
    round-trips wrong and a valid finding is quarantined:

      single-quoted  'get(''app'')'   ->  get('app')     ('' is one quote)
      double-quoted  "a \\"b\\" c"       ->  a "b" c

    Getting this wrong disproportionately hits languages that use single
    quotes heavily (JavaScript, Ruby), which is exactly how it went unnoticed:
    Python/Java snippets rarely contain a bare single quote.
    """
    v = val.strip()
    if len(v) >= 2 and v[0] == "'" and v[-1] == "'":
        return v[1:-1].replace("''", "'")
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return v[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return v


def parse_frontmatter(text: str) -> dict:
    m = FRONTMATTER_RE.match(text)
    if not m:
        return {}
    out: dict[str, str] = {}
    for line in m.group(1).splitlines():
        fm = FIELD_RE.match(line)
        if fm:
            key, val = fm.group(1), fm.group(2)
            out[key] = unquote_scalar(val)
    return out


def read_line(path: Path, line_no: int) -> str | None:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, start=1):
                if i == line_no:
                    return line.rstrip("\n")
    except FileNotFoundError:
        return None
    return None


def find_snippet_line(path: Path, snippet: str, cited_line: int,
                      window: int = 10) -> int | None:
    """Find the line where `snippet` actually occurs, preferring the closest match
    to `cited_line`. Searches the ±window band first, then the whole file. Returns
    the 1-based line number, or None if the snippet occurs NOWHERE in the file.

    This is the difference between a real hallucination (snippet exists nowhere -
    the reviewer invented it) and an off-by-a-few citation (the reviewer found a
    real bug but pointed at a slightly wrong line). The former is quarantined; the
    latter is auto-reanchored, because deleting a correctly-found bug over a line
    drift is a false-negative machine."""
    if not snippet:
        return None
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except (FileNotFoundError, OSError):
        return None
    # matches as (distance_from_cited, line_no), nearest-first
    hits = [(abs(i - cited_line), i)
            for i, ln in enumerate(lines, start=1) if snippet in ln]
    if not hits:
        return None
    # Prefer the closest to the cited line (a small drift is the common case).
    hits.sort()
    return hits[0][1]


def verify_finding(finding_path: Path, repo_root: Path) -> tuple[bool, str]:
    try:
        text = finding_path.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        return False, f"could not read finding file: {exc}"

    fm = parse_frontmatter(text)
    if not fm:
        return False, "missing or malformed frontmatter"

    required = ("finding_id", "source_file", "source_line", "source_snippet",
                "sink_file", "sink_line", "sink_snippet")
    missing = [k for k in required if k not in fm or not fm[k]]
    if missing:
        return False, f"frontmatter missing fields: {','.join(missing)}"

    reanchors: list[str] = []          # human-readable notes of any corrections
    field_fixes: dict[str, str] = {}   # frontmatter field -> corrected line number
    for side in ("source", "sink"):
        rel = fm[f"{side}_file"]
        # Path-containment guard. Finding frontmatter is not fully trusted: a
        # hostile repo can pre-seed findings/*.md, and a crafted
        # `source_file: ../../etc/passwd` would otherwise make the verifier read
        # (as a blind substring oracle) any file outside the tree. Refuse
        # absolute paths and anything that resolves outside repo_root BEFORE
        # touching the filesystem.
        if Path(rel).is_absolute():
            return False, f"{side}_file is absolute: {rel!r} - refusing to read outside repo_root"
        fpath = repo_root / rel
        try:
            fpath.resolve().relative_to(repo_root.resolve())
        except (ValueError, OSError):
            return False, f"{side}_file escapes the repo tree: {rel!r} - refusing to read outside repo_root"
        try:
            lineno = int(fm[f"{side}_line"])
        except ValueError:
            return False, f"{side}_line is not an integer: {fm[f'{side}_line']!r}"
        snippet = fm[f"{side}_snippet"]
        actual = read_line(fpath, lineno)
        if actual is not None and snippet in actual:
            continue  # exact match at cited line - nothing to do
        # Cited line is wrong (line drift or file grew/shrank). Before quarantining,
        # try to AUTO-REANCHOR: does the snippet exist elsewhere in the same file?
        # A real bug cited at a slightly-off line is recovered; only a snippet that
        # exists NOWHERE in the file is a genuine hallucination.
        corrected = find_snippet_line(fpath, snippet, lineno)
        if corrected is None:
            return False, (
                f"{side}_snippet not found anywhere in {fm[f'{side}_file']} - "
                f"claimed {snippet!r} (cited line {lineno}); true hallucination, not a drift"
            )
        field_fixes[f"{side}_line"] = str(corrected)
        reanchors.append(f"{side}_line {lineno} -> {corrected}")

    if field_fixes:
        # Rewrite the finding's frontmatter line numbers in place (quarantine-and-
        # requeue, not quarantine-and-delete). The canonical id is derived from the
        # line numbers, so the caller re-derives the id AFTER this correction.
        _apply_frontmatter_fixes(finding_path, field_fixes)
        return True, "reanchored: " + "; ".join(reanchors)

    return True, "ok"


def _apply_frontmatter_fixes(finding_path: Path, fixes: dict[str, str]) -> None:
    """Rewrite specific frontmatter scalar fields in place (only within the
    frontmatter block, never the body)."""
    try:
        text = finding_path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return
    m = FRONTMATTER_RE.match(text)
    if not m:
        return
    block = m.group(1)
    new_block = block
    for field, value in fixes.items():
        pat = re.compile(rf'^({re.escape(field)}:\s*).*?(\s*)$', re.MULTILINE)
        if pat.search(new_block):
            new_block = pat.sub(rf'\g<1>{value}', new_block, count=1)
        else:
            new_block = new_block.rstrip("\n") + f"\n{field}: {value}"
    finding_path.write_text(text.replace(block, new_block, 1), encoding="utf-8")


def merge_same_target(winner_path: Path, loser_path: Path,
                      loser_fm: dict) -> None:
    """Merge loser into winner: collect reviewer_original_id into the winner."""
    winner_text = winner_path.read_text(encoding="utf-8", errors="replace")
    loser_id = (loser_fm.get("reviewer_original_id")
                or loser_fm.get("finding_id", ""))
    if not loser_id:
        return

    fm_match = FRONTMATTER_RE.match(winner_text)
    if not fm_match:
        return
    fm_block = fm_match.group(1)
    existing_match = re.search(r'^reviewer_original_ids:\s*(.*?)\s*$',
                               fm_block, re.MULTILINE)
    if existing_match:
        existing = existing_match.group(1).strip().strip("[]")
    else:
        existing = ""
    ids = set(i.strip().strip('"').strip("'")
              for i in existing.split(",") if i.strip())
    ids.add(loser_id)
    winner_fm = parse_frontmatter(winner_text)
    winner_own_id = (winner_fm.get("reviewer_original_id")
                     or winner_fm.get("finding_id", ""))
    if winner_own_id:
        ids.add(winner_own_id)
    new_line = f'reviewer_original_ids: [{", ".join(repr(i) for i in sorted(ids))}]'
    if existing_match:
        new_fm = re.sub(r'^reviewer_original_ids:\s*(.*?)\s*$',
                        new_line, fm_block, count=1, flags=re.MULTILINE)
    else:
        new_fm = fm_block.rstrip() + "\n" + new_line
    new_text = winner_text.replace(fm_match.group(0), f"---\n{new_fm}\n---\n", 1)
    winner_path.write_text(new_text, encoding="utf-8")


def main(argv: list[str]) -> int:
    # Backward-compatible: legacy positional form `verify-evidence.py <repo>
    # <output-dir>` still works. Adding `--scope-prefix <prefix>` (scoped-run
    # rec #7) restricts the verify pass to findings whose filename starts with
    # the prefix - useful when a path-scope scan shares security-review/ with
    # a previous full-repo run and the "N/N verified" claim must be limited to
    # the current run's findings only.
    args = [a for a in argv[1:] if not a.startswith("--")]
    flags = [a for a in argv[1:] if a.startswith("--")]
    scope_prefix: str | None = None
    i = 0
    while i < len(flags):
        flag = flags[i]
        if flag == "--scope-prefix":
            # Value may be in the next position (already filtered out as a
            # non-flag arg) or attached as `--scope-prefix=foo`.
            print("error: pass --scope-prefix=<prefix> using = form",
                  file=sys.stderr)
            return 2
        if flag.startswith("--scope-prefix="):
            scope_prefix = flag.split("=", 1)[1]
            i += 1
            continue
        print(f"unknown flag: {flag}", file=sys.stderr)
        return 2

    if len(args) != 2:
        print(__doc__, file=sys.stderr)
        return 2

    repo_root = Path(args[0]).resolve()
    output_dir = Path(args[1]).resolve()
    findings_dir = output_dir / "findings"
    quarantine_dir = findings_dir / "_rejected-hallucinated"
    nonconf_dir = findings_dir / "_non-conformant"
    collapsed_dir = findings_dir / "_collapsed"

    if not repo_root.is_dir():
        print(f"repo-path not a directory: {repo_root}", file=sys.stderr)
        return 2
    if not findings_dir.is_dir():
        print(f"findings dir not found: {findings_dir}", file=sys.stderr)
        return 2

    quarantine_dir.mkdir(parents=True, exist_ok=True)
    nonconf_dir.mkdir(parents=True, exist_ok=True)
    collapsed_dir.mkdir(parents=True, exist_ok=True)

    # Sweep non-conformant files first (.json rollups, underscored artefacts,
    # anything whose filename doesn't look like a reviewer-prefix finding).
    non_conformant = 0
    for entry in sorted(findings_dir.iterdir()):
        if entry.is_dir():
            continue
        name = entry.name
        if name.startswith("_") or name.startswith("."):
            # Leave special _rejected-hallucinated style scaffolding alone;
            # it's a file only if someone miscreated it.
            if not CONFORMANT_NAME_RE.match(name):
                dest = nonconf_dir / name
                shutil.move(str(entry), str(dest))
                non_conformant += 1
            continue
        if not CONFORMANT_NAME_RE.match(name):
            dest = nonconf_dir / name
            shutil.move(str(entry), str(dest))
            non_conformant += 1

    results: list[dict] = []
    quarantined = 0
    collapsed = 0
    total = 0

    for finding in sorted(findings_dir.glob("*.md")):
        if finding.parent != findings_dir:
            continue
        if scope_prefix and not finding.name.startswith(scope_prefix):
            # Out of scope for this run; do not count and do not verify. Other
            # scans' findings remain in findings/ untouched.
            continue
        total += 1
        ok, reason = verify_finding(finding, repo_root)
        record: dict = {
            "original_file": finding.name,
            "verified": ok,
            "reason": reason,
        }
        if not ok:
            dest = quarantine_dir / finding.name
            shutil.move(str(finding), str(dest))
            record["quarantined_to"] = str(dest.relative_to(output_dir))
            quarantined += 1
            results.append(record)
            continue

        text = finding.read_text(encoding="utf-8", errors="replace")
        fm = parse_frontmatter(text)
        old_id = fm.get("finding_id", "")
        prefix_match = PREFIX_RE.match(old_id)
        if not prefix_match:
            record["canonical_finding_id"] = old_id
            record["final_file"] = finding.name
            record["canonicalisation_skipped"] = "no reviewer prefix in finding_id"
            results.append(record)
            continue

        prefix = prefix_match.group(1)
        new_id = canonical_finding_id(
            prefix=prefix,
            cwe=fm.get("cwe", ""),
            source_file=fm.get("source_file", ""),
            source_line=fm.get("source_line", ""),
            sink_file=fm.get("sink_file", ""),
            sink_line=fm.get("sink_line", ""),
        )
        slug = deterministic_slug(fm.get("title", ""))
        intended_path = finding.with_name(f"{new_id}-{slug}.md")

        if intended_path.exists() and intended_path != finding:
            # Merge into the existing winner (earliest file wins by sort order)
            winner = intended_path
            loser = finding
            # Make sure winner is actually the earlier-mtime one
            if winner.stat().st_mtime > loser.stat().st_mtime:
                winner, loser = loser, winner
                # Point intended_path at the new winner
                intended_path = winner
            merge_same_target(winner, loser, fm)
            dest = collapsed_dir / loser.name
            shutil.move(str(loser), str(dest))
            collapsed += 1
            record["canonical_finding_id"] = new_id
            record["final_file"] = winner.name
            record["merged_into"] = winner.name
            results.append(record)
            continue

        new_path = rewrite_finding(finding, new_id, fm)
        record["canonical_finding_id"] = new_id
        record["final_file"] = new_path.name
        results.append(record)

    # Final pass: same canonical finding_id across different slugs still must
    # collapse. The deterministic slug catches one case (identical title → same
    # target); this pass catches the other (different title, same source/sink
    # tuple). Earliest mtime wins.
    by_canonical: dict[str, list[Path]] = {}
    for p in findings_dir.glob("*.md"):
        if p.parent != findings_dir:
            continue
        fm_p = parse_frontmatter(p.read_text(encoding="utf-8", errors="replace"))
        cid = fm_p.get("finding_id", "")
        if cid:
            by_canonical.setdefault(cid, []).append(p)
    for cid, group in by_canonical.items():
        if len(group) <= 1:
            continue
        group.sort(key=lambda p: p.stat().st_mtime)
        winner = group[0]
        for loser in group[1:]:
            loser_fm = parse_frontmatter(
                loser.read_text(encoding="utf-8", errors="replace")
            )
            merge_same_target(winner, loser, loser_fm)
            dest = collapsed_dir / loser.name
            shutil.move(str(loser), str(dest))
            collapsed += 1
            # Record in results for audit trail
            for r in results:
                if r.get("final_file") == loser.name:
                    r["merged_into"] = winner.name
                    break

    summary = {
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "repo_root": str(repo_root),
        "output_dir": str(output_dir),
        "scope_prefix": scope_prefix,  # null when verifying all findings
        "total_findings": total,
        "verified": total - quarantined,
        "quarantined": quarantined,
        "collapsed": collapsed,
        "non_conformant": non_conformant,
        "results": results,
    }

    (output_dir / "verify-evidence.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )

    scope_note = f" (scope: {scope_prefix})" if scope_prefix else ""
    print(
        f"verify-evidence: {total} findings{scope_note}, "
        f"{total - quarantined} verified, {quarantined} quarantined, "
        f"{collapsed} merged, {non_conformant} non-conformant swept"
    )
    return 1 if quarantined else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
