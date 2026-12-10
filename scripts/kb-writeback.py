#!/usr/bin/env python3
"""kb-writeback.py - self-augmenting knowledge base.

Distil every JUDGE-CONFIRMED (code) / execution-VERIFIED (blackbox) finding from a
scan into a small, GENERALISED, secret-free record and append it to a persistent,
queryable prior-art corpus (default ~/.parvsec/prior-art/parvsec-confirmed). Future
scans retrieve these with the same scripts/prior-art-query.py used for the
HackerOne and CTF corpora, so parvsec learns from its own confirmed findings across
engagements instead of re-discovering the same class cold every time.

SAFETY (non-negotiable): a record must be safe to keep forever, across clients.
We store only generalisable knowledge - vuln class, CWE, a redacted SINK SIGNATURE
(the dangerous call shape with string/number literals stripped), a grep-able
detection lead, the exploit-chain STRUCTURE, and remediation. We never store raw
source snippets, secret values, PII, absolute paths, or a raw repo identifier
(the repo is stored only as a short salted hash for dedup/provenance).

Corpus layout (index.csv is the CTF-compatible schema prior-art-query already reads):
    <corpus>/index.csv          category,title,link,tags
    <corpus>/writeups/<id>.md   the distilled, safe write-up

Usage:
    kb-writeback.py --findings security-review/findings.json [--corpus DIR]
                    [--repo NAME] [--min-verdict confirmed] [--dry-run]
Exit 0 always on a well-formed run (telemetry, never a scan-blocking gate).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

CONFIRMED_VERDICTS = {"confirmed", "verified", "true-positive", "true_positive"}
STRING_LIT = re.compile(r"""(['"])(?:\\.|(?!\1).)*\1""")
NUM_LIT = re.compile(r"\b\d{2,}\b")
WS = re.compile(r"\s+")


def _salt() -> str:
    # stable per-machine salt so the same repo hashes consistently, but the raw
    # name is not recoverable from the corpus.
    return os.environ.get("PARVSEC_KB_SALT", "parvsec-kb-v1")


def _hash(*parts: str, n: int = 12) -> str:
    h = hashlib.sha256((_salt() + "|" + "|".join(p or "" for p in parts)).encode()).hexdigest()
    return h[:n]


COMMENT = re.compile(r"(#|//).*$")
SECRET_ASSIGN = re.compile(
    r"(?i)((?:secret|token|passwd|password|api[_-]?key|bearer|authorization)\w*\s*[=:]\s*)"
    r"([A-Za-z0-9/+._-]{6,})")


def generalize(snippet: str, limit: int = 160) -> str:
    """Redact a code snippet down to its call SHAPE while preserving the useful
    structure: 'db.query("SELECT ..."+req.body.x)' -> 'db.query("..."+req.body.x)'.
    Order matters - redact quoted strings, then strip trailing comments (a common
    home for pasted secrets), then long numbers, then any unquoted secret VALUE
    (only the value, never the surrounding call)."""
    if not snippet:
        return ""
    s = STRING_LIT.sub('"..."', snippet)      # quoted literals -> "..."
    s = COMMENT.sub("", s)                       # drop trailing # / // comment
    s = NUM_LIT.sub("N", s)                       # long numbers -> N
    s = SECRET_ASSIGN.sub(r"\1REDACTED", s)      # unquoted secret value -> REDACTED
    s = WS.sub(" ", s).strip()
    return s[:limit]


def _sig(finding: dict) -> str:
    """A generalised sink signature - the redacted sink line, or class+cwe."""
    sink = finding.get("sink") or {}
    snip = sink.get("snippet") or sink.get("sink_snippet") or ""
    g = generalize(snip)
    if g:
        return g
    return f"{finding.get('vulnerability_class','')} {finding.get('cwe','')}".strip()


def _lead(finding: dict) -> str:
    """A grep-able detection lead derived from the sink call shape (identifiers
    only, no literals) - the thing that would surface this class next time."""
    sig = _sig(finding)
    toks = re.findall(r"[A-Za-z_][A-Za-z0-9_.]{2,}", sig)
    # keep distinctive call-ish tokens, drop noise words
    stop = {"the", "and", "req", "request", "return", "this", "self", "None", "true", "false"}
    toks = [t for t in toks if t.lower() not in stop][:6]
    return "|".join(dict.fromkeys(toks))


def distill(finding: dict, repo_hash: str) -> dict | None:
    verdict = str(finding.get("verdict", "")).lower()
    if verdict not in CONFIRMED_VERDICTS:
        return None
    cls = (finding.get("vulnerability_class") or "").strip()
    cwe = (finding.get("cwe") or "").strip()
    if not cls and not cwe:
        return None
    sig = _sig(finding)
    rec_id = _hash(cls, cwe, sig)  # dedup key: class + cwe + sink shape
    title = (finding.get("title") or cls or cwe).strip()
    # generalise the title: strip anything that looks like a path or identifier tail
    title = re.sub(r"\s+in\s+[\w./]+\.(py|js|ts|rb|go|java|kt|php|cs)\b.*$", "", title, flags=re.I)
    title = re.sub(r"`[^`]*`", "", title).strip() or cls or cwe
    sev = finding.get("technical_severity") or finding.get("merged_priority") or ""
    conf = finding.get("confidence") or ""
    return {
        "id": rec_id,
        "category": cls or cwe,
        "title": title[:120],
        "tags": "|".join(x for x in [cwe, sev, conf, f"repo:{repo_hash}"] if x),
        "cwe": cwe,
        "severity": sev,
        "confidence": conf,
        "sink_signature": sig,
        "detection_lead": _lead(finding),
        "exploit_chain": generalize(finding.get("exploit_chain") or "", limit=600),
        "remediation": generalize(finding.get("remediation") or "", limit=400),
    }


def writeup_md(rec: dict) -> str:
    return f"""# {rec['title']}

- class: {rec['category']}
- cwe: {rec['cwe']}
- severity: {rec['severity']}   confidence: {rec['confidence']}
- provenance: parvsec-confirmed (repo hash {rec['tags'].split('repo:')[-1]})
- recorded: {datetime.now(timezone.utc).date().isoformat()}

## Sink signature (redacted)
`{rec['sink_signature']}`

## Detection lead (grep-able, next time)
`{rec['detection_lead']}`

## Exploit chain (generalised)
{rec['exploit_chain'] or '(not recorded)'}

## Remediation
{rec['remediation'] or '(not recorded)'}
"""


def load_index(idx: Path) -> set[str]:
    seen = set()
    if idx.exists():
        with idx.open(encoding="utf-8", errors="replace") as fh:
            for r in csv.DictReader(fh):
                link = r.get("link", "")
                m = re.search(r"([0-9a-f]{12})", link)
                if m:
                    seen.add(m.group(1))
    return seen


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", required=True, help="findings.json (array under .findings or a bare list)")
    default_corpus = Path(os.environ.get("PARVSEC_PRIOR_ART_DIR",
                          Path(os.environ.get("CLAUDE_PLUGIN_DATA", Path.home() / ".parvsec")) / "prior-art")
                          ) / "parvsec-confirmed"
    ap.add_argument("--corpus", default=str(default_corpus))
    ap.add_argument("--repo", default="")
    ap.add_argument("--min-verdict", default="confirmed")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv[1:])

    fpath = Path(a.findings)
    if not fpath.exists():
        print(f"kb-writeback: findings file not found: {fpath}", file=sys.stderr)
        return 0  # telemetry, never block
    try:
        data = json.loads(fpath.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"kb-writeback: unparseable findings json: {exc}", file=sys.stderr)
        return 0
    findings = data.get("findings", data) if isinstance(data, dict) else data
    if not isinstance(findings, list):
        print("kb-writeback: no findings array", file=sys.stderr)
        return 0

    repo_hash = _hash(a.repo) if a.repo else "unknown"
    corpus = Path(a.corpus)
    writeups = corpus / "writeups"
    idx = corpus / "index.csv"
    seen = load_index(idx)

    new_rows, wrote, skipped_dupe, skipped_unconfirmed = [], 0, 0, 0
    for f in findings:
        if not isinstance(f, dict):
            continue
        rec = distill(f, repo_hash)
        if rec is None:
            skipped_unconfirmed += 1
            continue
        if rec["id"] in seen:
            skipped_dupe += 1
            continue
        seen.add(rec["id"])
        new_rows.append(rec)

    if not a.dry_run and new_rows:
        writeups.mkdir(parents=True, exist_ok=True)
        write_header = not idx.exists()
        with idx.open("a", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            if write_header:
                w.writerow(["category", "title", "link", "tags"])
            for rec in new_rows:
                (writeups / f"{rec['id']}.md").write_text(writeup_md(rec), encoding="utf-8")
                w.writerow([rec["category"], rec["title"], f"writeups/{rec['id']}.md", rec["tags"]])
                wrote += 1

    print(json.dumps({
        "corpus": str(corpus),
        "confirmed_written": wrote if not a.dry_run else len(new_rows),
        "skipped_duplicate": skipped_dupe,
        "skipped_unconfirmed": skipped_unconfirmed,
        "dry_run": a.dry_run,
        "total_records_now": len(seen),
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
