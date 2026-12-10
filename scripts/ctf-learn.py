#!/usr/bin/env python3
"""ctf-learn.py - the CTF lane's self-learning loop.

A bare model starts from zero every run. parvsec should not: every challenge it
solves, every fact a hint reveals, and every mistake it makes should make the
NEXT run better. This distills a finished run's state.json into two persistent,
SECRET-FREE, queryable artifacts:

  * a solved-challenge corpus (JSONL) - {title, category, technique, tags}. Because
    prior-art-query.py reads JSONL and does --name duplicate detection, a recurring
    or near-identical challenge later becomes a DUPLICATE hit that returns the known
    technique instead of re-deriving it (or re-buying a hint). This is the compounding
    edge over a fresh session.
  * a lessons log (JSONL) - structured operational lessons (a revoke, a dead end, a
    tooling gotcha) the orchestrator loads at the START of the next run, so a mistake
    is made once, not every run.

REDACTION is mandatory: per-instance flags (CLV{...}/flag{...}), long hex/base64
tokens, and secret assignments never enter the corpus. We store the reusable
TECHNIQUE and SHAPE, never the answer.

Subcommands:
  record-solve  --state STATE.json --out CORPUS.jsonl [--platform NAME]
  record-lesson --out LESSONS.jsonl --category C --text "..."
  lessons       --file LESSONS.jsonl [--category C] [--top N]
Exit: 0 ok, 2 usage error.
"""
from __future__ import annotations
import argparse, json, re, sys, time
from pathlib import Path

# redaction: flags, long hex/base64 blobs, and secret assignments
_FLAG = re.compile(r"[A-Za-z0-9_]{2,15}\{[^}]{1,120}\}")
_HEX = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_B64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_ASSIGN = re.compile(r"(?i)((?:secret|token|passwd|password|api[_-]?key|passphrase|pin|key)\w*\s*[=:]\s*)\S+")
# High-entropy instance IDs: a 6+ char token mixing UPPER, lower, AND digit (e.g. a
# pastebin id "76L3RPAn", a short session/answer token). English technique words
# never mix all three cases, so this is precise: "woff2"/"base64" (no upper),
# "AES-256"/"48.8584N" (no lower), "SoX" (no digit) are all left intact.
_MIXED_ID = re.compile(r"\b(?=[A-Za-z0-9]{6,}\b)(?=[^\s]*[A-Z])(?=[^\s]*[a-z])(?=[^\s]*\d)[A-Za-z0-9]{6,}\b")


def redact(text: str, limit: int = 400) -> str:
    if not text:
        return ""
    s = str(text)
    s = _FLAG.sub("<FLAG>", s)
    s = _ASSIGN.sub(r"\1<REDACTED>", s)
    s = _HEX.sub("<HEX>", s)
    s = _B64.sub("<B64>", s)
    s = _MIXED_ID.sub("<ID>", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:limit]


def _flat(v):
    if isinstance(v, dict):
        return v.get("name") or v.get("slug") or v.get("title") or ""
    return v or ""


def _is_solved(c: dict) -> bool:
    if str(c.get("status", "")).lower() == "solved":
        return True
    flags = c.get("flags")
    cap = c.get("captured")
    return isinstance(flags, int) and isinstance(cap, int) and flags > 0 and cap >= flags


def _technique(c: dict) -> str:
    for k in ("solution_technique", "technique", "solution", "notes", "next_idea", "parked_reason"):
        if c.get(k):
            return redact(c[k])
    cat = _flat(c.get("category"))
    return redact(f"{cat} challenge; technique not recorded - see writeup")


def distill_solve(c: dict, platform: str) -> dict | None:
    title = str(c.get("name") or c.get("title", "")).strip()
    if not title or not _is_solved(c):
        return None
    ident = c.get("slug") or c.get("id") or re.sub(r"\W+", "-", title.lower())
    tags = [str(t).lower() for t in (c.get("tags") or []) if t][:6]
    return {
        "source": "parvsec-solved",
        "title": title,
        "link": f"parvsec://{platform}/{ident}",
        "vuln_type": _flat(c.get("category")) or "ctf",
        "difficulty": str(c.get("difficulty", "")).lower(),
        "tags": tags,
        "technique": _technique(c),
    }


def _existing_titles(path: Path) -> set[str]:
    out = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                out.add(json.loads(line).get("title", ""))
            except json.JSONDecodeError:
                pass
    return out


def _collect_challenges(st: dict) -> list[dict]:
    """Gather challenge dicts from a state.json regardless of schema shape.

    Canonical CTFd/rCTF runs use `challenges[]` (plus legacy remaining/solved_list).
    Progressive WARGAMES use a `levels{}` dict keyed by level number, each value a
    {status,title,technique,answer} object with no `name`/`id`. Reading only
    `challenges[]` recorded ZERO for the venatus run (24 solves lost). This makes
    the writeback schema-tolerant: a `levels{}` map is flattened into challenge
    dicts (the level number becomes the id, the title/technique carry through)."""
    out: list[dict] = []
    for key in ("remaining", "solved_list", "challenges"):
        v = st.get(key)
        if isinstance(v, list):
            out.extend(x for x in v if isinstance(x, dict))
    levels = st.get("levels")
    if isinstance(levels, dict):
        for num, lv in levels.items():
            if not isinstance(lv, dict):
                continue
            entry = dict(lv)
            entry.setdefault("id", num)
            # a wargame level title is often just the story name; prefix the level
            # number so recurring-challenge name-dedup can still match sensibly.
            if entry.get("title") and "level" not in str(entry["title"]).lower():
                entry["title"] = f"Level {num} - {entry['title']}"
            entry.setdefault("category", "wargame")
            out.append(entry)
    return out


def cmd_record_solve(a) -> int:
    st = json.loads(Path(a.state).read_text(encoding="utf-8"))
    platform = a.platform or st.get("platform", "unknown")
    challenges = _collect_challenges(st)
    out = Path(a.out); out.parent.mkdir(parents=True, exist_ok=True)
    seen = _existing_titles(out)
    added = 0
    with out.open("a", encoding="utf-8") as fh:
        for c in challenges:
            rec = distill_solve(c, platform)
            if rec and rec["title"] not in seen:
                seen.add(rec["title"])
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                added += 1
    print(f"ctf-learn: recorded {added} new solved technique(s) -> {out}")
    # Optional machine gate: the orchestrator can assert the corpus actually grew
    # by the number of solves, so a schema mismatch can never again silently
    # record zero. --expect N -> exit 3 when fewer than N rows were added.
    if getattr(a, "expect", None) is not None and added < a.expect:
        print(f"ctf-learn: WARNING recorded {added} but expected >= {a.expect} "
              f"(schema mismatch? state has no challenges[]/levels{{}} solves?)",
              file=sys.stderr)
        return 3
    return 0


def cmd_record_lesson(a) -> int:
    out = Path(a.out); out.parent.mkdir(parents=True, exist_ok=True)
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "category": a.category, "lesson": redact(a.text, limit=500)}
    with out.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"ctf-learn: lesson recorded ({a.category}) -> {out}")
    return 0


def cmd_lessons(a) -> int:
    f = Path(a.file)
    if not f.exists():
        print(f"# no lessons yet at {f}")
        return 0
    rows = []
    for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    if a.category:
        rows = [r for r in rows if r.get("category") == a.category]
    rows = rows[-a.top:]
    print(f"# {len(rows)} lesson(s)" + (f" [{a.category}]" if a.category else ""))
    for r in rows:
        print(f"  [{r.get('category','?')}] {r.get('lesson','')}")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="ctf-learn.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    rs = sub.add_parser("record-solve")
    rs.add_argument("--state", required=True); rs.add_argument("--out", required=True)
    rs.add_argument("--platform", default="")
    rs.add_argument("--expect", type=int, default=None,
                    help="assert at least N new rows were recorded; exit 3 if fewer "
                         "(guards against a schema mismatch silently recording zero)")
    rs.set_defaults(func=cmd_record_solve)
    rl = sub.add_parser("record-lesson")
    rl.add_argument("--out", required=True); rl.add_argument("--category", required=True)
    rl.add_argument("--text", required=True); rl.set_defaults(func=cmd_record_lesson)
    ls = sub.add_parser("lessons")
    ls.add_argument("--file", required=True); ls.add_argument("--category", default="")
    ls.add_argument("--top", type=int, default=20); ls.set_defaults(func=cmd_lessons)
    a = ap.parse_args(argv[1:])
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
