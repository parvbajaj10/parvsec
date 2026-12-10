#!/usr/bin/env python3
"""prior-art-query.py - retrieval over on-disk prior-art corpora.

parvsec never loads the corpus into context. This returns only the top-K rows
relevant to the CURRENT target/challenge, so thousands of reports/writeups stay
on disk and a handful enter context per task.

Two corpus schemas are supported transparently:
  * HackerOne reports  - data.csv  (program,title,link,upvotes,bounty,vuln_type)
  * CTF writeups index - index.csv (category,title,link,tags)  [built by
                          build-prior-art-index.py]

Usage:
    prior-art-query.py --corpus <dir> [--class SSRF | --category web]
                       [--program nextcloud] [--keyword jwt] [--name "chall name"]
                       [--top 8] [--json]

--name turns on DUPLICATE DETECTION: CTF challenges are heavily recycled across
events, so before improvising the solver queries the exact challenge name. Each
row gets a dup ratio = how much of the challenge name is contained in the
writeup title (token containment). A ratio >= 0.60 is flagged LIKELY-RECYCLED
(read that writeup, the solution is essentially known); >= 0.85 is a near-exact
title match. The dup signal also boosts ranking so the recycled writeup floats
to the top even when category/keyword are generic.

Exit: 0 ok, 2 usage/corpus error.
"""
from __future__ import annotations
import argparse, csv, json, re, sys
from pathlib import Path

# CTF-title noise: words that carry no identity, so two unrelated challenges that
# both say "the challenge part 2" don't read as duplicates.
_DUP_STOP = {"the", "a", "an", "of", "and", "or", "to", "in", "is", "it",
             "challenge", "chall", "ctf", "part", "pt", "level", "lvl",
             "flag", "task", "problem", "series", "round", "day"}


def _dup_toks(s: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]+", (s or "").lower())
            if len(t) >= 2 and t not in _DUP_STOP}


def dup_ratio(name: str, title: str) -> float:
    """Containment of the challenge NAME's distinctive tokens in the writeup
    TITLE. 1.0 = every meaningful word of the name appears in the title (a
    recycled challenge); 0.0 = no overlap. Containment (not Jaccard) on purpose:
    a writeup title is often "<chall> - <event> writeup", longer than the name,
    and we still want that to read as a full match."""
    n = _dup_toks(name)
    if not n:
        return 0.0
    return len(n & _dup_toks(title)) / len(n)


def _norm_row(r: dict) -> dict:
    """Normalize a raw record (from CSV or JSON) into the internal row shape.
    Tolerant of the field-name variants the different corpora use:
    program|source, link|url, vuln_type|category, tags (str or list)."""
    return {
        "program": r.get("program") or r.get("source") or "",
        "title": r.get("title", ""),
        "link": r.get("link") or r.get("url") or "",
        "category": (r.get("vuln_type") or r.get("category") or ""),
        "tags": _tags_to_str(r.get("tags", "")),
        "body": (r.get("excerpt") or r.get("body") or "")[:600],
        "_up": _int(r.get("upvotes")),
        "_bounty": _float(r.get("bounty")),
    }


def _tags_to_str(t) -> str:
    # JSON corpora may store tags as a list; CSV stores a space/comma string.
    if isinstance(t, (list, tuple)):
        return " ".join(str(x) for x in t)
    return t or ""


def _read_json_rows(f: Path):
    """Yield records from a .jsonl (one object per line) or .json (array, or
    {"results"|"writeups"|"data": [...]}) file. JSONL is preferred for the
    bug-bounty corpus: append-friendly, streamable, git-diffable per row."""
    text = f.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        return
    if f.suffix == ".jsonl":
        for line in text.splitlines():
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
        return
    data = json.loads(text)
    if isinstance(data, dict):
        for key in ("results", "writeups", "data", "reports"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
    if isinstance(data, list):
        yield from (r for r in data if isinstance(r, dict))


def load(corpus: Path) -> tuple[list[dict], str]:
    # CSV corpora: HackerOne reports (data.csv) and CTF writeups (index.csv).
    for name, kind in (("data.csv", "hackerone"), ("index.csv", "ctf")):
        f = corpus / name
        if f.exists():
            rows = []
            with f.open(encoding="utf-8", errors="replace") as fh:
                for r in csv.DictReader(fh):
                    rows.append(_norm_row(r))
            return rows, kind
    # JSON/JSONL corpora: bug-bounty writeups (writeups.jsonl / writeups.json),
    # ctf-solved self-solves (also writeups.jsonl), or a JSON-form CTF index.
    # Kind is inferred from record content: parvsec-solved source = ctf, else bugbounty.
    for name, default_kind in (("writeups.jsonl", "bugbounty"), ("writeups.json", "bugbounty"),
                               ("index.jsonl", "ctf"), ("index.json", "ctf")):
        f = corpus / name
        if f.exists():
            rows = [_norm_row(r) for r in _read_json_rows(f)]
            kind = default_kind
            if default_kind == "bugbounty" and rows and any(
                r.get("program", "").startswith("parvsec-") for r in rows[:5]
            ):
                kind = "ctf"
            return rows, kind
    print(f"no data.csv / index.csv / writeups.json(l) under {corpus} - "
          f"run scripts/install-prior-art.sh", file=sys.stderr)
    sys.exit(2)


def _int(v):
    try: return int(float(v or 0))
    except (ValueError, TypeError): return 0

def _float(v):
    try: return float(v or 0)
    except (ValueError, TypeError): return 0.0


def score(r, cls, prog, kw, name=None):
    hits = 0
    if cls and cls.lower() in r["category"].lower(): hits += 3
    if prog and prog.lower() in r["program"].lower(): hits += 2
    if kw:
        # token-scored: rank by how many query words hit title/tags, so a
        # multi-word query ("oauth account takeover") ranks reports that match
        # more of the terms higher instead of demanding the exact phrase.
        hay = (r["title"] + " " + r["tags"] + " " + r.get("body", "")).lower()
        for tok in {t for t in kw.lower().split() if len(t) >= 2}:
            if tok in hay: hits += 2
    if name:
        # a near-exact title match dominates: an 0.85+ recycled challenge adds
        # +8, so it floats above generic category/keyword hits.
        hits += int(round(dup_ratio(name, r["title"]) * 10))
    return (hits, r["_up"], r["_bounty"])


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--class", dest="cls", default=None, help="vuln_type/category substring")
    ap.add_argument("--category", default=None, help="alias of --class (CTF category)")
    ap.add_argument("--program", default=None)
    ap.add_argument("--keyword", default=None)
    ap.add_argument("--name", default=None,
                    help="challenge name -> duplicate detection (flags recycled challenges)")
    ap.add_argument("--top", type=int, default=8)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv[1:])
    cls = a.cls or a.category
    if not (cls or a.program or a.keyword or a.name):
        print("give at least one of --class/--category / --program / --keyword / --name", file=sys.stderr)
        return 2

    rows, kind = load(Path(a.corpus).expanduser())
    keyfn = lambda r: score(r, cls, a.program, a.keyword, a.name)
    ranked = sorted(rows, key=keyfn, reverse=True)
    ranked = [r for r in ranked if keyfn(r)[0] > 0][:a.top]

    # duplicate verdict for the top row: high-confidence recycled challenge?
    dup_flag = None
    if a.name and ranked:
        top = dup_ratio(a.name, ranked[0]["title"])
        if top >= 0.85:   dup_flag = ("DUPLICATE", top)
        elif top >= 0.60: dup_flag = ("LIKELY-RECYCLED", top)

    if a.json:
        out = [{k: r[k] for k in ("program", "title", "link", "category")}
               | {"upvotes": r["_up"], "bounty": r["_bounty"], "tags": r["tags"]}
               | ({"dup_ratio": round(dup_ratio(a.name, r["title"]), 2)} if a.name else {})
               for r in ranked]
        print(json.dumps({"duplicate": dup_flag[0] if dup_flag else None,
                          "duplicate_ratio": round(dup_flag[1], 2) if dup_flag else None,
                          "results": out} if a.name else out, indent=1))
        return 0

    q = " ".join(x for x in [f"class~{cls}" if cls else "",
                             f"program~{a.program}" if a.program else "",
                             f"kw~{a.keyword}" if a.keyword else "",
                             f"name~{a.name}" if a.name else ""] if x)
    print(f"# prior-art ({kind}): top {len(ranked)} of {len(rows)} on disk for [{q}]")
    if dup_flag:
        print(f"# >>> {dup_flag[0]} (name-title overlap {dup_flag[1]:.2f}) - "
              f"read the top writeup, this challenge is likely recycled; apply its known solution")
    for r in ranked:
        if kind == "hackerone":
            meta = f"{r['_up']:>4}↑" + (f" ${int(r['_bounty'])}" if r["_bounty"] else "")
        elif kind == "bugbounty":
            meta = f"[{r['category']}]" + (f" ${int(r['_bounty'])}" if r["_bounty"] else "")
        else:
            meta = f"[{r['category']}]"
        prog = f"[{r['program']}] " if r["program"] else ""
        dup = f"[dup {dup_ratio(a.name, r['title']):.2f}] " if a.name else ""
        print(f"  {dup}{meta}  {prog}{r['title']}  {r['link']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
