#!/usr/bin/env python3
"""ctf-evidence.py - a per-run cross-level clue index for meta-puzzle CTFs.

Progressive wargames and multi-stage CTFs constantly reuse earlier evidence: a
value hidden in level 2's EXIF is the key to level 10; level 4's clue names the
passphrase for level 16. Without an index, each level re-mines every prior asset
from scratch (a real tax on venatus - L10's pastebin id was "previously
overlooked" and cost a hint). This is the shared, greppable index of every clue
extracted so far.

The solver APPENDS a record for every clue it pulls out of an asset (an EXIF
field, an HTML comment, a coordinate, a URL fragment, a passphrase), marking
whether it has been USED yet. Before mining an asset from raw, the solver QUERIES
this index first - an unused clue that matches the current level is the answer
sitting in plain sight.

Scope + hygiene: this file lives INSIDE the run workdir alongside the downloaded
challenge assets (same trust level). It legitimately holds clue values, because a
meta-puzzle needs the actual earlier value to solve the later level. It is
ephemeral working state: NEVER copy it into state.json, a finding, a report, or
the prior-art corpus (those must stay secret-free). It is per-run and disposable.

Usage:
  add   --file F --level N --kind KIND --field NAME --value V [--note ...] [--used]
  query --file F [--keyword K] [--kind KIND] [--level N] [--unused-only]
  list  --file F [--unused-only]
Kinds (free-form, these are the common ones):
  exif metadata comment coord url creds passphrase hex b64 asset hint text other
Exit: 0 ok (query/list print matches; 'add' confirms), 2 usage error.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path


def _read(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def cmd_add(a) -> int:
    path = Path(a.file)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = _read(path)
    rec = {
        "id": len(rows) + 1,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "level": a.level,
        "kind": a.kind,
        "field": a.field,
        "value": a.value,
        "note": a.note or "",
        "used": bool(a.used),
    }
    # De-dupe: same (level, field, value) is not appended twice.
    for r in rows:
        if (str(r.get("level")) == str(a.level)
                and r.get("field") == a.field
                and r.get("value") == a.value):
            print(f"ctf-evidence: already indexed (id {r['id']}): "
                  f"L{a.level} {a.field}", file=sys.stderr)
            return 0
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"ctf-evidence: indexed clue id {rec['id']} "
          f"(L{a.level} {a.kind}:{a.field}{'  UNUSED' if not rec['used'] else ''})")
    return 0


def _match(rows: list[dict], keyword=None, kind=None, level=None,
           unused_only=False) -> list[dict]:
    kw = (keyword or "").lower()
    out = []
    for r in rows:
        if unused_only and r.get("used"):
            continue
        if kind and r.get("kind") != kind:
            continue
        if level is not None and str(r.get("level")) != str(level):
            continue
        if kw:
            hay = " ".join(str(r.get(k, "")) for k in
                           ("field", "value", "note", "kind")).lower()
            if kw not in hay:
                continue
        out.append(r)
    return out


def cmd_query(a) -> int:
    rows = _read(Path(a.file))
    hits = _match(rows, a.keyword, a.kind, a.level, a.unused_only)
    if not hits:
        print("ctf-evidence: no matching clues "
              "(mine the asset fresh, then `add` what you find)")
        return 0
    print(f"# {len(hits)} clue(s):")
    for r in hits:
        tag = "" if r.get("used") else "  <-- UNUSED"
        print(f"  id{r['id']} L{r['level']} [{r['kind']}] {r['field']} = "
              f"{r['value']}{tag}")
        if r.get("note"):
            print(f"       note: {r['note']}")
    return 0


def cmd_list(a) -> int:
    a.keyword = a.kind = a.level = None
    return cmd_query(a)


def cmd_mark_used(a) -> int:
    path = Path(a.file)
    rows = _read(path)
    changed = False
    for r in rows:
        if str(r.get("id")) == str(a.id):
            r["used"] = True
            changed = True
    if not changed:
        print(f"ctf-evidence: no clue with id {a.id}", file=sys.stderr)
        return 2
    path.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows)
                    + "\n", encoding="utf-8")
    print(f"ctf-evidence: marked clue id {a.id} used")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="ctf-evidence.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pa = sub.add_parser("add")
    pa.add_argument("--file", required=True)
    pa.add_argument("--level", required=True)
    pa.add_argument("--kind", default="other")
    pa.add_argument("--field", required=True)
    pa.add_argument("--value", required=True)
    pa.add_argument("--note", default="")
    pa.add_argument("--used", action="store_true")
    pa.set_defaults(func=cmd_add)

    pq = sub.add_parser("query")
    pq.add_argument("--file", required=True)
    pq.add_argument("--keyword", default=None)
    pq.add_argument("--kind", default=None)
    pq.add_argument("--level", default=None)
    pq.add_argument("--unused-only", action="store_true")
    pq.set_defaults(func=cmd_query)

    pl = sub.add_parser("list")
    pl.add_argument("--file", required=True)
    pl.add_argument("--unused-only", action="store_true")
    pl.set_defaults(func=cmd_list)

    pm = sub.add_parser("mark-used")
    pm.add_argument("--file", required=True)
    pm.add_argument("--id", required=True)
    pm.set_defaults(func=cmd_mark_used)

    a = ap.parse_args(argv[1:])
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
