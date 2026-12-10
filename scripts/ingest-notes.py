#!/usr/bin/env python3
"""ingest-notes.py - turn a markdown notes tree (an Obsidian vault, a CPTS/OSCP
field manual, personal writeups) into a queryable JSONL retrieval corpus.

The point is to use a big personal knowledge base WITHOUT filling context: the
index stores only title + tags + a short excerpt + the LOCAL PATH per note, so
prior-art-query.py returns the top-K relevant notes and the agent Reads the 1-2
it needs on demand. Thousands of notes stay on disk; a handful enter context.

The corpus is PERSONAL/proprietary - it is written under ~/.parvsec (local, never
committed) and stores excerpts as pointers into the user's own files, not copies.

Each record: {source, title, link (abs path), vuln_type (category), tags, excerpt}.
Category + tags come from the folder path, YAML frontmatter tags, and the note's
headings, so keyword search hits even when the title is terse.

Usage:
  ingest-notes.py --dir "<notes root>" --source <name> --out <writeups.jsonl>
    [--max-excerpt 500]
Exit: 0 ok, 2 usage error.
"""
from __future__ import annotations
import argparse, json, re, sys
from pathlib import Path

_SKIP_DIRS = {".obsidian", ".git", ".trash", "node_modules", "Images", "images",
              "assets", "attachments", ".smt attachments"}
_FRONT = re.compile(r"^---\n(.*?)\n---\n", re.S)
_H1 = re.compile(r"^#\s+(.+)$", re.M)
_H2 = re.compile(r"^#{2,3}\s+(.+)$", re.M)
_WIKILINK = re.compile(r"\[\[([^\]|#]+)")
_TAG = re.compile(r"(?:^|\s)#([A-Za-z][A-Za-z0-9_/-]{1,40})")


def _strip_md(s: str) -> str:
    s = re.sub(r"```.*?```", " ", s, flags=re.S)      # code fences
    s = re.sub(r"!?\[[^\]]*\]\([^)]*\)", " ", s)       # links/images
    s = re.sub(r"[#>*_`~|-]+", " ", s)                 # md punctuation
    s = re.sub(r"\s+", " ", s)
    return s.strip()


def _frontmatter_tags(fm: str) -> list[str]:
    tags = []
    m = re.search(r"(?im)^tags:\s*(.+)$", fm)
    if m:
        tags += re.split(r"[,\s]+", m.group(1).strip("[]"))
    for line in re.findall(r"(?m)^\s*-\s*(.+)$", fm):
        if len(line) < 40:
            tags.append(line.strip())
    return [t.strip().lstrip("#") for t in tags if t.strip()]


def distill_note(path: Path, root: Path, source: str, max_excerpt: int) -> dict | None:
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if not raw.strip():
        return None
    fm = ""
    m = _FRONT.match(raw)
    body = raw
    if m:
        fm = m.group(1); body = raw[m.end():]
    h1 = _H1.search(body)
    title = (h1.group(1).strip() if h1 else path.stem).strip()
    rel = path.relative_to(root)
    folders = [p for p in rel.parts[:-1]]
    category = folders[0] if folders else "notes"
    # tags: folder path tokens + frontmatter tags + wikilinks + section headings
    tags = set(_frontmatter_tags(fm))
    tags |= {t for f in folders for t in re.split(r"[^A-Za-z0-9]+", f) if len(t) > 2}
    tags |= {w.strip() for w in _WIKILINK.findall(body)[:8]}
    tags |= {t for t in _TAG.findall(raw)[:12]}
    tags |= {h.strip() for h in _H2.findall(body)[:10]}
    excerpt = _strip_md(body)[:max_excerpt]
    return {
        "source": source,
        "title": title,
        "link": str(path),
        "vuln_type": _clean_cat(category),
        "tags": sorted({t.lower() for t in tags if 2 < len(t) < 40})[:24],
        "excerpt": excerpt,
    }


def _clean_cat(c: str) -> str:
    return re.sub(r"[^\w &+-]", "", c).strip() or "notes"


def walk(root: Path):
    for p in root.rglob("*"):
        if p.is_dir():
            continue
        if p.suffix.lower() not in (".md", ".markdown"):
            continue
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        yield p


def _existing_links(path: Path) -> set[str]:
    out = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                out.add(json.loads(line).get("link", ""))
            except json.JSONDecodeError:
                pass
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="ingest-notes.py")
    ap.add_argument("--dir", required=True)
    ap.add_argument("--source", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-excerpt", type=int, default=500)
    a = ap.parse_args(argv[1:])
    root = Path(a.dir).expanduser()
    if not root.is_dir():
        print(f"ingest-notes: not a directory: {root}", file=sys.stderr)
        return 2
    out = Path(a.out); out.parent.mkdir(parents=True, exist_ok=True)
    seen = _existing_links(out)
    added = 0
    with out.open("a", encoding="utf-8") as fh:
        for p in walk(root):
            rec = distill_note(p, root, a.source, a.max_excerpt)
            if rec and rec["link"] not in seen:
                seen.add(rec["link"])
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                added += 1
    print(f"ingest-notes: indexed {added} notes from {a.source} -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
