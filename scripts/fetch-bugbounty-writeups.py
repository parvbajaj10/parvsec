#!/usr/bin/env python3
"""fetch-bugbounty-writeups.py - build a JSONL corpus of real-world bug-bounty
writeups (advanced PoCs / chains) for the blackbox + whitebox lanes to retrieve.

Why: HackerOne disclosures (the other corpus) are summary-level; the deep
step-by-step PoCs live in blog/Medium writeups. This pulls them from ToS-clean,
FREE sources - no Medium Pro, no HTML scraping of the paywall:

  * RSS feeds  - Medium security publications expose full-text RSS (InfoSec
                 Write-ups `medium.com/feed/bugbountywriteup`, tag feeds, per-author
                 feeds). RSS is a published interface, not a scrape, and is not
                 paywalled.
  * MD indexes - curated GitHub catalogs of writeups (pentester.land,
                 ngalongc/bug-bounty-reference, ...) as raw markdown; we extract
                 the [title](link) references + the vuln-type from their headings.

Output is JSONL (one record per line) at <corpus>/writeups.jsonl - append-friendly,
streamable, git-diffable per row, and queried uniformly by prior-art-query.py.
Record schema: {source, title, link, vuln_type, tags, bounty?, published?}

Subcommands (all network calls via urllib, stdlib-only):
  rss        --feed URL [--source NAME] --out FILE
  md-index   --url RAW_MD_URL [--source NAME] [--section-cwe] --out FILE
  json-index --url URL [--source NAME] --out FILE   # pentester.land writeups.json
  dedup      --file FILE                   # de-duplicate by link, in place
Exit: 0 ok, 2 usage/fetch error.
"""
from __future__ import annotations
import argparse, json, re, sys, urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

UA = "Mozilla/5.0 (compatible; parvsec-prior-art/1.0; +local)"

# vuln-type inference from title/tags text - first match wins, most-specific first.
_VULN_MAP = [
    ("SSRF", ("ssrf", "server-side request forgery", "server side request")),
    ("RCE", ("remote code execution", "rce", "code execution", "command injection", "os command")),
    ("SQLi", ("sql injection", "sqli", "blind sql")),
    ("XXE", ("xxe", "xml external entity")),
    ("Deserialization", ("deserialization", "insecure deserial", "pickle", "gadget chain")),
    ("SSTI", ("ssti", "template injection")),
    ("Prototype-Pollution", ("prototype pollution",)),
    ("GraphQL", ("graphql",)),
    # impact classes before mechanism classes: "account takeover via oauth" is an
    # ATO first (more useful vuln_type for retrieval) than an OAuth writeup.
    ("AccountTakeover", ("account takeover", "ato ", "pre-account", "session fixation")),
    ("AuthBypass", ("auth bypass", "authentication bypass", "2fa bypass", "mfa bypass")),
    ("OAuth", ("oauth", "openid", "oidc", "saml")),
    ("IDOR", ("idor", "bola", "broken object level", "insecure direct object")),
    ("PrivEsc", ("privilege escalation", "privesc", "bfla", "broken function level")),
    ("CSRF", ("csrf", "cross-site request forgery")),
    ("XSS", ("xss", "cross-site scripting", "cross site scripting", "dom clobbering")),
    ("RequestSmuggling", ("request smuggling", "desync", "h2 smuggling")),
    ("CachePoisoning", ("cache poisoning", "cache deception")),
    ("PathTraversal", ("path traversal", "lfi", "directory traversal", "arbitrary file read")),
    ("FileUpload", ("file upload", "unrestricted upload")),
    ("BusinessLogic", ("business logic", "race condition", "logic flaw")),
    ("SecretLeak", ("hardcoded", "leaked key", "exposed .git", "secret exposure", "api key")),
    ("SubdomainTakeover", ("subdomain takeover",)),
    ("CORS", ("cors misconfig", "cors ")),
]


def infer_vuln(text: str) -> str:
    low = (text or "").lower()
    for label, needles in _VULN_MAP:
        if any(n in low for n in needles):
            return label
    return "Other"


def _get(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _clean(s: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", s or "")).strip()


# ---- RSS -----------------------------------------------------------------
def parse_rss(xml_bytes: bytes, source: str) -> list[dict]:
    """Parse an RSS/Atom feed into writeup records. Handles the RSS 2.0 <item>
    shape (Medium uses it) and Atom <entry> as a fallback."""
    out = []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return out
    # RSS 2.0: channel/item ; Atom: {ns}entry
    items = root.findall(".//item")
    if items:
        for it in items:
            title = _clean(_text(it, "title"))
            link = _clean(_text(it, "link"))
            cats = [_clean(c.text or "") for c in it.findall("category")]
            body = _text(it, "{http://purl.org/rss/1.0/modules/content/}encoded") or _text(it, "description")
            if title and link:
                out.append(_mk(source, title, link, cats, body))
        return out
    for it in root.findall("{http://www.w3.org/2005/Atom}entry"):
        title = _clean(_atext(it, "title"))
        link_el = it.find("{http://www.w3.org/2005/Atom}link")
        link = link_el.get("href") if link_el is not None else ""
        cats = [c.get("term", "") for c in it.findall("{http://www.w3.org/2005/Atom}category")]
        body = _atext(it, "content") or _atext(it, "summary")
        if title and link:
            out.append(_mk(source, title, link, cats, body))
    return out


def _text(el, tag):
    c = el.find(tag)
    return c.text if c is not None and c.text else ""

def _atext(el, tag):
    c = el.find("{http://www.w3.org/2005/Atom}" + tag)
    return _clean(c.text) if c is not None and c.text else ""


def _mk(source, title, link, cats, body):
    tags = [t.lower() for t in cats if t]
    vuln = infer_vuln(title + " " + " ".join(tags) + " " + _clean(body)[:400])
    rec = {"source": source, "title": title, "link": link, "vuln_type": vuln, "tags": tags}
    m = re.search(r"\$\s?([0-9][0-9,]{2,})", (title or "") + " " + _clean(body)[:200])
    if m:
        rec["bounty"] = float(m.group(1).replace(",", ""))
    return rec


# ---- Markdown index ------------------------------------------------------
_MD_LINK = re.compile(r"\[([^\]]{6,200})\]\((https?://[^)\s]+)\)")
_MD_HEAD = re.compile(r"^#{1,4}\s+(.*)$")


def parse_md_index(md_text: str, source: str, section_is_vuln: bool = True) -> list[dict]:
    """Extract [title](link) references from a markdown catalog. When
    section_is_vuln, the nearest preceding heading seeds the vuln_type
    (these repos group by bug class)."""
    out, cur_head = [], ""
    for line in md_text.splitlines():
        h = _MD_HEAD.match(line.strip())
        if h:
            cur_head = _clean(h.group(1))
            continue
        for m in _MD_LINK.finditer(line):
            title, link = _clean(m.group(1)), m.group(2)
            if "github.com" in link and "/blob/" not in link:
                continue  # skip repo/nav links, keep article links
            seed = cur_head if section_is_vuln else ""
            vuln = infer_vuln(title + " " + seed)
            out.append({"source": source, "title": title, "link": link,
                        "vuln_type": vuln, "tags": [t for t in seed.lower().split() if len(t) > 2][:4]})
    return out


# ---- pentester.land JSON index -------------------------------------------
def _money(v) -> float | None:
    """Parse a bounty from a number or a string like '$1,000' / 'P1' -> None."""
    if isinstance(v, (int, float)):
        return float(v) or None
    m = re.search(r"([0-9][0-9,]{2,})", str(v or ""))
    return float(m.group(1).replace(",", "")) if m else None


def parse_pentesterland(raw: bytes, source: str) -> list[dict]:
    """Map pentester.land's writeups.json into our records. Shape:
    {"data":[{Links:[{Title,Link}], Bugs:[class..], Programs:[..], Bounty}]}.
    A writeup can carry multiple Links; each becomes a record. vuln_type is
    inferred from the Bugs classes + title (reusing the same map as RSS), so it
    stays consistent with the rest of the corpus; Bugs+Programs seed tags."""
    try:
        obj = json.loads(raw.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return []
    items = obj.get("data", obj) if isinstance(obj, dict) else obj
    out = []
    for it in items if isinstance(items, list) else []:
        bugs = [str(b) for b in (it.get("Bugs") or []) if b]
        progs = [str(p) for p in (it.get("Programs") or []) if p]
        bounty = _money(it.get("Bounty"))
        cls_text = " ".join(bugs)
        for ln in it.get("Links") or []:
            title, link = _clean(ln.get("Title", "")), (ln.get("Link") or "").strip()
            if not (title and link):
                continue
            rec = {"source": source, "title": title, "link": link,
                   "vuln_type": infer_vuln(cls_text + " " + title),
                   "tags": [t.lower() for t in (bugs + progs) if t][:6]}
            if bounty:
                rec["bounty"] = bounty
            out.append(rec)
    return out


# ---- IO ------------------------------------------------------------------
def append_jsonl(path: Path, rows: list[dict]) -> int:
    seen = _existing_links(path)
    n = 0
    with path.open("a", encoding="utf-8") as fh:
        for r in rows:
            if r["link"] in seen:
                continue
            seen.add(r["link"])
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
            n += 1
    return n


def _existing_links(path: Path) -> set[str]:
    links = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                links.add(json.loads(line).get("link", ""))
            except json.JSONDecodeError:
                pass
    return links


def dedup_file(path: Path) -> int:
    if not path.exists():
        return 0
    seen, kept = set(), []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        if r.get("link") and r["link"] not in seen:
            seen.add(r["link"]); kept.append(r)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in kept), encoding="utf-8")
    return len(kept)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="fetch-bugbounty-writeups.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("rss"); r.add_argument("--feed", required=True)
    r.add_argument("--source", default="rss"); r.add_argument("--out", required=True)
    m = sub.add_parser("md-index"); m.add_argument("--url", required=True)
    m.add_argument("--source", default="md-index"); m.add_argument("--out", required=True)
    m.add_argument("--no-section-cwe", action="store_true")
    j = sub.add_parser("json-index")
    j.add_argument("--url", default="https://pentester.land/writeups.json")
    j.add_argument("--source", default="pentesterland"); j.add_argument("--out", required=True)
    d = sub.add_parser("dedup"); d.add_argument("--file", required=True)
    a = ap.parse_args(argv[1:])

    if a.cmd == "dedup":
        print(f"deduped -> {dedup_file(Path(a.file))} unique rows")
        return 0
    try:
        raw = _get(a.feed if a.cmd == "rss" else a.url)
    except Exception as exc:
        print(f"fetch failed: {exc}", file=sys.stderr)
        return 2
    if a.cmd == "rss":
        rows = parse_rss(raw, a.source)
    elif a.cmd == "json-index":
        rows = parse_pentesterland(raw, a.source)
    else:
        rows = parse_md_index(raw.decode("utf-8", "replace"), a.source, not a.no_section_cwe)
    out = Path(a.out); out.parent.mkdir(parents=True, exist_ok=True)
    added = append_jsonl(out, rows)
    print(f"{a.cmd}: parsed {len(rows)} rows from {a.source}, appended {added} new -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
