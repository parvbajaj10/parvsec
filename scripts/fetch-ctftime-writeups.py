#!/usr/bin/env python3
"""fetch-ctftime-writeups.py - grow parvsec's CTF prior-art corpus from CTFtime.

CTFtime has no bulk writeup API, so this politely scrapes the HTML writeup
listing (https://ctftime.org/writeups?page=N). Each listing page carries ~30
writeups newest-first, and every row already exposes the event, the task title,
the task tags, and the internal writeup URL (/writeup/<id>) - so one request
harvests ~30 writeups instead of one. The stored `link` is a CTFtime writeup
URL by default (fetchable on demand by the retrieval layer); with
--resolve-external each writeup page is opened to pull the real "Original
writeup" URL (1 extra request per writeup - much slower, off by default).

Rows are appended to <corpus>/index.csv in the EXISTING schema used by
build-prior-art-index.py and prior-art-query.py:

    category,title,link,tags

`category` is mapped from the task's CTFtime tags onto parvsec's taxonomy
(web, pwn, crypto, reverse, forensics, misc, osint, cloud, ai-ml, blockchain,
active-directory, hardware, mobile, misc-jail); unknown -> misc. External-URL
rows coexist with local-file rows; the retrieval layer returns whichever link
it finds and fetches on demand.

Good-citizen behaviour:
  * honors /robots.txt (Disallow rules + Crawl-delay) for our User-Agent;
    the effective delay is max(--delay, robots Crawl-delay) so we never crawl
    faster than the site asks (CTFtime asks for 10s).
  * descriptive User-Agent, identity encoding.
  * exponential backoff on 429/5xx; a hard/repeated 429 STOPS the run and tells
    you to fall back to repo aggregation (scripts/install-prior-art.sh).
  * bounded + resumable: --max-pages, --start-page, --since-year, --state-file.
    Dedup is against the existing index (by writeup id and by title+link), so
    re-running only appends genuinely new writeups.

Usage:
    fetch-ctftime-writeups.py --corpus ~/.parvsec/prior-art/ctf-writeups \\
        [--max-pages 100] [--start-page 1] [--since-year 2018] \\
        [--delay 10] [--retries 4] [--resolve-external] [--dry-run]
Exit: 0 ok, 2 usage/corpus error, 3 stopped early on a hard rate-limit/block.
"""
from __future__ import annotations
import argparse
import csv
import html as _html
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from collections import Counter
from urllib.parse import urljoin

BASE = "https://ctftime.org"
LISTING = BASE + "/writeups?page={page}"
UA = ("parvsec-prior-art-bot/1.0 (+https://github.com/parvbajaj10/parvsec; "
      "personal CTF-writeup research; contact via repo issues)")

# ---- CTFtime tag -> parvsec category taxonomy -----------------------------
# CTFtime task tags are free-form; map the common ones. First category with a
# matching tag wins, in this priority order (most specific / rarer first so a
# writeup tagged both "web" and "blockchain" lands in blockchain).
CATEGORY_TAGS = {
    "blockchain": {"blockchain", "web3", "smartcontract", "smartcontracts",
                   "solidity", "ethereum", "evm", "defi", "crypto-currency",
                   "cryptocurrency", "bitcoin", "nft", "starknet", "move",
                   "cairo", "consensus"},
    "ai-ml": {"ai", "ml", "aiml", "ai-ml", "ai-security", "aisec", "llm", "llm-security",
              "ml-security", "mlsec", "machinelearning", "machine-learning", "gpt",
              "prompt", "promptinjection", "prompt-injection", "jailbreak", "genai",
              "chatbot", "agent", "rag", "guardrail", "adversarial", "adversarial-ml",
              "model-extraction", "membership-inference", "data-poisoning", "poisoning",
              "neuralnetwork", "tensorflow", "pytorch", "onnx", "safetensors", "pickle"},
    "active-directory": {"activedirectory", "active-directory", "ad", "kerberos",
                         "kerberoast", "ntlm", "ldap", "domaincontroller",
                         "bloodhound", "impacket", "windows-ad"},
    "hardware": {"hardware", "hw", "rf", "sdr", "radio", "embedded", "iot",
                 "electronics", "firmware", "sidechannel", "side-channel",
                 "glitch", "uart", "jtag", "i2c", "spi", "fault-injection",
                 "power-analysis", "ics", "scada", "plc", "can-bus", "fpga",
                 "verilog", "circuit"},
    "mobile": {"mobile", "android", "ios", "apk", "mobileapp", "smali", "dex",
               "frida", "flutter", "react-native", "jadx"},
    "cloud": {"cloud", "aws", "azure", "gcp", "kubernetes", "k8s", "docker",
              "devops", "container", "serverless", "lambda", "s3", "iam",
              "terraform", "cicd", "ci-cd", "eks", "gke"},
    "osint": {"osint", "recon", "geoguessr", "geolocation", "geoint", "sigint",
              "reconnaissance", "socmint", "investigation"},
    "misc-jail": {"jail", "pyjail", "sandbox", "escape", "sandbox-escape",
                  "esolang", "esoteric", "bashjail", "shell", "restricted-shell"},
    "network": {"network", "networking", "network-security", "netsec", "protocol",
                "traffic", "traffic-analysis", "packet", "packet-analysis", "mitm",
                "arp", "dns-tunnel", "tunneling", "snmp", "modbus", "ics-network",
                "scapy", "nmap", "port-scan", "network-services", "smb", "netcat"},
    "forensics": {"forensics", "forensic", "forensik", "pcap", "network-forensics",
                  "memory", "memory-forensics", "volatility", "disk", "stego",
                  "steganography", "steg", "recovery", "wireshark"},
    "reverse": {"reverse", "reversing", "rev", "re", "reverseengineering",
                "reverse-engineering", "reverse_engineering", "disassembly",
                "decompilation", "unpacking", "obfuscation", "angr", "ghidra"},
    "pwn": {"pwn", "pwnable", "binary", "binaryexploitation", "binary-exploitation",
            "binexp", "exploitation", "exploit", "rop", "heap", "bof",
            "buffer-overflow", "bufferoverflow", "shellcode", "format-string",
            "formatstring", "use-after-free", "uaf", "kernel", "kernelpwn",
            "memory-corruption", "stack"},
    "crypto": {"crypto", "cryptography", "cryptografia", "cryptographie", "rsa",
               "aes", "ecc", "ecdsa", "elliptic", "hash", "diffiehellman",
               "lattice", "lll", "pqc", "post-quantum", "xor", "cipher",
               "classical-crypto", "block-cipher", "stream-cipher", "prng"},
    "web": {"web", "websec", "web-security", "webexploitation", "web-exploitation",
            "xss", "sqli", "sql-injection", "sqlinjection", "ssrf", "ssti",
            "jwt", "php", "http", "nodejs", "node", "graphql", "cors",
            "prototype-pollution", "deserialization", "xxe", "lfi", "rfi",
            "request-smuggling", "csrf", "webcache", "flask", "django",
            "spring", "webapp"},
}
# generic labels that never carry category / are noise
GENERIC_TAGS = {"writeup", "ctf", "task", "challenge", "misc", "miscellaneous",
                "easy", "medium", "hard", "beginner", "warmup", "sanity",
                "programming", "ppc", "coding", "trivia", "other", "general"}
# priority order for resolving multi-tag rows (rarer first)
PRIORITY = ["blockchain", "ai-ml", "active-directory", "hardware", "mobile",
            "cloud", "osint", "misc-jail", "network", "forensics", "reverse",
            "pwn", "crypto", "web"]


def norm_tag(t: str) -> str:
    return re.sub(r"[^a-z0-9+]+", "", t.strip().lower())


def map_category(tags: list[str]) -> str:
    norm = {norm_tag(t) for t in tags}
    for cat in PRIORITY:
        if norm & CATEGORY_TAGS[cat]:
            return cat
    return "misc"


# ---- robots.txt ------------------------------------------------------------
class Robots:
    def __init__(self, disallow: list[str], crawl_delay: float):
        self.disallow = disallow
        self.crawl_delay = crawl_delay

    def allowed(self, path: str) -> bool:
        return not any(path.startswith(d) for d in self.disallow if d)


def fetch_robots(opener, timeout: float) -> Robots:
    """Parse the Disallow + Crawl-delay lines that apply to '*' (our UA never
    matches a named bot). Fail-open with a conservative 10s delay on error."""
    disallow, crawl = [], 10.0
    try:
        req = urllib.request.Request(BASE + "/robots.txt", headers={"User-Agent": UA})
        txt = opener.open(req, timeout=timeout).read().decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001
        print(f"[robots] could not fetch robots.txt ({e}); assuming 10s delay",
              file=sys.stderr)
        return Robots([], 10.0)
    applies = False
    for line in txt.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        key, _, val = line.partition(":")
        key, val = key.strip().lower(), val.strip()
        if key == "user-agent":
            applies = (val == "*")
        elif applies and key == "disallow" and val:
            disallow.append(val)
        elif applies and key == "crawl-delay" and val:
            try:
                crawl = float(val)
            except ValueError:
                pass
    return Robots(disallow, crawl)


# ---- HTTP with backoff -----------------------------------------------------
class HardBlock(Exception):
    """Repeated 429/hard block - stop and fall back to repo aggregation."""


def get(opener, url: str, *, delay: float, retries: int, timeout: float) -> str:
    """GET with polite pacing + exponential backoff on 429/5xx."""
    attempt = 0
    while True:
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": UA, "Accept-Encoding": "identity",
                              "Accept": "text/html"})
            with opener.open(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt < retries:
                back = max(delay, 15.0) * (2 ** attempt)
                print(f"[http] {e.code} on {url}; backoff {back:.0f}s "
                      f"(attempt {attempt + 1}/{retries})", file=sys.stderr)
                time.sleep(back)
                attempt += 1
                continue
            if e.code == 429:
                raise HardBlock(f"429 after {retries} retries on {url}") from e
            raise
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt < retries:
                back = max(delay, 10.0) * (2 ** attempt)
                print(f"[http] {e} on {url}; backoff {back:.0f}s", file=sys.stderr)
                time.sleep(back)
                attempt += 1
                continue
            raise


# ---- parsing ---------------------------------------------------------------
ROW_RE = re.compile(r"<tr[^>]*>(.*?)</tr>", re.S)
EVENT_RE = re.compile(r'<a href="/event/(\d+)">([^<]*)</a>')
TASK_RE = re.compile(r'<a href="/task/(\d+)">([^<]*)</a>')
WU_RE = re.compile(r'<a href="/writeup/(\d+)">')
LABEL_RE = re.compile(r'<span class="label label-info">([^<]+)</span>')
NEXT_RE = re.compile(r'href="\?page=(\d+)"')
EXT_RE = re.compile(
    r'<a[^>]+href="(https?://[^"]+)"[^>]*rel="nofollow[^"]*"[^>]*>\s*Original writeup',
    re.I)
EVENT_YEAR_RE = re.compile(r'Date:\s*.*?(\b20\d{2}\b)', re.S)


def clean(s: str) -> str:
    return _html.unescape(re.sub(r"\s+", " ", s)).strip()


def parse_listing(html: str) -> tuple[list[dict], bool]:
    """Return (rows, has_next). Each row: event_id/name, task_id/title, tags,
    writeup_id."""
    rows = []
    for tr in ROW_RE.findall(html):
        ev = EVENT_RE.search(tr)
        tk = TASK_RE.search(tr)
        wu = WU_RE.search(tr)
        if not (ev and tk and wu):
            continue
        labels = [clean(x) for x in LABEL_RE.findall(tr)]
        rows.append({
            "event_id": ev.group(1),
            "event": clean(ev.group(2)),
            "task_id": tk.group(1),
            "title": clean(tk.group(2)),
            "writeup_id": wu.group(1),
            "labels": labels,
        })
    pages = [int(p) for p in NEXT_RE.findall(html)]
    return rows, bool(pages)


def filter_tags(labels: list[str], event: str) -> list[str]:
    """Drop generic labels + the event-name slug; keep the meaningful tags."""
    ev_slug = norm_tag(event)
    out = []
    for lab in labels:
        n = norm_tag(lab)
        if not n or n in GENERIC_TAGS:
            continue
        if ev_slug and (n == ev_slug or (len(n) > 4 and n in ev_slug)):
            continue
        if lab not in out:
            out.append(lab)
    return out[:6]


def resolve_external(opener, wu_id: str, **kw) -> str | None:
    try:
        html = get(opener, f"{BASE}/writeup/{wu_id}", **kw)
    except HardBlock:
        raise
    except Exception:  # noqa: BLE001
        return None
    m = EXT_RE.search(html)
    return m.group(1) if m else None


def resolve_event_year(opener, cache: dict, ev_id: str, **kw) -> int | None:
    if ev_id in cache:
        return cache[ev_id]
    year = None
    try:
        html = get(opener, f"{BASE}/event/{ev_id}/", **kw)
        m = EVENT_YEAR_RE.search(html)
        if m:
            year = int(m.group(1))
    except HardBlock:
        raise
    except Exception:  # noqa: BLE001
        year = None
    cache[ev_id] = year
    return year


# ---- existing-index dedup --------------------------------------------------
def load_existing(index_path: Path) -> tuple[set, set]:
    """Return (seen_pairs{(title,link)}, seen_wids{writeup_id})."""
    pairs, wids = set(), set()
    if not index_path.exists():
        return pairs, wids
    with index_path.open(encoding="utf-8", errors="replace") as fh:
        for r in csv.DictReader(fh):
            link = (r.get("link") or "").strip()
            pairs.add(((r.get("title") or "").strip(), link))
            m = re.search(r"/writeup/(\d+)", link)
            if m:
                wids.add(m.group(1))
    return pairs, wids


# ---- state (resume) --------------------------------------------------------
def load_state(p: Path) -> dict:
    try:
        return json.loads(p.read_text())
    except Exception:  # noqa: BLE001
        return {}


def save_state(p: Path, state: dict) -> None:
    try:
        p.write_text(json.dumps(state))
    except Exception:  # noqa: BLE001
        pass


def main(argv) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus", required=True,
                    help="ctf-writeups dir holding index.csv")
    ap.add_argument("--out", default=None, help="override index.csv path")
    ap.add_argument("--max-pages", type=int, default=50,
                    help="listing pages to fetch this run (bound)")
    ap.add_argument("--start-page", type=int, default=None,
                    help="first page (default: resume from state, else 1)")
    ap.add_argument("--since-year", type=int, default=None,
                    help="skip writeups from events older than this year "
                         "(resolves event dates - slower, extra requests)")
    ap.add_argument("--delay", type=float, default=10.0,
                    help="seconds between requests (floored by robots Crawl-delay)")
    ap.add_argument("--retries", type=int, default=4)
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--resolve-external", action="store_true",
                    help="visit each writeup page to store the real external URL "
                         "(1 extra request per writeup - much slower)")
    ap.add_argument("--ignore-robots", action="store_true",
                    help="do not fetch/apply robots.txt (NOT recommended)")
    ap.add_argument("--dry-run", action="store_true",
                    help="parse + report, do not write index.csv")
    a = ap.parse_args(argv[1:])

    corpus = Path(a.corpus).expanduser()
    if not corpus.is_dir():
        print(f"corpus not a dir: {corpus}", file=sys.stderr)
        return 2
    index_path = Path(a.out) if a.out else corpus / "index.csv"
    state_path = corpus / ".ctftime-state.json"

    opener = urllib.request.build_opener()

    # robots + effective delay
    if a.ignore_robots:
        robots = Robots([], 0.0)
        eff_delay = a.delay
    else:
        robots = fetch_robots(opener, a.timeout)
        eff_delay = max(a.delay, robots.crawl_delay)
        if not robots.allowed("/writeups"):
            print("[robots] /writeups is Disallowed - refusing to scrape; "
                  "fall back to scripts/install-prior-art.sh", file=sys.stderr)
            return 3
    print(f"[cfg] effective delay {eff_delay:.0f}s "
          f"(robots crawl-delay {robots.crawl_delay:.0f}s, --delay {a.delay:.0f}s)",
          file=sys.stderr)
    time.sleep(0)  # robots.txt already counted as our first request

    seen_pairs, seen_wids = load_existing(index_path)
    print(f"[cfg] {len(seen_wids)} CTFtime writeups already in index; "
          f"{len(seen_pairs)} total rows", file=sys.stderr)

    state = load_state(state_path)
    start = a.start_page if a.start_page is not None else int(state.get("last_page", 0)) + 1
    if start < 1:
        start = 1
    end = start + a.max_pages - 1
    kw = dict(delay=eff_delay, retries=a.retries, timeout=a.timeout)
    year_cache: dict = {}

    total_new = 0
    added_cats = Counter()
    ext_resolved = 0
    stopped = None
    page = start
    first_request = True

    # Per-page flush: rows are written to disk after each page and ONLY THEN is
    # the resume state advanced, so a crash/kill never loses scraped rows or
    # skips them on resume.
    header_needed = not a.dry_run and (
        not index_path.exists() or index_path.stat().st_size == 0)

    def flush(rows: list[dict]) -> None:
        nonlocal header_needed
        if a.dry_run or not rows:
            return
        with index_path.open("a", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=["category", "title", "link", "tags"])
            if header_needed:
                w.writeheader()
                header_needed = False
            w.writerows(rows)

    try:
        while page <= end:
            url = LISTING.format(page=page)
            if not robots.allowed("/writeups"):
                break
            if not first_request:
                time.sleep(eff_delay)
            first_request = False
            html = get(opener, url, **kw)
            rows, has_next = parse_listing(html)
            if not rows:
                print(f"[page {page}] no rows - end of listings", file=sys.stderr)
                break
            page_rows: list[dict] = []
            for r in rows:
                if r["writeup_id"] in seen_wids:
                    continue
                if a.since_year is not None:
                    time.sleep(eff_delay)
                    yr = resolve_event_year(opener, year_cache, r["event_id"], **kw)
                    if yr is not None and yr < a.since_year:
                        continue
                tags = filter_tags(r["labels"], r["event"])
                category = map_category(r["labels"])
                link = f"{BASE}/writeup/{r['writeup_id']}"
                if a.resolve_external:
                    time.sleep(eff_delay)
                    ext = resolve_external(opener, r["writeup_id"], **kw)
                    if ext:
                        link = ext
                        ext_resolved += 1
                title = f"{r['title']} [{r['event']}]"[:200]
                pair = (title, link)
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                seen_wids.add(r["writeup_id"])
                page_rows.append({"category": category, "title": title,
                                  "link": link, "tags": " ".join(tags)})
                added_cats[category] += 1
            flush(page_rows)                 # write rows BEFORE advancing state
            total_new += len(page_rows)
            print(f"[page {page}] {len(rows)} rows, {len(page_rows)} new "
                  f"(running total {total_new})", file=sys.stderr)
            state["last_page"] = page
            if not a.dry_run:
                save_state(state_path, state)
            if not has_next:
                print(f"[page {page}] no next page - done", file=sys.stderr)
                break
            page += 1
    except HardBlock as e:
        stopped = str(e)
        print(f"[STOP] hard rate-limit/block: {e}\n"
              f"       CTFtime is rate-limiting hard. Stopping this path.\n"
              f"       Fall back to repo aggregation: "
              f"PARVSEC_PRIOR_ART_FULL=1 scripts/install-prior-art.sh",
              file=sys.stderr)
    except KeyboardInterrupt:
        stopped = "interrupted"
        print("\n[STOP] interrupted - rows already flushed per page", file=sys.stderr)

    last_done = int(state.get("last_page", start - 1))
    print(f"\n== CTFtime scrape complete ==")
    print(f"pages {start}..{last_done}  |  new writeups: {total_new}"
          + (f"  |  external URLs resolved: {ext_resolved}" if a.resolve_external else "")
          + ("  |  DRY-RUN (nothing written)" if a.dry_run else ""))
    for c, n in added_cats.most_common():
        print(f"  {c:>16}: {n}")
    if total_new and not a.dry_run:
        print(f"appended -> {index_path}")
    if stopped:
        print(f"stopped early: {stopped}")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
