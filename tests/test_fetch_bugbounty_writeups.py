"""Tests for scripts/fetch-bugbounty-writeups.py - the pure parsing/IO paths
(RSS, markdown-index, vuln inference, JSONL dedup). No network."""
from __future__ import annotations
import importlib.util, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("fbw", ROOT / "scripts" / "fetch-bugbounty-writeups.py")
fbw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fbw)


def test_infer_vuln():
    assert fbw.infer_vuln("Blind SSRF to metadata") == "SSRF"
    assert fbw.infer_vuln("Account takeover via OAuth") == "AccountTakeover"  # ATO wins (listed first)
    assert fbw.infer_vuln("GraphQL batching flaw") == "GraphQL"
    assert fbw.infer_vuln("just a random note") == "Other"


RSS = b"""<?xml version="1.0"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/">
<channel>
  <item>
    <title>Chaining SSRF to RCE for $10,000</title>
    <link>https://medium.com/x/ssrf-rce</link>
    <category>ssrf</category><category>rce</category>
    <content:encoded>We found a blind SSRF ... escalated to remote code execution.</content:encoded>
  </item>
  <item>
    <title>An IDOR in the billing API</title>
    <link>https://medium.com/x/idor</link>
    <description>Broken object level authorization.</description>
  </item>
</channel></rss>"""


def test_parse_rss_extracts_records():
    rows = fbw.parse_rss(RSS, "InfoSecWriteups")
    assert len(rows) == 2
    a = rows[0]
    assert a["title"].startswith("Chaining SSRF")
    assert a["link"] == "https://medium.com/x/ssrf-rce"
    assert a["source"] == "InfoSecWriteups"
    assert a["vuln_type"] == "SSRF"          # first match in map
    assert a["bounty"] == 10000.0            # $10,000 parsed
    assert "ssrf" in a["tags"]
    assert rows[1]["vuln_type"] == "IDOR"


ATOM = b"""<?xml version="1.0"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <title>SAML signature wrapping</title>
    <link href="https://blog/saml"/>
    <category term="saml"/>
    <summary>XML signature wrapping bypass.</summary>
  </entry>
</feed>"""


def test_parse_atom_fallback():
    rows = fbw.parse_rss(ATOM, "blog")
    assert len(rows) == 1 and rows[0]["link"] == "https://blog/saml"


MD = """# SSRF
- [Blind SSRF in image proxy](https://medium.com/a/1) by someone
- [SSRF to cloud metadata](https://blog.example/2)

## Cross-Site Scripting
Some intro text.
[Stored XSS in comments](https://medium.com/a/3)
[nav](https://github.com/org/repo)
"""


def test_parse_md_index_uses_headings_for_vuln():
    rows = fbw.parse_md_index(MD, "ngalongc")
    links = {r["link"]: r for r in rows}
    # the github nav link (no /blob/) is skipped
    assert "https://github.com/org/repo" not in links
    assert len(rows) == 3
    assert links["https://blog.example/2"]["vuln_type"] == "SSRF"     # under # SSRF heading
    assert links["https://medium.com/a/3"]["vuln_type"] == "XSS"      # under ## XSS heading


def test_append_jsonl_dedups_by_link(tmp_path):
    out = tmp_path / "writeups.jsonl"
    rows = [{"source": "s", "title": "t1", "link": "L1", "vuln_type": "SSRF", "tags": []},
            {"source": "s", "title": "t2", "link": "L2", "vuln_type": "XSS", "tags": []}]
    assert fbw.append_jsonl(out, rows) == 2
    # re-appending the same links adds nothing
    assert fbw.append_jsonl(out, rows) == 0
    assert fbw.append_jsonl(out, [{"source": "s", "title": "t3", "link": "L3", "vuln_type": "RCE", "tags": []}]) == 1
    assert len(out.read_text().strip().splitlines()) == 3


PL = ('{"data":['
      '{"Links":[{"Title":"Chaining an IDOR to full account takeover","Link":"https://blog/a"}],'
      '"Bugs":["IDOR","Account takeover"],"Programs":["Acme"],"Bounty":"$1,500"},'
      '{"Links":[{"Title":"Blind SSRF write-up","Link":"https://blog/b"},'
      '{"Title":"SSRF part 2","Link":"https://blog/c"}],'
      '"Bugs":["SSRF"],"Programs":["Shopify"],"Bounty":""}'
      ']}').encode()


def test_parse_pentesterland_maps_fields():
    rows = fbw.parse_pentesterland(PL, "pentesterland")
    # 3 links across 2 writeups -> 3 records
    assert len(rows) == 3
    a = rows[0]
    assert a["link"] == "https://blog/a"
    assert a["vuln_type"] == "AccountTakeover"   # Bugs+title inferred, impact wins
    assert a["bounty"] == 1500.0                  # "$1,500" parsed
    assert "acme" in a["tags"]
    # second writeup's two links both captured, no bounty key when empty
    b = [r for r in rows if r["link"] == "https://blog/c"][0]
    assert b["vuln_type"] == "SSRF" and "bounty" not in b


def test_money_parser():
    assert fbw._money(500) == 500.0
    assert fbw._money("$1,000") == 1000.0
    assert fbw._money("P1") is None
    assert fbw._money("") is None
    assert fbw._money(0) is None


def test_dedup_file(tmp_path):
    out = tmp_path / "w.jsonl"
    out.write_text(
        json.dumps({"link": "A", "title": "1"}) + "\n" +
        json.dumps({"link": "A", "title": "1-dup"}) + "\n" +
        json.dumps({"link": "B", "title": "2"}) + "\n", encoding="utf-8")
    assert fbw.dedup_file(out) == 2
    links = [json.loads(l)["link"] for l in out.read_text().splitlines()]
    assert links == ["A", "B"]
