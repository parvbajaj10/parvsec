"""Tests for scripts/prior-art-query.py - the report-retrieval layer."""
from __future__ import annotations
import subprocess, sys, json
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "prior-art-query.py"

def _corpus(tmp_path):
    d = tmp_path / "hackerone"; d.mkdir()
    (d / "data.csv").write_text(
        "program,title,link,upvotes,bounty,vuln_type\n"
        "Shopify,SSRF to root,hackerone.com/reports/1,580,0,Server-Side Request Forgery (SSRF)\n"
        "Dropbox,SSRF to AWS keys,hackerone.com/reports/2,360,4913,Server-Side Request Forgery (SSRF)\n"
        "Starbucks,Account Takeover via IDOR,hackerone.com/reports/3,259,0,Insecure Direct Object Reference (IDOR)\n"
        "Acme,Minor XSS,hackerone.com/reports/4,5,0,Cross-site Scripting (XSS)\n",
        encoding="utf-8")
    return d

def run(*a):
    return subprocess.run([sys.executable, str(SCRIPT), *a],
                          capture_output=True, text=True)

def test_class_filter_ranked_by_upvotes(tmp_path):
    c = _corpus(tmp_path)
    r = run("--corpus", str(c), "--class", "SSRF", "--json")
    assert r.returncode == 0, r.stderr
    rows = json.loads(r.stdout)
    assert [x["program"] for x in rows] == ["Shopify", "Dropbox"]  # upvote order, XSS/IDOR excluded

def test_program_plus_keyword(tmp_path):
    c = _corpus(tmp_path)
    r = run("--corpus", str(c), "--class", "Insecure Direct", "--keyword", "takeover", "--json")
    rows = json.loads(r.stdout)
    assert len(rows) == 1 and rows[0]["program"] == "Starbucks"

def test_requires_a_filter(tmp_path):
    assert run("--corpus", str(_corpus(tmp_path))).returncode == 2

def test_missing_corpus_errors(tmp_path):
    assert run("--corpus", str(tmp_path / "nope"), "--class", "SSRF").returncode == 2


INDEXER = Path(__file__).resolve().parent.parent / "scripts" / "build-prior-art-index.py"

def test_indexer_categorizes_and_query_reads_it(tmp_path):
    # a tiny writeup corpus: one crypto, one web
    corp = tmp_path / "ctf"
    (corp / "EventA" / "RSABaby").mkdir(parents=True)
    (corp / "EventA" / "RSABaby" / "README.md").write_text(
        "# RSABaby\nWe get n, e, c. Factor the modulus with factordb, small e, "
        "then decrypt the ciphertext. Classic RSA.\n" * 3, encoding="utf-8")
    (corp / "EventA" / "Cookie").mkdir(parents=True)
    (corp / "EventA" / "Cookie" / "README.md").write_text(
        "# CookieAdmin\nThe web app sets a JWT cookie; forge it via alg:none over "
        "http to reach the admin panel via the /api/ route.\n" * 3, encoding="utf-8")
    r = subprocess.run([sys.executable, str(INDEXER), "--corpus", str(corp)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    idx = corp / "index.csv"
    assert idx.exists()
    body = idx.read_text()
    assert "crypto" in body and "web" in body
    # query the generated index by category
    q = run("--corpus", str(corp), "--category", "crypto", "--keyword", "rsa", "--json")
    rows = json.loads(q.stdout)
    assert len(rows) == 1 and rows[0]["category"] == "crypto"


# --- duplicate detection (--name) -----------------------------------------

def _ctf_index(tmp_path):
    d = tmp_path / "ctf"; d.mkdir()
    (d / "index.csv").write_text(
        "category,title,link,tags\n"
        "web,Sunset Serenade [eventA],eventA/sunset-serenade.md,jwt\n"
        "crypto,RSA Warmup [eventB],eventB/rsa-warmup.md,rsa\n"
        "pwn,Baby Overflow [eventC],eventC/baby-overflow.md,bof\n",
        encoding="utf-8")
    return d

def test_name_exact_match_flags_duplicate(tmp_path):
    c = _ctf_index(tmp_path)
    r = run("--corpus", str(c), "--name", "Sunset Serenade", "--json")
    assert r.returncode == 0, r.stderr
    d = json.loads(r.stdout)
    assert d["duplicate"] == "DUPLICATE"
    assert d["duplicate_ratio"] == 1.0
    # the recycled writeup is boosted to the top with dup_ratio 1.0
    assert d["results"][0]["title"].startswith("Sunset Serenade")
    assert d["results"][0]["dup_ratio"] == 1.0

def test_name_partial_match_flags_likely_recycled(tmp_path):
    c = _ctf_index(tmp_path)
    # 1 of 2 distinctive name tokens present in "RSA Warmup" -> 0.50 (< 0.60):
    # NOT flagged. Use a name where 2 of 3 tokens hit -> ~0.67 -> LIKELY-RECYCLED.
    r = run("--corpus", str(c), "--name", "Baby Overflow Redux", "--json")
    d = json.loads(r.stdout)
    assert d["duplicate"] == "LIKELY-RECYCLED"
    assert 0.60 <= d["duplicate_ratio"] < 0.85

def test_name_no_match_no_dup_verdict(tmp_path):
    c = _ctf_index(tmp_path)
    r = run("--corpus", str(c), "--name", "Completely Unrelated Zxqv Widget", "--json")
    d = json.loads(r.stdout)
    assert d["duplicate"] is None
    assert d["duplicate_ratio"] is None

def test_name_stopwords_do_not_false_dup(tmp_path):
    # a title of pure noise words must not read as a duplicate of a noise name
    d = tmp_path / "ctf2"; d.mkdir()
    (d / "index.csv").write_text(
        "category,title,link,tags\n"
        "misc,The Challenge Part 2 [x],x/a.md,\n",
        encoding="utf-8")
    r = run("--corpus", str(d), "--name", "The Challenge Part 1", "--json")
    # both sides are all stopwords -> no distinctive tokens -> no match at all
    out = json.loads(r.stdout)
    assert out["duplicate"] is None

def test_name_is_a_valid_sole_filter(tmp_path):
    # --name alone (no class/program/keyword) must be accepted, not exit 2
    c = _ctf_index(tmp_path)
    assert run("--corpus", str(c), "--name", "RSA Warmup").returncode == 0


# --- JSON / JSONL corpus (bug-bounty writeups) ----------------------------

def _bb_jsonl(tmp_path):
    d = tmp_path / "bb"; d.mkdir()
    (d / "writeups.jsonl").write_text(
        '{"source":"InfoSecWriteups","title":"Blind SSRF to internal metadata via PDF export","link":"https://medium.com/x/1","vuln_type":"SSRF","tags":["ssrf","pdf","cloud-metadata"],"bounty":5000}\n'
        '{"source":"pentesterland","title":"Account takeover via OAuth state fixation","link":"https://blog/2","vuln_type":"OAuth","tags":["oauth","ato"]}\n'
        '{"source":"ngalongc","title":"GraphQL batching auth bypass","link":"https://blog/3","vuln_type":"GraphQL","tags":["graphql","authz"]}\n',
        encoding="utf-8")
    return d

def test_jsonl_corpus_loads_and_queries(tmp_path):
    c = _bb_jsonl(tmp_path)
    r = run("--corpus", str(c), "--class", "SSRF", "--json")
    assert r.returncode == 0, r.stderr
    rows = json.loads(r.stdout)
    assert len(rows) == 1
    assert rows[0]["title"].startswith("Blind SSRF")
    assert rows[0]["tags"] == "ssrf pdf cloud-metadata"   # list joined to string

def test_jsonl_keyword_and_bounty_render(tmp_path):
    c = _bb_jsonl(tmp_path)
    r = run("--corpus", str(c), "--keyword", "oauth takeover")
    assert r.returncode == 0
    assert "(bugbounty)" in r.stdout
    assert "Account takeover via OAuth" in r.stdout

def test_json_array_corpus(tmp_path):
    d = tmp_path / "bb2"; d.mkdir()
    (d / "writeups.json").write_text(json.dumps([
        {"source": "blog", "title": "SAML signature wrapping RCE chain", "url": "https://b/1",
         "category": "SAML", "tags": "saml xxe"},
    ]), encoding="utf-8")
    r = run("--corpus", str(d), "--class", "SAML", "--json")
    rows = json.loads(r.stdout)
    assert len(rows) == 1 and rows[0]["link"] == "https://b/1"   # url -> link

def test_jsonl_name_dup_detection(tmp_path):
    c = _bb_jsonl(tmp_path)
    r = run("--corpus", str(c), "--name", "GraphQL batching auth bypass", "--json")
    d = json.loads(r.stdout)
    assert d["duplicate"] == "DUPLICATE"
