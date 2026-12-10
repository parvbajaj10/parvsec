"""kb-writeback distils confirmed findings into a queryable, SECRET-FREE corpus.
The safety guarantee (no secrets/PII/raw-paths leak into a corpus we keep forever)
is the load-bearing property here, so it gets explicit tests.
"""
import csv
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "kb-writeback.py"


def _run(findings, tmp_path, repo="client/app"):
    fj = tmp_path / "findings.json"
    fj.write_text(json.dumps({"findings": findings}))
    corpus = tmp_path / "kb"
    out = subprocess.run(
        [sys.executable, str(SCRIPT), "--findings", str(fj), "--corpus", str(corpus), "--repo", repo],
        capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    return corpus, json.loads(out.stdout.strip().splitlines()[-1])


CONFIRMED = {
    "finding_id": "PYR-1", "title": "SSRF filter fails open in core/utils/io.py:278",
    "vulnerability_class": "SSRF", "cwe": "CWE-918", "technical_severity": "medium",
    "confidence": "high", "verdict": "confirmed",
    "sink": {"snippet": "ip = response.raw._connection.sock.getpeername()[0]  # api_key='SEKRET123'"},
    "exploit_chain": "1. attacker sets url public\n2. 302 to http://169.254.169.254/",
    "remediation": "force stream=True and fail closed",
}
DISMISSED = {"finding_id": "AZR-9", "title": "maybe", "vulnerability_class": "IDOR",
             "cwe": "CWE-639", "verdict": "dismissed", "sink": {"snippet": "Model.get(pk=id)"}}


def test_only_confirmed_written(tmp_path):
    corpus, res = _run([CONFIRMED, DISMISSED], tmp_path)
    assert res["confirmed_written"] == 1
    assert res["skipped_unconfirmed"] == 1
    rows = list(csv.DictReader((corpus / "index.csv").open()))
    assert len(rows) == 1 and rows[0]["category"] == "SSRF"


def test_no_secret_leaks_anywhere(tmp_path):
    corpus, _ = _run([CONFIRMED], tmp_path)
    blob = "".join(p.read_text() for p in corpus.rglob("*") if p.is_file())
    assert "SEKRET" not in blob, "a secret from a comment leaked into the KB corpus"


def test_sink_signature_preserved(tmp_path):
    corpus, _ = _run([CONFIRMED], tmp_path)
    md = next((corpus / "writeups").glob("*.md")).read_text()
    # the call shape survives redaction (the whole point of a detection lead)
    assert "getpeername" in md
    assert "response.raw._connection.sock" in md


def test_dedup_on_rerun(tmp_path):
    corpus, _ = _run([CONFIRMED], tmp_path)
    _, res2 = _run([CONFIRMED], tmp_path)  # same corpus, same finding
    assert res2["confirmed_written"] == 0
    assert res2["skipped_duplicate"] == 1


def test_raw_repo_name_not_stored(tmp_path):
    corpus, _ = _run([CONFIRMED], tmp_path, repo="TotallySecretClientName/private-repo")
    blob = "".join(p.read_text() for p in corpus.rglob("*") if p.is_file())
    assert "TotallySecretClientName" not in blob, "raw repo name must be hashed, not stored"


def test_corpus_is_queryable_by_prior_art(tmp_path):
    corpus, _ = _run([CONFIRMED], tmp_path)
    q = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "prior-art-query.py"),
         "--corpus", str(corpus), "--category", "SSRF", "--top", "3"],
        capture_output=True, text=True)
    assert q.returncode == 0
    assert "SSRF" in q.stdout
