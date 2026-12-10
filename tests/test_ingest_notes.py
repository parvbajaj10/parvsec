"""Tests for scripts/ingest-notes.py - markdown notes -> retrieval JSONL."""
from __future__ import annotations
import importlib.util, json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ingest", ROOT / "scripts" / "ingest-notes.py")
ing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ing)


def test_distill_note_extracts_title_category_tags_excerpt(tmp_path):
    root = tmp_path / "vault"
    (root / "Procedures").mkdir(parents=True)
    note = root / "Procedures" / "Linux Privesc.md"
    note.write_text("---\ntags: [privesc, linux]\n---\n"
                    "# Linux Privilege Escalation\n\n"
                    "## sudo -l\nCheck GTFOBins for allowed binaries.\n"
                    "## SUID\nfind / -perm -4000\n", encoding="utf-8")
    rec = ing.distill_note(note, root, "cpts", 500)
    assert rec["title"] == "Linux Privilege Escalation"
    assert rec["vuln_type"] == "Procedures"
    assert "privesc" in rec["tags"] and "linux" in rec["tags"]
    assert "sudo -l" in rec["tags"] or "sudo l" in " ".join(rec["tags"])  # heading -> tag
    assert "gtfobins" in rec["excerpt"].lower()
    assert rec["link"] == str(note)


def test_walk_skips_obsidian_and_images(tmp_path):
    root = tmp_path / "v"
    (root / ".obsidian").mkdir(parents=True)
    (root / "Images").mkdir(parents=True)
    (root / ".obsidian" / "config.md").write_text("x", encoding="utf-8")
    (root / "Images" / "note.md").write_text("x", encoding="utf-8")
    (root / "real.md").write_text("# Real\ncontent", encoding="utf-8")
    files = [p.name for p in ing.walk(root)]
    assert files == ["real.md"]


def test_cli_ingest_and_query_roundtrip(tmp_path):
    root = tmp_path / "vault"; (root / "Web").mkdir(parents=True)
    (root / "Web" / "XXE.md").write_text(
        "# XXE to RCE\nExternal entity expansion reading /etc/passwd, then SSRF to gopher.\n",
        encoding="utf-8")
    (root / "Web" / "SSTI.md").write_text(
        "# SSTI in Jinja2\nServer side template injection, {{7*7}}, RCE via cycler.\n",
        encoding="utf-8")
    corpus = tmp_path / "notes"; corpus.mkdir()
    out = corpus / "writeups.jsonl"
    ing.main(["ingest-notes.py", "--dir", str(root), "--source", "vault", "--out", str(out)])
    assert len(out.read_text().strip().splitlines()) == 2
    # dedup: re-run adds nothing
    ing.main(["ingest-notes.py", "--dir", str(root), "--source", "vault", "--out", str(out)])
    assert len(out.read_text().strip().splitlines()) == 2
    # body search: a keyword only in the EXCERPT must retrieve the note
    q = subprocess.run([sys.executable, str(ROOT / "scripts" / "prior-art-query.py"),
                        "--corpus", str(corpus), "--keyword", "gopher", "--json"],
                       capture_output=True, text=True)
    rows = json.loads(q.stdout)
    assert len(rows) == 1 and "XXE" in rows[0]["title"]
