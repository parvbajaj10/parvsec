"""Tests for gen-pattern-catalog.py - the pattern-catalog generator.

The catalog in data/patterns/README.md is derived from pattern frontmatter, so
these tests prove (a) the shipped README is current, (b) generation is
idempotent, and (c) folded `>-` descriptions are joined rather than dropped.
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = PLUGIN_ROOT / "scripts" / "gen-pattern-catalog.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("gen_pattern_catalog", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True, text=True, check=False,
    )


def test_shipped_catalog_is_current():
    r = run("--plugin-root", str(PLUGIN_ROOT), "--check")
    assert r.returncode == 0, f"catalog stale: {r.stdout}\n{r.stderr}"


def test_folded_description_is_joined():
    mod = _load_module()
    text = (
        "---\n"
        "name: x\n"
        "description: >-\n"
        "  first line of the\n"
        "  folded description here.\n"
        "  Second sentence.\n"
        "reviewer_lane: y\n"
        "---\nbody\n"
    )
    assert mod.description_of(text) == (
        "first line of the folded description here. Second sentence."
    )


def _write_pattern(root: Path, name: str, lane: str, desc: str, cwe: str):
    d = root / "data" / "patterns" / name
    d.mkdir(parents=True)
    (d / "SKILL.md").write_text(
        f"---\nname: {name}\nreviewer_lane: {lane}\nstatus: active\n"
        f"cwe: {cwe}\napplicable_languages: [\"*\"]\napplicable_frameworks: [\"*\"]\n"
        f"provenance: generic\ndescription: >-\n  {desc}\n---\nbody\n",
        encoding="utf-8",
    )


def test_generate_then_check_roundtrip(tmp_path):
    root = tmp_path
    _write_pattern(root, "alpha-pattern", "python-reviewer", "Alpha does a thing.", '["CWE-1"]')
    _write_pattern(root, "beta-pattern", "terraform-reviewer", "Beta does another.", '["CWE-2"]')
    readme = root / "data" / "patterns" / "README.md"
    readme.write_text(
        "# Shipped patterns\n\n## Catalog\n\n"
        "<!-- BEGIN GENERATED CATALOG -->\n<!-- END GENERATED CATALOG -->\n\n"
        "---\n\n0 shipped patterns across 0 lanes.\n",
        encoding="utf-8",
    )
    # stale before generation
    assert run("--plugin-root", str(root), "--check").returncode == 1
    # generate
    assert run("--plugin-root", str(root)).returncode == 0
    body = readme.read_text(encoding="utf-8")
    assert "alpha-pattern" in body and "beta-pattern" in body
    assert "2 shipped patterns across 2 lanes." in body
    assert "CWE-1" in body and "CWE-2" in body
    # current after generation, and idempotent
    assert run("--plugin-root", str(root), "--check").returncode == 0
