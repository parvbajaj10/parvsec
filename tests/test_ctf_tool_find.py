"""Tests for scripts/ctf-tool-find.py - GitHub repo discovery + ranking.

Ranking is pure and tested offline (no network). The search transport is not
exercised here (it hits the live GitHub API); we test the logic that decides
which discovered repo is the safe/correct one to build."""
from __future__ import annotations
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("tf", ROOT / "scripts" / "ctf-tool-find.py")
tf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tf)


def _repo(**kw):
    base = dict(name="x", full_name="o/x", clone_url="c", html_url="h",
                stargazers_count=0, language="Go", pushed_at="2026-01-01T00:00:00Z",
                fork=False, archived=False, description="d")
    base.update(kw)
    return base


def test_exact_name_and_trusted_org_win():
    items = [
        _repo(name="interactsh", full_name="projectdiscovery/interactsh",
              stargazers_count=3000),
        _repo(name="something-else", full_name="rando/something-else",
              stargazers_count=9000),
    ]
    ranked = tf.rank_candidates(items, "interactsh", 5)
    assert ranked[0]["full_name"] == "projectdiscovery/interactsh"


def test_fork_and_archived_penalised():
    items = [
        _repo(name="tool", full_name="rando/tool", stargazers_count=100, fork=True),
        _repo(name="tool", full_name="upstream/tool", stargazers_count=100),
    ]
    ranked = tf.rank_candidates(items, "tool", 5)
    assert ranked[0]["full_name"] == "upstream/tool"
    fork = [c for c in ranked if c["full_name"] == "rando/tool"][0]
    assert any("FORK" in n for n in fork["risk_notes"])


def test_stale_repo_flagged():
    score, notes = tf.score_candidate(
        _repo(name="old", stargazers_count=500, pushed_at="2019-01-01T00:00:00Z"),
        "old")
    assert any("stale" in n or "no push" in n for n in notes)


def test_low_star_flagged():
    _, notes = tf.score_candidate(_repo(name="obscure", stargazers_count=3), "obscure")
    assert any("low-popularity" in n or "stars" in n for n in notes)


def test_name_mismatch_flagged():
    _, notes = tf.score_candidate(
        _repo(name="totally-different", full_name="o/totally-different",
              stargazers_count=500),
        "myTool")
    assert any("does not match" in n for n in notes)


def test_build_hint_by_language():
    assert "cargo" in tf._detect_build_hint(_repo(language="Rust"))
    assert "go" in tf._detect_build_hint(_repo(language="Go")).lower()
    assert "pip" in tf._detect_build_hint(_repo(language="Python"))


def test_rank_respects_top_n():
    items = [_repo(name=f"t{i}", full_name=f"o/t{i}", stargazers_count=i * 10)
             for i in range(10)]
    assert len(tf.rank_candidates(items, "t1", 3)) == 3


def test_iso_age_days_handles_z_suffix():
    assert tf._iso_age_days("2020-01-01T00:00:00Z") > 365
    assert tf._iso_age_days("") is None
    assert tf._iso_age_days("garbage") is None
