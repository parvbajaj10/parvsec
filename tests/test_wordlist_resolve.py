"""Tests for wordlist-resolve.py - alias resolution and listing."""
import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "wordlist-resolve.py"

sys.path.insert(0, str(ROOT / "scripts"))
_mod = importlib.import_module("wordlist-resolve")
resolve = _mod.resolve
list_available = _mod.list_available
ALIASES = _mod.ALIASES


# ---------------------------------------------------------------------------
# Alias registry completeness
# ---------------------------------------------------------------------------

class TestAliasRegistry:
    def test_passwords_alias_exists(self):
        assert "passwords" in ALIASES

    def test_rockyou_alias_exists(self):
        assert "rockyou" in ALIASES

    def test_dirb_common_alias_exists(self):
        assert "dirb-common" in ALIASES

    def test_login_bypass_alias_exists(self):
        assert "login-bypass" in ALIASES

    def test_web_paths_alias_exists(self):
        assert "web-paths" in ALIASES

    def test_subdomains_alias_exists(self):
        assert "subdomains" in ALIASES

    def test_all_aliases_have_list_of_paths(self):
        for alias, paths in ALIASES.items():
            assert isinstance(paths, list), f"{alias} should map to a list"
            assert len(paths) > 0, f"{alias} should have at least one candidate path"
            for p in paths:
                assert isinstance(p, str), f"{alias} paths should be strings"


# ---------------------------------------------------------------------------
# Resolution logic (uses actual filesystem)
# ---------------------------------------------------------------------------

class TestResolve:
    def test_rockyou_resolves_if_present(self):
        """rockyou.txt is known to exist at ~/wordlists/."""
        result = resolve("passwords")
        if result is not None:
            assert result.name == "rockyou.txt"
            assert result.is_file()

    def test_dirb_common_resolves_if_present(self):
        result = resolve("dirb-common")
        if result is not None:
            assert "common.txt" in result.name
            assert result.is_file()

    def test_unknown_alias_returns_none_or_path(self):
        """An alias not in ALIASES is treated as a literal relative path."""
        result = resolve("definitely_not_a_real_wordlist_xyz123.txt")
        assert result is None  # should not exist

    def test_login_bypass_resolves(self):
        result = resolve("login-bypass")
        if result is not None:
            assert result.is_file()


# ---------------------------------------------------------------------------
# List available
# ---------------------------------------------------------------------------

class TestListAvailable:
    def test_returns_dict(self):
        avail = list_available()
        assert isinstance(avail, dict)
        assert "passwords" in avail

    def test_found_items_are_paths(self):
        avail = list_available()
        for alias, path in avail.items():
            if path is not None:
                assert Path(path).is_file(), f"{alias} -> {path} should exist"


# ---------------------------------------------------------------------------
# CLI smoke tests
# ---------------------------------------------------------------------------

class TestCLI:
    def test_list_json(self):
        r = subprocess.run(
            [sys.executable, str(SCRIPT), "--list", "--json"],
            capture_output=True, text=True,
        )
        assert r.returncode == 0
        d = json.loads(r.stdout)
        assert "passwords" in d

    def test_resolve_passwords(self):
        r = subprocess.run(
            [sys.executable, str(SCRIPT), "passwords"],
            capture_output=True, text=True,
        )
        # May be 0 (found) or 1 (not found) depending on machine
        if r.returncode == 0:
            assert "rockyou" in r.stdout.strip().lower()

    def test_unknown_alias_exits_nonzero(self):
        r = subprocess.run(
            [sys.executable, str(SCRIPT), "nonexistent_wordlist_abc"],
            capture_output=True, text=True,
        )
        assert r.returncode == 1

    def test_no_args_shows_help(self):
        r = subprocess.run(
            [sys.executable, str(SCRIPT)],
            capture_output=True, text=True,
        )
        assert r.returncode == 2
