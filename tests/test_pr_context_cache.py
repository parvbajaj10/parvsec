"""Tests for pr-context-cache.py.

Covers:
  - key derivation is deterministic and changes on inputs we expect
  - lookup returns miss for empty cache
  - store + lookup round-trip
  - manifest content change invalidates the key
  - changed-file list change invalidates the key
  - corrupt metadata degrades safely (exit 1, treated as miss by caller)
  - never-read-.env contract: .env files present in the repo do not
    fingerprint (no key drift when .env content changes)
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path


PLUGIN_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = PLUGIN_ROOT / "scripts"


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "pr-context-cache.py"), *args],
        capture_output=True, text=True, check=False,
    )


def _make_repo(tmp_path: Path, *, package_json: str = '{"name":"x"}') -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").write_text(package_json, encoding="utf-8")
    (repo / ".git").mkdir()  # marker, not a real git dir
    return repo


def _write_changed(tmp_path: Path, files: list[str]) -> Path:
    p = tmp_path / "changed.txt"
    p.write_text("\n".join(files) + "\n", encoding="utf-8")
    return p


def _key_for(repo: Path, changed: Path) -> str:
    r = run("key", "--repo-root", str(repo), "--changed-files", str(changed))
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


# ---- key derivation ----

def test_key_is_sha256_hex(tmp_path):
    repo = _make_repo(tmp_path)
    changed = _write_changed(tmp_path, ["src/a.ts", "src/b.ts"])
    key = _key_for(repo, changed)
    # sha256 hex = 64 chars, lowercase
    assert len(key) == 64
    int(key, 16)  # raises if not hex


def test_key_stable_across_invocations(tmp_path):
    repo = _make_repo(tmp_path)
    changed = _write_changed(tmp_path, ["src/a.ts"])
    assert _key_for(repo, changed) == _key_for(repo, changed)


def test_key_changes_on_changed_files(tmp_path):
    repo = _make_repo(tmp_path)
    c1 = _write_changed(tmp_path, ["src/a.ts"])
    c2 = tmp_path / "changed2.txt"
    c2.write_text("src/a.ts\nsrc/b.ts\n", encoding="utf-8")
    assert _key_for(repo, c1) != _key_for(repo, c2)


def test_key_changes_on_manifest_content(tmp_path):
    repo = _make_repo(tmp_path, package_json='{"name":"x","version":"1"}')
    changed = _write_changed(tmp_path, ["src/a.ts"])
    k1 = _key_for(repo, changed)
    (repo / "package.json").write_text('{"name":"x","version":"2"}', encoding="utf-8")
    k2 = _key_for(repo, changed)
    assert k1 != k2


def test_key_unchanged_when_env_changes(tmp_path):
    """Contract: .env is NEVER read. Changing .env must NOT drift the key."""
    repo = _make_repo(tmp_path)
    changed = _write_changed(tmp_path, ["src/a.ts"])
    (repo / ".env").write_text("SECRET=v1\n", encoding="utf-8")
    k1 = _key_for(repo, changed)
    (repo / ".env").write_text("SECRET=v2_DIFFERENT\n", encoding="utf-8")
    k2 = _key_for(repo, changed)
    assert k1 == k2, ".env content must not affect cache key"


def test_key_changes_on_changed_files_order_normalized(tmp_path):
    """Changed-files input is sorted; order must not affect the key."""
    repo = _make_repo(tmp_path)
    c1 = _write_changed(tmp_path, ["src/a.ts", "src/b.ts"])
    c2 = tmp_path / "changed2.txt"
    c2.write_text("src/b.ts\nsrc/a.ts\n", encoding="utf-8")
    assert _key_for(repo, c1) == _key_for(repo, c2)


# ---- lookup / store / invalidate ----

def test_lookup_empty_cache_is_miss(tmp_path):
    """Exit 2 = miss. Lets parvsec branch without shell string-parsing."""
    cache = tmp_path / "cache"
    cache.mkdir()
    r = run("lookup", "--cache-dir", str(cache), "--repo", "backend",
            "--cache-key", "a" * 64)
    assert r.returncode == 2
    assert r.stdout.strip() == "miss"


def test_store_then_lookup_hits(tmp_path):
    """Exit 0 = hit."""
    repo = _make_repo(tmp_path)
    changed = _write_changed(tmp_path, ["src/a.ts"])
    key = _key_for(repo, changed)

    cache = tmp_path / "cache"
    ctx = tmp_path / "security-context.md"
    ctx.write_text("# context\n", encoding="utf-8")

    r = run("store", "--cache-dir", str(cache), "--repo", "backend",
            "--repo-root", str(repo), "--cache-key", key,
            "--security-context", str(ctx), "--changed-files", str(changed))
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("stored"), r.stdout

    r = run("lookup", "--cache-dir", str(cache), "--repo", "backend",
            "--cache-key", key)
    assert r.returncode == 0
    assert r.stdout.startswith("hit "), r.stdout
    cached_path = r.stdout.strip().split()[1]
    assert Path(cached_path).read_text() == "# context\n"


def test_lookup_copy_to_writes_target_on_hit(tmp_path):
    """--copy-to removes the need for a shell `cp`."""
    repo = _make_repo(tmp_path)
    changed = _write_changed(tmp_path, ["src/a.ts"])
    key = _key_for(repo, changed)

    cache = tmp_path / "cache"
    ctx = tmp_path / "security-context.md"
    ctx.write_text("# cached\n", encoding="utf-8")
    run("store", "--cache-dir", str(cache), "--repo", "backend",
        "--repo-root", str(repo), "--cache-key", key,
        "--security-context", str(ctx), "--changed-files", str(changed))

    target = tmp_path / "out" / "security-context.md"  # parent doesn't exist
    r = run("lookup", "--cache-dir", str(cache), "--repo", "backend",
            "--cache-key", key, "--copy-to", str(target))
    assert r.returncode == 0
    assert target.read_text() == "# cached\n"
    # Stdout still reports hit, but the path it lists is the copy-to target
    assert r.stdout.startswith("hit "), r.stdout
    assert str(target) in r.stdout


def test_lookup_copy_to_noop_on_miss(tmp_path):
    """--copy-to must not touch the target on miss - caller should rebuild."""
    cache = tmp_path / "cache"
    cache.mkdir()
    target = tmp_path / "out" / "security-context.md"
    r = run("lookup", "--cache-dir", str(cache), "--repo", "backend",
            "--cache-key", "a" * 64, "--copy-to", str(target))
    assert r.returncode == 2
    assert not target.exists()


def test_lookup_increments_hit_counter(tmp_path):
    repo = _make_repo(tmp_path)
    changed = _write_changed(tmp_path, ["src/a.ts"])
    key = _key_for(repo, changed)

    cache = tmp_path / "cache"
    ctx = tmp_path / "security-context.md"
    ctx.write_text("# context\n", encoding="utf-8")

    run("store", "--cache-dir", str(cache), "--repo", "backend",
        "--repo-root", str(repo), "--cache-key", key,
        "--security-context", str(ctx), "--changed-files", str(changed))
    for _ in range(3):
        run("lookup", "--cache-dir", str(cache), "--repo", "backend",
            "--cache-key", key)
    meta = json.loads((cache / "backend" / key / "metadata.json").read_text())
    assert meta["hit_count"] == 3


def test_corrupt_metadata_degrades_to_miss(tmp_path):
    """Exit 1 = degraded. Non-zero → parvsec branches to rebuild."""
    cache = tmp_path / "cache" / "backend" / ("a" * 64)
    cache.mkdir(parents=True)
    (cache / "security-context.md").write_text("# ctx\n", encoding="utf-8")
    (cache / "metadata.json").write_text("{not json", encoding="utf-8")
    r = run("lookup", "--cache-dir", str(tmp_path / "cache"),
            "--repo", "backend", "--cache-key", "a" * 64)
    assert r.returncode == 1
    assert "miss" in r.stdout


def test_invalidate_deletes_entry(tmp_path):
    repo = _make_repo(tmp_path)
    changed = _write_changed(tmp_path, ["src/a.ts"])
    key = _key_for(repo, changed)

    cache = tmp_path / "cache"
    ctx = tmp_path / "security-context.md"
    ctx.write_text("# context\n", encoding="utf-8")
    run("store", "--cache-dir", str(cache), "--repo", "backend",
        "--repo-root", str(repo), "--cache-key", key,
        "--security-context", str(ctx), "--changed-files", str(changed))
    assert (cache / "backend" / key).exists()

    r = run("invalidate", "--cache-dir", str(cache), "--repo", "backend",
            "--cache-key", key)
    assert r.returncode == 0
    assert not (cache / "backend" / key).exists()


def test_schema_drift_is_miss(tmp_path):
    """Manually-written entry with wrong schema_version → exit 1 (degraded)."""
    cache = tmp_path / "cache" / "backend" / ("b" * 64)
    cache.mkdir(parents=True)
    (cache / "security-context.md").write_text("# stale\n", encoding="utf-8")
    (cache / "metadata.json").write_text(json.dumps({
        "schema_version": "0.9",
        "cache_key": "b" * 64,
        "repo": "backend",
    }), encoding="utf-8")
    r = run("lookup", "--cache-dir", str(tmp_path / "cache"),
            "--repo", "backend", "--cache-key", "b" * 64)
    assert r.returncode == 1
    assert "schema-mismatch" in r.stdout
