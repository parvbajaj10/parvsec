#!/usr/bin/env python3
"""pr-context-cache.py - lightweight PR-scan context cache.

Stores the context-builder's lightweight PR security-context.md so repeated
scans of the same PR (same diff + unchanged manifests) skip rebuild.

Scope: PR scans only. Full-repo scans never hit this cache.

Cache key derivation:
    sha256(
        repo_root_absolute_path + "\\n" +
        joined sorted changed-file list + "\\n" +
        joined sorted (manifest_path + ":" + sha256(manifest_bytes)) list
    )

Manifest fingerprints cover tech-stack-defining files. If any of these
change, the cache key changes and the old entry is invalidated:
    build.gradle, build.gradle.kts, pom.xml, package.json, package-lock.json,
    yarn.lock, pnpm-lock.yaml, requirements.txt, pyproject.toml, poetry.lock,
    Pipfile.lock, go.mod, go.sum, Cargo.toml, Cargo.lock, Dockerfile, Dockerfile.*,
    docker-compose.yml, docker-compose.yaml

The script NEVER reads .env. It only reads the manifest allowlist above.

Cache layout:
    <cache-dir>/
        <repo-slug>/
            <cache-key>/
                security-context.md       # the cached output
                metadata.json             # {cache_key, repo, changed_files,
                                          #  manifest_fingerprints, created_at,
                                          #  hit_count, schema_version}

Subcommands:
    key       - compute and print the cache key for a given repo + changed-files list
    lookup    - check for a cached entry; print `hit` + path on match, `miss` otherwise
    store     - write a new entry (bumps hit_count if key already exists)
    invalidate - delete an entry (used by tests / manual cleanup)

Exit codes (parvsec uses these to branch without shell string-parsing):
    lookup:
        0 - hit   (if --copy-to was given, the cached file is already copied)
        2 - miss  (no entry - a fresh rebuild is required)
        1 - degraded (corrupt/schema-mismatch - caller should treat as miss
                      AND nuke the bad entry on next store)
    key / store / invalidate:
        0 - success
        2 - argument/filesystem error
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = "1.0"

# Allowlist of manifest / config files used for fingerprinting. Adding .env
# here would be a HARD violation of the "never read .env" rule - do not.
MANIFEST_PATTERNS = [
    "build.gradle",
    "build.gradle.kts",
    "pom.xml",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "pyproject.toml",
    "poetry.lock",
    "Pipfile.lock",
    "go.mod",
    "go.sum",
    "Cargo.toml",
    "Cargo.lock",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
]


def _slugify(name: str) -> str:
    safe = "".join(c if c.isalnum() or c in "-_." else "-" for c in name)
    return safe or "unnamed"


def read_changed_files(path: Path) -> list[str]:
    """Read a newline-separated changed-files list. Ignores blanks."""
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return sorted(ln.strip() for ln in lines if ln.strip())


def manifest_fingerprints(repo_root: Path) -> list[str]:
    """Return sorted list of 'relative/path:sha256' for every manifest present."""
    entries: list[str] = []
    for pattern in MANIFEST_PATTERNS:
        # Match files at any depth; Dockerfile.* matches any extension.
        if pattern == "Dockerfile":
            matches = list(repo_root.rglob("Dockerfile"))
            matches += list(repo_root.rglob("Dockerfile.*"))
        else:
            matches = list(repo_root.rglob(pattern))
        for m in matches:
            # Skip anything hidden or under common vendor dirs for performance
            rel_parts = m.relative_to(repo_root).parts
            if any(p in {".git", "node_modules", ".venv", "venv", "__pycache__",
                         "dist", "build", "target"} for p in rel_parts):
                continue
            try:
                content = m.read_bytes()
            except OSError:
                continue
            digest = hashlib.sha256(content).hexdigest()
            entries.append(f"{m.relative_to(repo_root).as_posix()}:{digest}")
    return sorted(entries)


def compute_cache_key(
    repo_root: Path,
    changed_files: list[str],
    manifest_hashes: list[str],
) -> str:
    h = hashlib.sha256()
    h.update(str(repo_root.resolve()).encode("utf-8"))
    h.update(b"\n")
    for f in sorted(changed_files):
        h.update(f.encode("utf-8"))
        h.update(b"\n")
    h.update(b"\n")
    for m in sorted(manifest_hashes):
        h.update(m.encode("utf-8"))
        h.update(b"\n")
    return h.hexdigest()


def cmd_key(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    if not repo_root.is_dir():
        print(f"repo-root not found: {repo_root}", file=sys.stderr)
        return 2
    changed = read_changed_files(Path(args.changed_files)) \
        if args.changed_files else []
    manifests = manifest_fingerprints(repo_root)
    key = compute_cache_key(repo_root, changed, manifests)
    print(key)
    return 0


def cache_entry_dir(cache_dir: Path, repo: str, key: str) -> Path:
    return cache_dir / _slugify(repo) / key


def cmd_lookup(args: argparse.Namespace) -> int:
    entry = cache_entry_dir(Path(args.cache_dir), args.repo, args.cache_key)
    ctx = entry / "security-context.md"
    meta = entry / "metadata.json"
    if not ctx.exists() or not meta.exists():
        print("miss")
        return 2
    try:
        metadata = json.loads(meta.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        # Corrupt metadata → degrade to miss. Caller should nuke.
        print("miss corrupt-metadata")
        return 1
    if metadata.get("schema_version") != SCHEMA_VERSION:
        print(f"miss schema-mismatch expected={SCHEMA_VERSION} "
              f"got={metadata.get('schema_version', 'unknown')}")
        return 1
    if metadata.get("cache_key") != args.cache_key:
        # Key stored inside metadata disagrees with the directory name - ambiguous.
        print("miss key-drift")
        return 1
    # Increment hit counter atomically (best-effort)
    metadata["hit_count"] = metadata.get("hit_count", 0) + 1
    metadata["last_hit_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    meta.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    # Copy to caller-supplied target if asked - saves parvsec from needing
    # a shell `cp` or a separate Read/Write round-trip.
    if args.copy_to:
        target = Path(args.copy_to)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ctx, target)
        print(f"hit {target}")
    else:
        print(f"hit {ctx}")
    return 0


def cmd_store(args: argparse.Namespace) -> int:
    src_ctx = Path(args.security_context)
    if not src_ctx.exists():
        print(f"security-context.md not found: {src_ctx}", file=sys.stderr)
        return 2
    repo_root = Path(args.repo_root).resolve()
    if not repo_root.is_dir():
        print(f"repo-root not found: {repo_root}", file=sys.stderr)
        return 2
    entry = cache_entry_dir(Path(args.cache_dir), args.repo, args.cache_key)
    entry.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_ctx, entry / "security-context.md")
    changed = read_changed_files(Path(args.changed_files)) \
        if args.changed_files else []
    manifests = manifest_fingerprints(repo_root)
    metadata = {
        "schema_version": SCHEMA_VERSION,
        "cache_key": args.cache_key,
        "repo": args.repo,
        "repo_root": str(repo_root),
        "changed_files": changed,
        "manifest_fingerprints": manifests,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "hit_count": 0,
    }
    (entry / "metadata.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    print(f"stored {entry}")
    return 0


def cmd_invalidate(args: argparse.Namespace) -> int:
    entry = cache_entry_dir(Path(args.cache_dir), args.repo, args.cache_key)
    if entry.exists():
        shutil.rmtree(entry)
        print(f"invalidated {entry}")
    else:
        print("noop")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_key = sub.add_parser("key", help="Compute the cache key")
    p_key.add_argument("--repo-root", required=True)
    p_key.add_argument("--changed-files", default=None,
                       help="Path to newline-separated changed-files list")

    p_lookup = sub.add_parser("lookup", help="Check for a cached entry")
    p_lookup.add_argument("--cache-dir", required=True)
    p_lookup.add_argument("--repo", required=True)
    p_lookup.add_argument("--cache-key", required=True)
    p_lookup.add_argument("--copy-to", default=None,
                          help="On hit, also copy the cached security-context.md "
                               "to this path. Removes the need for a shell `cp`.")

    p_store = sub.add_parser("store", help="Store a new entry")
    p_store.add_argument("--cache-dir", required=True)
    p_store.add_argument("--repo", required=True)
    p_store.add_argument("--repo-root", required=True)
    p_store.add_argument("--cache-key", required=True)
    p_store.add_argument("--security-context", required=True,
                         help="Path to security-context.md to cache")
    p_store.add_argument("--changed-files", default=None)

    p_inv = sub.add_parser("invalidate", help="Delete a cached entry")
    p_inv.add_argument("--cache-dir", required=True)
    p_inv.add_argument("--repo", required=True)
    p_inv.add_argument("--cache-key", required=True)

    args = ap.parse_args(argv[1:])

    if args.cmd == "key":
        return cmd_key(args)
    if args.cmd == "lookup":
        return cmd_lookup(args)
    if args.cmd == "store":
        return cmd_store(args)
    if args.cmd == "invalidate":
        return cmd_invalidate(args)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
