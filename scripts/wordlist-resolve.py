#!/usr/bin/env python3
"""wordlist-resolve.py - find or fetch the right wordlist for a task.

Resolution order (first hit wins):
  1. $PARVSEC_WORDLIST_DIR (user override)
  2. ~/wordlists/  (a common local collection)
  3. /usr/share/wordlists/ (Kali / apt-installed)
  4. /opt/homebrew/share/  (Homebrew on macOS)
  5. ~/.parvsec/wordlists/  (parvsec's own cache - clone target)

If no local match and --fetch is passed, clone the relevant SecLists subtree
into ~/.parvsec/wordlists/SecLists/ via sparse checkout (avoids pulling 1GB+).

Usage:
  wordlist-resolve.py passwords           -> path to rockyou.txt
  wordlist-resolve.py dirb-common         -> path to dirb/common.txt
  wordlist-resolve.py web-paths           -> path to directory-list-2.3-medium.txt
  wordlist-resolve.py subdomains          -> path to subdomains-top1million-5000.txt
  wordlist-resolve.py login-bypass        -> path to login_bypass.txt
  wordlist-resolve.py usernames           -> path to usernames.txt
  wordlist-resolve.py --list              -> show all available wordlists
  wordlist-resolve.py --fetch passwords   -> fetch if missing, then resolve

Exit: 0 + path on stdout if found, 1 if not found, 2 if usage error.
"""
from __future__ import annotations
import argparse, os, subprocess, sys
from pathlib import Path

# ---- known wordlist aliases -> relative paths within any collection --------
ALIASES: dict[str, list[str]] = {
    # Passwords / credential cracking
    "passwords":       ["rockyou.txt"],
    "rockyou":         ["rockyou.txt"],
    "rockyou2":        ["rockyou2.txt"],

    # Directory / path brute-forcing
    "dirb-common":     ["dirb/common.txt", "Discovery/Web-Content/common.txt"],
    "dirb-big":        ["dirb/big.txt", "Discovery/Web-Content/big.txt"],
    "dirb-small":      ["dirb/small.txt"],
    "web-paths":       ["Discovery/Web-Content/directory-list-2.3-medium.txt",
                        "dirbuster/directory-list-2.3-medium.txt",
                        "dirb/big.txt"],
    "web-paths-small": ["Discovery/Web-Content/directory-list-2.3-small.txt",
                        "dirbuster/directory-list-2.3-small.txt",
                        "dirb/common.txt"],

    # Subdomains
    "subdomains":      ["Discovery/DNS/subdomains-top1million-5000.txt",
                        "Discovery/DNS/namelist.txt"],
    "subdomains-full": ["Discovery/DNS/subdomains-top1million-20000.txt"],

    # Auth / login
    "login-bypass":    ["login_bypass.txt",
                        "Fuzzing/Databases/NoSQL.txt"],
    "usernames":       ["usernames.txt",
                        "Usernames/top-usernames-shortlist.txt",
                        "dirb/others/names.txt"],
    "default-creds":   ["Passwords/Default-Credentials/default-passwords.csv",
                        "Passwords/Default-Credentials/ftp-betterdefaultpasslist.txt"],

    # Web fuzzing
    "params":          ["Discovery/Web-Content/burp-parameter-names.txt"],
    "api-endpoints":   ["Discovery/Web-Content/api/api-endpoints.txt",
                        "Discovery/Web-Content/api/objects.txt"],
    "lfi":             ["Fuzzing/LFI/LFI-Jhaddix.txt",
                        "dirb/vulns/cgis.txt"],
    "sqli":            ["Fuzzing/SQLi/Generic-SQLi.txt"],
    "xss":             ["Fuzzing/XSS/XSS-RSNAKE.txt",
                        "Fuzzing/XSS/XSS-Jhaddix.txt"],
    "ssti":            ["Fuzzing/SSI-SSTI/ssti.txt"],

    # Server-specific
    "apache":          ["dirb/vulns/apache.txt"],
    "tomcat":          ["dirb/vulns/tomcat.txt"],
    "iis":             ["dirb/vulns/iis.txt"],
    "jboss":           ["dirb/vulns/jboss.txt"],
    "sharepoint":      ["dirb/vulns/sharepoint.txt"],
    "weblogic":        ["dirb/vulns/weblogic.txt"],
    "oracle":          ["dirb/vulns/oracle.txt"],
    "coldfusion":      ["dirb/vulns/coldfusion.txt"],

    # Hashes
    "hash-examples":   ["hash.txt"],
}

# SecLists sparse-checkout paths per alias prefix
SECLISTS_SPARSE: dict[str, str] = {
    "Discovery/":  "Discovery/",
    "Fuzzing/":    "Fuzzing/",
    "Passwords/":  "Passwords/",
    "Usernames/":  "Usernames/",
}

# ---- search roots ----------------------------------------------------------
def _search_roots() -> list[Path]:
    roots = []
    env = os.environ.get("PARVSEC_WORDLIST_DIR")
    if env:
        roots.append(Path(env))
    roots.extend([
        Path.home() / "Desktop" / "wordlists",
        Path("/usr/share/wordlists"),
        Path("/usr/share/seclists"),
        Path("/opt/homebrew/share/wordlists"),
        Path.home() / ".parvsec" / "wordlists",
        Path.home() / ".parvsec" / "wordlists" / "SecLists",
    ])
    return roots


def resolve(alias: str) -> Path | None:
    """Find the first existing file matching the alias."""
    candidates = ALIASES.get(alias)
    if candidates is None:
        # Treat as a literal relative path
        candidates = [alias]
    for root in _search_roots():
        if not root.is_dir():
            continue
        for rel in candidates:
            p = root / rel
            if p.is_file():
                return p
    return None


def list_available() -> dict[str, str | None]:
    """Return alias -> resolved path (or None) for every known alias."""
    return {alias: str(resolve(alias)) if resolve(alias) else None
            for alias in sorted(ALIASES)}


def fetch_seclists(alias: str) -> Path | None:
    """Sparse-clone the SecLists subtree needed for this alias into
    ~/.parvsec/wordlists/SecLists/ and return the resolved path."""
    candidates = ALIASES.get(alias, [alias])
    # Find which SecLists directory we need
    needed_dirs = set()
    for rel in candidates:
        for prefix, sparse in SECLISTS_SPARSE.items():
            if rel.startswith(prefix):
                needed_dirs.add(sparse.rstrip("/"))
                break

    if not needed_dirs:
        # Not a SecLists alias (e.g. rockyou.txt) - can't fetch
        return None

    cache = Path.home() / ".parvsec" / "wordlists" / "SecLists"
    if not cache.exists():
        # Sparse clone
        cache.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([
            "git", "clone", "--depth", "1", "--filter=blob:none",
            "--sparse", "https://github.com/danielmiessler/SecLists.git",
            str(cache),
        ], capture_output=True, text=True, timeout=120)

    # Add sparse-checkout paths
    for d in needed_dirs:
        subprocess.run(
            ["git", "-C", str(cache), "sparse-checkout", "add", d],
            capture_output=True, text=True, timeout=60,
        )

    # Now try resolving again
    for rel in candidates:
        p = cache / rel
        if p.is_file():
            return p
    return None


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="wordlist-resolve.py",
                                 description="Resolve wordlist aliases to local paths.")
    ap.add_argument("alias", nargs="?", help="Wordlist alias or relative path")
    ap.add_argument("--list", action="store_true", help="List all known aliases and their status")
    ap.add_argument("--fetch", action="store_true",
                    help="If not found locally, sparse-clone from SecLists")
    ap.add_argument("--json", action="store_true", help="JSON output")
    args = ap.parse_args(argv[1:])

    if args.list:
        avail = list_available()
        if args.json:
            import json
            print(json.dumps(avail, indent=2))
        else:
            for alias, path in avail.items():
                status = path if path else "(not found)"
                print(f"  {alias:20s}  {status}")
        return 0

    if not args.alias:
        ap.print_help()
        return 2

    path = resolve(args.alias)
    if path:
        print(str(path))
        return 0

    if args.fetch:
        path = fetch_seclists(args.alias)
        if path:
            print(str(path))
            return 0
        print(f"error: could not fetch '{args.alias}' from SecLists", file=sys.stderr)
        return 1

    print(f"error: '{args.alias}' not found locally. Use --fetch to pull from SecLists.",
          file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
