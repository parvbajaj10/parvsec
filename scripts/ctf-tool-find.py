#!/usr/bin/env python3
"""ctf-tool-find.py - discover the canonical open-source repo for a tool.

When a CTF needs a tool that is in NO package manager (not on pip/brew/apt/gem/
cargo/go, and not in ensure-tool.py's registry), tool-brewer used to be stuck: its
git-clone tier assumed it already knew the repo URL. This finds it.

Given a tool name (or capability keywords) it queries the GitHub search API, ranks
the candidates the way a careful human would - exact-name match, stars, recent
activity, known-good orgs, penalising forks/archived/stale/low-star repos - and
prints ranked candidates as JSON so tool-brewer can pick a safe one to clone+build.

It ONLY discovers and ranks. It never clones or executes anything - installing the
code it points at is tool-brewer's job, with human-visible logging, after this
script has surfaced the risk signals. That separation is deliberate: discovery is
pure and testable; running untrusted build scripts is not.

Auth: uses `gh api` when the GitHub CLI is available (higher rate limit), else an
unauthenticated request to api.github.com (works, rate-limited to ~10 req/min).

Usage:
    ctf-tool-find.py <tool-or-keywords> [--top N] [--json] [--lang LANG]
Exit codes:
    0 = candidates found
    2 = nothing found / network or CLI unavailable (tool-brewer falls back)
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

# Orgs that ship the tools CTF players actually use. A hit here is a strong
# trust signal (it is the upstream, not a random mirror or typosquat fork).
TRUSTED_ORGS = frozenset({
    "projectdiscovery", "radareorg", "radare", "rizinorg", "NationalSecurityAgency",
    "angr", "Gallopsled", "pwndbg", "hugsy", "longld", "JonathanSalwan",
    "sqlmapproject", "danielmiessler", "OWASP", "ffuf", "OJ", "epi052",
    "sherlock-project", "s0md3v", "swisskyrepo", "carlospolop", "aquasecurity",
    "google", "microsoft", "facebook", "trailofbits", "volatilityfoundation",
    "vulnersCom", "maurosoria", "ticarpi", "wpscanteam", "iBotPeaches",
    "skylot", "GeoSn0w", "keystone-engine", "capstone-engine", "unicorn-engine",
    "Z3Prover", "sagemath", "fpylll", "defparam", "hakluke", "tomnomnom",
    "michenriksen", "projectdiscovery",
})


def _iso_age_days(iso: str) -> float | None:
    """Age in days of an ISO8601 timestamp, or None if unparseable."""
    if not iso:
        return None
    try:
        s = iso.replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0
    except ValueError:
        return None


def score_candidate(repo: dict, query: str) -> tuple[float, list[str]]:
    """Return (score, risk_notes) for one GitHub repo search result.

    Higher score = a safer, more-likely-correct match. Risk notes are surfaced
    verbatim so tool-brewer (and the human reading the log) sees WHY a repo ranked
    where it did before any code is cloned."""
    notes: list[str] = []
    score = 0.0

    name = (repo.get("name") or "").lower()
    full = (repo.get("full_name") or "")
    owner = full.split("/")[0] if "/" in full else ""
    q = query.lower().strip()

    # Exact / prefix name match is the strongest correctness signal.
    if name == q:
        score += 50
    elif q in name or name in q:
        score += 20
    else:
        notes.append(f"name '{name}' does not match query '{q}' - verify this is the right tool")

    # Stars: popularity is a weak-but-real trust proxy. Log-ish buckets.
    stars = int(repo.get("stargazers_count") or 0)
    if stars >= 5000:
        score += 30
    elif stars >= 1000:
        score += 22
    elif stars >= 200:
        score += 14
    elif stars >= 50:
        score += 6
    else:
        notes.append(f"only {stars} stars - low-popularity repo, inspect before building")

    # Trusted upstream org.
    if owner in TRUSTED_ORGS:
        score += 25
    # Recency: an actively-maintained tool is safer and more likely to build.
    age = _iso_age_days(repo.get("pushed_at") or "")
    if age is not None:
        if age <= 365:
            score += 12
        elif age <= 365 * 2:
            score += 4
        else:
            notes.append(f"no push in ~{int(age/365)}y - stale, may not build on a modern toolchain")

    # Hard penalties: forks and archived repos are rarely what you want.
    if repo.get("fork"):
        score -= 25
        notes.append("is a FORK - prefer the upstream repo")
    if repo.get("archived"):
        score -= 30
        notes.append("ARCHIVED - unmaintained, prefer an active alternative")

    return score, notes


def _detect_build_hint(repo: dict) -> str:
    """A coarse build-system guess from the repo's primary language, so
    tool-brewer knows which build tier to try first. Refined by the actual repo
    contents after clone."""
    lang = (repo.get("language") or "").lower()
    return {
        "python": "pip install . (setup.py/pyproject)",
        "go": "go install ./... or go build",
        "rust": "cargo install --path .",
        "c": "make / ./configure && make / cmake",
        "c++": "cmake / make",
        "ruby": "gem build *.gemspec && gem install, or rake install",
        "shell": "run the documented install.sh (inspect it first)",
    }.get(lang, "inspect README for build steps")


def search_github(query: str, lang: str | None, top: int) -> list[dict]:
    """Query the GitHub repo search API. Prefers `gh api` (auth, higher limit);
    falls back to an unauthenticated request. Returns the raw items list (may be
    empty). Raises RuntimeError only on a hard transport failure."""
    q = query
    if lang:
        q += f" language:{lang}"
    # sort by stars, most-starred first; we re-rank locally anyway.
    per_page = max(top * 3, 15)  # over-fetch so local ranking has choices

    if shutil.which("gh"):
        try:
            out = subprocess.run(
                ["gh", "api", "-X", "GET", "search/repositories",
                 "-f", f"q={q}", "-f", "sort=stars", "-f", "order=desc",
                 "-f", f"per_page={per_page}"],
                capture_output=True, text=True, timeout=30,
            )
            if out.returncode == 0 and out.stdout.strip():
                return json.loads(out.stdout).get("items", [])
        except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError):
            pass  # fall through to unauthenticated

    # Unauthenticated fallback via urllib (no extra deps).
    try:
        import urllib.parse
        import urllib.request
        url = ("https://api.github.com/search/repositories?"
               + urllib.parse.urlencode(
                   {"q": q, "sort": "stars", "order": "desc", "per_page": per_page}))
        req = urllib.request.Request(url, headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "parvsec-ctf-tool-find",
        })
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8")).get("items", [])
    except Exception as exc:  # network down, rate-limited, etc.
        raise RuntimeError(f"GitHub search unavailable: {exc}")


def rank_candidates(items: list[dict], query: str, top: int) -> list[dict]:
    """Score, sort, and shape the top candidates for tool-brewer to consume."""
    ranked = []
    for repo in items:
        score, notes = score_candidate(repo, query)
        ranked.append({
            "full_name": repo.get("full_name"),
            "clone_url": repo.get("clone_url"),
            "html_url": repo.get("html_url"),
            "stars": int(repo.get("stargazers_count") or 0),
            "language": repo.get("language"),
            "pushed_at": repo.get("pushed_at"),
            "archived": bool(repo.get("archived")),
            "fork": bool(repo.get("fork")),
            "description": (repo.get("description") or "")[:200],
            "build_hint": _detect_build_hint(repo),
            "score": round(score, 1),
            "risk_notes": notes,
        })
    ranked.sort(key=lambda c: c["score"], reverse=True)
    return ranked[:top]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="ctf-tool-find.py")
    ap.add_argument("query", help="tool name or capability keywords")
    ap.add_argument("--top", type=int, default=5)
    ap.add_argument("--lang", default=None, help="restrict to a GitHub language, e.g. python/go/rust/c")
    ap.add_argument("--json", action="store_true", help="emit JSON (default: human table)")
    a = ap.parse_args(argv[1:])

    try:
        items = search_github(a.query, a.lang, a.top)
    except RuntimeError as exc:
        print(f"ctf-tool-find: {exc}", file=sys.stderr)
        print("  Fallback: search github.com manually, or ask the operator for the repo URL.",
              file=sys.stderr)
        return 2

    candidates = rank_candidates(items, a.query, a.top)
    if not candidates:
        print(f"ctf-tool-find: no repositories found for '{a.query}'", file=sys.stderr)
        return 2

    if a.json:
        print(json.dumps({"query": a.query, "candidates": candidates}, indent=2))
        return 0

    print(f"# top {len(candidates)} candidate repo(s) for '{a.query}' (inspect before building):")
    for c in candidates:
        flags = []
        if c["archived"]:
            flags.append("ARCHIVED")
        if c["fork"]:
            flags.append("FORK")
        flag_s = f" [{' '.join(flags)}]" if flags else ""
        print(f"  {c['score']:>5}  {c['full_name']}  ({c['stars']}*, {c['language']}){flag_s}")
        print(f"         {c['clone_url']}")
        print(f"         build: {c['build_hint']}")
        if c["risk_notes"]:
            print(f"         risk: {'; '.join(c['risk_notes'])}")
    print("# tool-brewer: pick the highest-scoring low-risk match, clone, build, verify, then register.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
