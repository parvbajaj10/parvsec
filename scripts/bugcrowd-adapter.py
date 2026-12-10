#!/usr/bin/env python3
"""bugcrowd-adapter.py - autonomous Bugcrowd engagement onboarding for parvsec.

Given only a Bugcrowd session cookie jar, parvsec uses this to run the whole
front of a bug-bounty engagement itself: enumerate the programs the account can
access, read a program's full brief (scope, rules of engagement, safe harbor,
excluded vuln types, rewards) the ROBUST way (a headless browser rendering the
page exactly as a researcher's would - no fragile private-API scraping), and
generate a hard-gating parvsec context pack from it. After that the normal
blackbox lane (recon-mapper -> blackbox reviewers -> judge) takes over.

The platform is never a target: this only READS the programs the account owner is
authorised to see, and writes a context pack a human can review before testing.

Subcommands:
    list    --cookie-jar JAR [--category bug_bounty] [--json]
    brief   --cookie-jar JAR --slug SLUG [--json] [--out FILE]
    make-context --cookie-jar JAR --slug SLUG --out CONTEXT.md

Cookie jar format: a single line "name1=val1; name2=val2; ..." (a Cookie header),
or a Netscape cookie file. Never commit it; reference it by path.
Env: PARVSEC_BUGCROWD_COOKIE_JAR can supply the default jar path.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

BASE = "https://bugcrowd.com"
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
      "(KHTML, like Gecko) Version/26.0.1 Safari/605.1.15")
HOST_RE = re.compile(r"https?://[a-zA-Z0-9.-]+\.[a-z]{2,}(?:/[^\s)]*)?")
# section markers used to bound the in/out-of-scope regions in rendered text
IN_MARK = re.compile(r"\bIn scope\b", re.I)
OUT_MARK = re.compile(r"\bOut of scope\b", re.I)
END_MARK = re.compile(r"\b(Safe Harbor|Shared Code Base|Focus Areas|Excluded Vulnerability)", re.I)


def read_jar(path: str) -> str:
    p = Path(path)
    raw = p.read_text(encoding="utf-8").strip()
    if raw.startswith("# Netscape") or "\t" in raw:
        parts = []
        for line in raw.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            f = line.split("\t")
            if len(f) >= 7:
                parts.append(f"{f[5]}={f[6]}")
        return "; ".join(parts)
    return raw  # already a Cookie header line


def cookie_objects(header: str, domain=".bugcrowd.com"):
    out = []
    for part in header.split("; "):
        if "=" in part:
            n, v = part.split("=", 1)
            out.append({"name": n, "value": v, "domain": domain, "path": "/"})
    return out


# ---- list ----------------------------------------------------------------
def cmd_list(a) -> int:
    import urllib.request
    header = read_jar(a.cookie_jar)
    progs, page = [], 1
    while page <= a.max_pages:
        url = f"{BASE}/engagements.json?category={a.category}&sort_by=promoted&sort_direction=desc&page={page}"
        req = urllib.request.Request(url, headers={
            "Cookie": header, "User-Agent": UA, "Accept": "application/json",
            "Referer": f"{BASE}/engagements"})
        try:
            data = json.loads(urllib.request.urlopen(req, timeout=25).read())
        except Exception as exc:
            print(f"bugcrowd-adapter: list failed on page {page}: {exc}", file=sys.stderr)
            break
        engs = data.get("engagements", [])
        if not engs:
            break
        for e in engs:
            rs = e.get("rewardSummary") or {}
            progs.append({
                "name": e.get("name"), "slug": (e.get("briefUrl") or "").rsplit("/", 1)[-1],
                "reward": rs.get("summary"), "industry": e.get("industryName"),
                "scope_rank": e.get("scopeRank"), "access": e.get("accessStatus"),
                "private": e.get("isPrivate"),
            })
        if len(engs) < 15:
            break
        page += 1
    if a.json:
        print(json.dumps(progs, indent=2))
    else:
        print(f"{len(progs)} {a.category} programs accessible:")
        for p in sorted(progs, key=lambda x: -(x.get("scope_rank") or 0)):
            print(f"  [scope {p['scope_rank']}] {p['name']:38.38}  {str(p['reward']):16.16}  "
                  f"{str(p['industry']):14.14}  {p['slug']}")
    return 0


# ---- brief (headless render) ---------------------------------------------
def extract_scope(body: str) -> dict:
    """Split the rendered brief text into in-scope / out-of-scope host regions."""
    im = IN_MARK.search(body)
    om = OUT_MARK.search(body, im.end() if im else 0)
    in_region = body[im.end():om.start()] if (im and om) else ""
    if om:
        em = END_MARK.search(body, om.end())
        out_region = body[om.end():em.start() if em else len(body)]
    else:
        out_region = ""

    def hosts(region):
        seen, res = set(), []
        for m in HOST_RE.findall(region):
            h = m.rstrip(".,);")
            if "bugcrowd" in h or "owasp.org" in h or "wikipedia" in h:
                continue
            if h not in seen:
                seen.add(h); res.append(h)
        return res
    return {"in_scope": hosts(in_region), "out_of_scope": hosts(out_region)}


def read_brief(cookie_jar: str, slug: str) -> dict:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise SystemExit("bugcrowd-adapter: playwright required for brief reading "
                         "(`pip install playwright`); listing still works without it.")
    header = read_jar(cookie_jar)
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True)
        ctx = browser.new_context(user_agent=UA)
        ctx.add_cookies(cookie_objects(header))
        page = ctx.new_page()
        page.goto(f"{BASE}/engagements/{slug}", wait_until="networkidle", timeout=45000)
        try:
            page.wait_for_selector("text=/In scope/i", timeout=15000)
        except Exception:
            pass
        page.wait_for_timeout(2500)
        title = page.title()
        body = page.inner_text("body")
        browser.close()
    scope = extract_scope(body)
    low = body.lower()
    return {
        "slug": slug, "title": title,
        "safe_harbor": "safe harbor" in low,
        "nondisclosure": "does not allow disclosure" in low or "nondisclosure" in low,
        "in_scope": scope["in_scope"], "out_of_scope": scope["out_of_scope"],
        "has_focus_areas": "focus areas" in low,
        "has_excluded": "excluded" in low,
        "public_access": "publicly accessible" in low,
        # keep the raw policy text so make-context / a human can read RoE nuance
        "policy_text": body,
    }


def cmd_brief(a) -> int:
    b = read_brief(a.cookie_jar, a.slug)
    b_public = {k: v for k, v in b.items() if k != "policy_text"}
    if a.out:
        Path(a.out).write_text(json.dumps(b, indent=2), encoding="utf-8")
    if a.json:
        print(json.dumps(b_public, indent=2))
    else:
        print(f"BRIEF: {b['title']}")
        print(f"  safe_harbor={b['safe_harbor']}  nondisclosure={b['nondisclosure']}  "
              f"public_access={b['public_access']}")
        print(f"  in-scope ({len(b['in_scope'])}):")
        for h in b["in_scope"]:
            print("    +", h)
        print(f"  out-of-scope ({len(b['out_of_scope'])}):")
        for h in b["out_of_scope"]:
            print("    -", h)
    return 0


# ---- make-context --------------------------------------------------------
CONTEXT_TMPL = """# Engagement Context - {title} (Bugcrowd)

## §1 Authorization
- Authorizing party: the program owner, via its Bugcrowd program `{slug}`.
- Authority basis: Bugcrowd program policy{safe_harbor_line}. Read + confirmed by
  parvsec's bugcrowd-adapter on {date}.
- The platform (bugcrowd.com) is NOT a target. Only in-scope hosts below are targets.

## §2 Scope

### In scope (test ONLY these)
{in_scope_block}

### Out of scope (NEVER test / do not report)
{out_scope_block}
- Every host in the program's out-of-scope PDF (if any).
- Any host of the program NOT expressly listed in scope. Record as observed, move on.
- bugcrowd.com and all Bugcrowd infrastructure.

### Prohibited techniques
- No DoS / high-volume automated scanning that could degrade availability.
- No social engineering, physical, spam/mass-email.
- No exfiltration of real user PII. Prove findings with a MINIMAL benign PoC, then stop.
- No destructive actions.

## §3 Rules of engagement
- Max request rate: {rps} req/s per host. Back off on 429/5xx.
- PoC depth: benign-poc (observe-only on anything touching real PII).
- Data handling: redact secrets/PII in artifacts; store references, not raw values.
- Submission: NONE without the account owner's explicit approval.
- Disclosure: {disclosure}.

## §4 Test credentials
- {creds_line}

## §13 Severity calibration
- Rating taxonomy: Bugcrowd VRT.
- Review the full RoE / excluded-vuln-types in the brief before filing (parvsec
  stored the rendered policy text alongside this pack).

## §16 Lanes
lanes:
  blackbox: true
  code: false
  ctf: false
"""


def cmd_make_context(a) -> int:
    from datetime import date
    b = read_brief(a.cookie_jar, a.slug)
    ins = "\n".join(f"- {h}" for h in b["in_scope"]) or "- (none parsed - review the brief manually)"
    outs = "\n".join(f"- {h}" for h in b["out_of_scope"]) or "- (none parsed)"
    ctx = CONTEXT_TMPL.format(
        title=b["title"].replace(" - Bugcrowd", ""), slug=a.slug,
        safe_harbor_line=" + explicit Safe Harbor clause" if b["safe_harbor"] else " (NO safe-harbor clause detected - verify before testing)",
        date=date.today().isoformat(),
        in_scope_block=ins, out_scope_block=outs,
        rps=a.rps,
        disclosure="NONDISCLOSURE - keep findings private" if b["nondisclosure"] else "per program policy",
        creds_line="None - targets publicly accessible (anonymous testing)." if b["public_access"]
                   else "Set per §4; obtain two same-privilege accounts for cross-tenant tests.",
    )
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(ctx, encoding="utf-8")
    # stash the rendered policy text next to the pack for human review
    Path(a.out).with_name("brief-policy.txt").write_text(b["policy_text"], encoding="utf-8")
    print(f"bugcrowd-adapter: wrote context pack -> {a.out}")
    print(f"  in-scope={len(b['in_scope'])} out-of-scope={len(b['out_of_scope'])} "
          f"safe_harbor={b['safe_harbor']} public_access={b['public_access']}")
    if not b["safe_harbor"]:
        print("  WARNING: no safe-harbor clause detected - a human must verify authorization before testing.")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="bugcrowd-adapter.py")
    default_jar = os.environ.get("PARVSEC_BUGCROWD_COOKIE_JAR", "")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pl = sub.add_parser("list")
    pl.add_argument("--cookie-jar", default=default_jar, required=not default_jar)
    pl.add_argument("--category", default="bug_bounty")
    pl.add_argument("--max-pages", type=int, default=5)
    pl.add_argument("--json", action="store_true")
    pl.set_defaults(func=cmd_list)

    pb = sub.add_parser("brief")
    pb.add_argument("--cookie-jar", default=default_jar, required=not default_jar)
    pb.add_argument("--slug", required=True)
    pb.add_argument("--json", action="store_true")
    pb.add_argument("--out", default="")
    pb.set_defaults(func=cmd_brief)

    pc = sub.add_parser("make-context")
    pc.add_argument("--cookie-jar", default=default_jar, required=not default_jar)
    pc.add_argument("--slug", required=True)
    pc.add_argument("--out", required=True)
    pc.add_argument("--rps", default="2")
    pc.set_defaults(func=cmd_make_context)

    a = ap.parse_args(argv[1:])
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
