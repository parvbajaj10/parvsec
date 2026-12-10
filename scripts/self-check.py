#!/usr/bin/env python3
"""self-check.py - whole-plugin consistency audit.

Catches the class of defect that only shows up when you actually run an agent:
a prompt telling you to use a tool the agent was never granted, a reference to a
renamed script, a legacy field name left behind by a refactor, an env var that no
longer exists. Cheaper than launching 29 agents to find the same thing.

Run it in CI alongside check-pattern-wiring.py.

Usage: self-check.py [--plugin-root PATH] [--strict]
Exit: 0 clean (warnings allowed), 1 errors found, 2 usage error.
"""
from __future__ import annotations
import argparse, json, re, sys
from pathlib import Path

FM = re.compile(r'\A---\n(.*?)\n---', re.S)
# An over-long description gets truncated in the agent/skill picker, so the
# reader never sees the end of it. 1024 matches the cap the upstream plugin
# linter enforces.
DESC_HARD_CAP = 1024
TOOL_BASES = {"Read","Write","Edit","Grep","Glob","Bash","Agent","Skill","ToolSearch",
              "WebFetch","WebSearch","TaskCreate","TaskUpdate","TaskList","TaskOutput",
              "NotebookEdit","Artifact"}
# Legacy-token denylist lives in data/legacy-tokens.txt so this file carries no
# such strings itself and the list is editable without touching code.
def load_legacy(root: Path) -> dict[str, str]:
    f = root / "data" / "legacy-tokens.txt"
    out: dict[str, str] = {}
    if not f.exists():
        return out
    for line in f.read_text(encoding="utf-8").splitlines():
        line = line.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        pat, _, why = line.partition("\t")
        if pat and why:
            out[pat.strip()] = why.strip()
    return out

def fm_of(p: Path):
    m = FM.match(p.read_text(encoding="utf-8", errors="ignore"))
    return m.group(1) if m else None

def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--plugin-root", default=None)
    ap.add_argument("--strict", action="store_true", help="treat warnings as errors")
    a = ap.parse_args(argv[1:])
    root = Path(a.plugin_root).resolve() if a.plugin_root else Path(__file__).resolve().parent.parent

    agents_d, skills_d, scripts_d = root/"agents", root/"skills", root/"scripts"
    if not agents_d.is_dir():
        print(f"no agents/ under {root}", file=sys.stderr); return 2

    agents   = {p.stem for p in agents_d.glob("*.md")}
    scripts  = {p.name for p in scripts_d.iterdir() if p.is_file()} if scripts_d.is_dir() else set()
    schemas  = {p.name for p in (root/"schemas").glob("*.json")}
    patterns = {d.name for d in (root/"data"/"patterns").iterdir() if d.is_dir()} if (root/"data"/"patterns").is_dir() else set()
    templates= {p.name for p in (root/"templates").glob("*.md")}
    env_declared = set()
    pj = root/".claude-plugin"/"plugin.json"
    if pj.exists():
        env_declared = {f"PARVSEC_{k.upper()}" for k in json.loads(pj.read_text()).get("userConfig", {})}

    LEGACY = load_legacy(root)
    errors, warns = [], []
    md_files = sorted(list(agents_d.glob("*.md")) + list(skills_d.rglob("SKILL.md"))
                      + list((root / "data" / "patterns").glob("*/SKILL.md")))

    # ---------- per-file checks ----------
    for f in md_files:
        rel = f.relative_to(root)
        txt = f.read_text(encoding="utf-8", errors="ignore")
        # Artefact-reference checks must ignore fenced code blocks: pattern docs
        # quote *vulnerable example* workflows and scripts, and those filenames
        # are illustrations, not references to files this plugin ships.
        refs_txt = re.sub(r'```.*?```', '', txt, flags=re.S)
        fm  = fm_of(f)
        is_agent = f.parent == agents_d

        if fm is None:
            errors.append(f"{rel}: no YAML frontmatter"); continue

        is_pattern = "data/patterns" in str(rel).replace("\\", "/")
        need = (("name","description","model","color","tools") if is_agent
                else ("name","description"))
        for k in need:
            if not re.search(rf'^{k}:', fm, re.M):
                errors.append(f"{rel}: missing frontmatter `{k}`")

        dm = (re.search(r'^description: >-\n((?:  .*\n)+)', fm, re.M)
              or re.search(r'^description:\s*(.+)$', fm, re.M))
        if dm:
            rendered = " ".join(l.strip() for l in dm.group(1).strip().splitlines())
            if len(rendered) > DESC_HARD_CAP:
                errors.append(f"{rel}: description is {len(rendered)} chars "
                              f"(hard cap {DESC_HARD_CAP}) - it will be truncated in the picker")

        nm = re.search(r'^name:\s*(\S+)', fm, re.M)
        expect = f.stem if is_agent else f.parent.name
        if nm and nm.group(1).strip('"\'') != expect:
            errors.append(f"{rel}: name `{nm.group(1)}` != `{expect}`")

        # legacy tokens
        for pat, why in LEGACY.items():
            for m in re.finditer(pat, txt, re.I):
                line = txt[:m.start()].count("\n") + 1
                errors.append(f"{rel}:{line}: legacy token `{m.group(0)}` ({why})")

        # declared tools
        granted = set()
        sec = re.search(r'^tools:\n((?:\s+-\s+.*\n)+)', fm, re.M)
        if sec:
            for line in sec.group(1).splitlines():
                t = line.strip().lstrip("- ").strip()
                base = t.split("(")[0]
                granted.add(base)
                if base not in TOOL_BASES and not base.startswith("mcp__"):
                    errors.append(f"{rel}: unknown tool `{t}`")

        # body references a tool the agent was never granted
        if is_agent:
            body = txt[len(fm)+8:]
            for tool in ("WebFetch","WebSearch","ToolSearch","Agent","Skill","Edit","Write"):
                # only flag an explicit instruction to use it
                if re.search(rf'\b(use|call|invoke)\s+(the\s+)?`{tool}`', body) and tool not in granted:
                    warns.append(f"{rel}: body instructs use of `{tool}` but it is not in tools:")

        # referenced artefacts must exist
        # Only flag a script path that is plugin-rooted or actually invoked.
        # Pattern docs legitimately discuss scripts in a TARGET repo (e.g. "the
        # attacker's PR can modify `scripts/notify.sh`"), which is prose about
        # someone else's tree, not a reference to a file this plugin ships.
        invoked = re.findall(
            r'(?:python3?\s+|bash\s+|sh\s+|\./|\$\{plugin_root\}/|\$\{CLAUDE_PLUGIN_ROOT\}/|\{plugin_root\}/)'
            r'scripts/([A-Za-z0-9_.-]+\.(?:py|sh))', refs_txt)
        for s in set(invoked):
            if s not in scripts:
                errors.append(f"{rel}: invokes missing script `scripts/{s}`")
        for s in set(re.findall(r'schemas/([A-Za-z0-9_.-]+\.json)', refs_txt)):
            if s not in schemas:
                errors.append(f"{rel}: references missing schema `schemas/{s}`")
        for s in set(re.findall(r'templates/([A-Za-z0-9_.-]+\.md)', refs_txt)):
            if s not in templates:
                errors.append(f"{rel}: references missing template `templates/{s}`")
        for s in set(re.findall(r'data/patterns/([a-z0-9-]+)/SKILL\.md', refs_txt)):
            if s not in patterns:
                errors.append(f"{rel}: references missing pattern `{s}`")
        # env vars
        for v in set(re.findall(r'\$\{?(PARVSEC_[A-Z_]+)', txt)):
            if env_declared and v not in env_declared and v not in {
                "PARVSEC_NON_INTERACTIVE","PARVSEC_CI","PARVSEC_PARTIAL","PARVSEC_SCAN_COMPLETE",
                "PARVSEC_CTF_COMPLETE","PARVSEC_THREAT_CONTEXT_COMPLETE","PARVSEC_THREAT_MODEL_COMPLETE",
                "PARVSEC_PATTERN_GEN_COMPLETE","PARVSEC_PULL_CONTEXT_PACK_COMPLETE","PARVSEC_PATTERN_AUDIT",
                "PARVSEC_TRACKER_PROJECT_KEY","PARVSEC_TRACKER_BOARD_ID","PARVSEC_TRACKER_URL",
                "PARVSEC_CONTEXT_PACK_REMOTE","PARVSEC_CONTEXT_PACK_BRANCH","PARVSEC_EXTERNAL_SKILLS_DIR",
                "PARVSEC_CTF_VENV","PARVSEC_CTF_USER","PARVSEC_CTF_PASS","PARVSEC_CI_MIRROR_DIR",
                "PARVSEC_PR_CONTEXT_CACHE_DIR","PARVSEC_PR_CONTEXT_CACHE_DISABLED","PARVSEC_PR_FAST_REVIEWERS",
                "PARVSEC_HISTORY_CACHE_DIR","PARVSEC_CRED_USER_A","PARVSEC_CRED_USER_B","PARVSEC_CRED_ADMIN",
            }:
                warns.append(f"{rel}: env var `{v}` not declared in plugin.json userConfig")

    # ---------- cross-file checks ----------
    orch = agents_d/"parvsec.md"
    if orch.exists():
        t = orch.read_text(encoding="utf-8")
        declared = set(re.findall(r'^- `([a-z][a-z0-9-]+)` -', t, re.M))
        for ag in sorted(agents - {"parvsec"}):
            if ag not in declared:
                errors.append(f"agents/parvsec.md: sub-agent `{ag}` exists but is not in the delegation roster")

    # every reviewer that owns patterns must have the discovery section
    lanes = {}
    for d in sorted(p for p in (root/"data"/"patterns").iterdir() if p.is_dir()):
        f2 = fm_of(d/"SKILL.md") or ""
        m = re.search(r'^reviewer_lane:\s*"?([^"\n]+)', f2, re.M)
        if m: lanes.setdefault(m.group(1).strip(), []).append(d.name)
        am = re.search(r'^also_lanes:\s*(.*)$', f2, re.M)
        if am:
            for extra in re.findall(r'[\'"]([a-z][a-z0-9-]+)[\'"]', am.group(1)):
                lanes.setdefault(extra, []).append(d.name)
    for lane in lanes:
        p = agents_d/f"{lane}.md"
        if not p.exists():
            errors.append(f"data/patterns: lane `{lane}` has no agent")
        elif "PATTERN DISCOVERY" not in p.read_text(encoding="utf-8"):
            errors.append(f"agents/{lane}.md: owns {len(lanes[lane])} patterns but has no PATTERN DISCOVERY section")

    # -fast variants must resolve the parent lane
    for f in agents_d.glob("*-fast.md"):
        parent = f.stem[:-5]
        t = f.read_text(encoding="utf-8")
        if "PATTERN DISCOVERY" in t and f"`{parent}`" not in t:
            errors.append(f"agents/{f.name}: fast variant does not resolve parent lane `{parent}`")

    print(f"self-check: files={len(md_files)} agents={len(agents)} patterns={len(patterns)} "
          f"errors={len(errors)} warnings={len(warns)}")
    for e in errors: print(f"  ERROR {e}")
    for w in warns:  print(f"  warn  {w}")
    if errors or (a.strict and warns): return 1
    print("clean")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
