"""`also_lanes` lets one pattern serve several reviewer lanes. Two validations
(GraphQL/DVGA and REST/Tiredful) showed that canonical cross-cutting classes
(BOLA, BFLA, mass-assignment, business-logic tampering) were lane-locked to the
blackbox reviewers and so their curated heuristics never loaded in a code review.
These tests lock in the fix: also_lanes entries must be real agents, and the
four REST classes must be reachable from the api-authz (code) lane.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATTERNS = sorted((ROOT / "data" / "patterns").glob("*/SKILL.md"))
AGENTS = {p.stem for p in (ROOT / "agents").glob("*.md")}


def _fm(text):
    m = re.match(r"\A---\n(.*?)\n---", text, re.S)
    return m.group(1) if m else ""


def _also_lanes(fm):
    m = re.search(r"^also_lanes:\s*(.*)$", fm, re.M)
    return re.findall(r"['\"]([a-z][a-z0-9-]+)['\"]", m.group(1)) if m else []


def test_also_lanes_entries_are_real_non_fast_agents():
    bad = []
    for f in PATTERNS:
        for lane in _also_lanes(_fm(f.read_text())):
            if lane not in AGENTS:
                bad.append(f"{f.parent.name}: also_lanes `{lane}` is not an agent")
            if lane.endswith("-fast"):
                bad.append(f"{f.parent.name}: also_lanes `{lane}` targets a -fast variant")
    assert not bad, "\n".join(bad)


def test_canonical_rest_classes_reachable_from_code_lane():
    want = {
        "bola-object-id-enumeration",
        "bfla-privileged-function-access",
        "mass-assignment-property-injection",
        "business-logic-parameter-tampering",
    }
    reachable = set()
    for f in PATTERNS:
        if f.parent.name not in want:
            continue
        fm = _fm(f.read_text())
        lane = re.search(r'^reviewer_lane:\s*"?([^"\n]+)', fm, re.M)
        lanes = {lane.group(1).strip('"\'')} if lane else set()
        lanes |= set(_also_lanes(fm))
        if "api-authz-reviewer" in lanes:
            reachable.add(f.parent.name)
    missing = want - reachable
    assert not missing, f"REST classes not reachable from api-authz code lane: {missing}"


def test_every_reviewer_discovery_clause_honors_also_lanes():
    """A reviewer that discovers patterns by lane must also honor also_lanes, else
    a multi-lane pattern silently won't load for it."""
    offenders = []
    for f in (ROOT / "agents").glob("*.md"):
        t = f.read_text()
        if "PATTERN DISCOVERY" in t and "reviewer_lane" in t and "also_lanes" not in t:
            offenders.append(f.name)
    assert not offenders, f"reviewers discover by lane but ignore also_lanes: {offenders}"
