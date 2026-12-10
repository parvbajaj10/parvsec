"""blackboard.py maintains the engagement blackboard and, crucially, composes
isolated primitives into multi-step attack chains by linking grants -> requires.
The composition is the load-bearing feature (isolated findings -> advanced chains),
so it gets direct tests.
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "blackboard.py"


def _run(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)


def _seed_chain(bb):
    """auth -> ssrf -> admin: a classic composed chain."""
    _run("init", str(bb), "--engagement", "t", "--lane", "blackbox")
    _run("add-primitive", str(bb), "--id", "P-auth", "--class", "auth",
         "--summary", "login", "--grants", "authenticated-user", "--verified")
    _run("add-primitive", str(bb), "--id", "P-ssrf", "--class", "SSRF", "--summary", "ssrf",
         "--requires", "authenticated-user", "--grants", "internal-http-egress", "--verified")
    _run("add-primitive", str(bb), "--id", "P-admin", "--class", "IDOR", "--summary", "internal admin read",
         "--requires", "internal-http-egress", "--grants", "admin-data-read", "--verified")


def test_init_creates_valid_blackboard(tmp_path):
    bb = tmp_path / "bb.json"
    r = _run("init", str(bb), "--engagement", "acme")
    assert r.returncode == 0 and bb.exists()
    data = json.loads(bb.read_text())
    assert data["engagement"] == "acme"
    assert data["primitives"] == [] and data["chains"] == []


def test_add_primitive_is_idempotent(tmp_path):
    bb = tmp_path / "bb.json"
    _run("init", str(bb), "--engagement", "t")
    _run("add-primitive", str(bb), "--id", "P1", "--class", "SSRF", "--summary", "a", "--grants", "x")
    _run("add-primitive", str(bb), "--id", "P1", "--class", "SSRF", "--summary", "updated", "--grants", "x,y")
    data = json.loads(bb.read_text())
    prims = [p for p in data["primitives"] if p["id"] == "P1"]
    assert len(prims) == 1 and prims[0]["summary"] == "updated" and prims[0]["grants"] == ["x", "y"]


def test_compose_finds_multistep_chain(tmp_path):
    bb = tmp_path / "bb.json"
    _seed_chain(bb)
    r = _run("compose", str(bb), "--write")
    assert r.returncode == 0
    # the full 3-step chain must be discovered
    assert "P-auth -> P-ssrf -> P-admin" in r.stdout
    data = json.loads(bb.read_text())
    steps = [tuple(c["steps"]) for c in data["chains"]]
    assert ("P-auth", "P-ssrf", "P-admin") in steps
    full = next(c for c in data["chains"] if c["steps"] == ["P-auth", "P-ssrf", "P-admin"])
    assert full["verified"] is True and full["auto_composed"] is True


def test_compose_no_links_no_chains(tmp_path):
    bb = tmp_path / "bb.json"
    _run("init", str(bb), "--engagement", "t")
    # two primitives that don't connect (no grants feed the other's requires)
    _run("add-primitive", str(bb), "--id", "A", "--class", "XSS", "--summary", "a", "--grants", "js-exec")
    _run("add-primitive", str(bb), "--id", "B", "--class", "SQLi", "--summary", "b",
         "--requires", "db-access", "--grants", "data")
    r = _run("compose", str(bb))
    assert "no multi-step chains" in r.stdout


def test_compose_is_idempotent_on_write(tmp_path):
    bb = tmp_path / "bb.json"
    _seed_chain(bb)
    _run("compose", str(bb), "--write")
    _run("compose", str(bb), "--write")  # second write must not duplicate
    data = json.loads(bb.read_text())
    steps = [tuple(c["steps"]) for c in data["chains"]]
    assert len(steps) == len(set(steps)), "compose --write duplicated chains"


def test_validate_passes_and_catches_break(tmp_path):
    bb = tmp_path / "bb.json"
    _seed_chain(bb)
    result = _run("validate", str(bb))
    assert result.returncode == 0
    # break the schema: primitive missing required 'grants'
    data = json.loads(bb.read_text())
    data["primitives"].append({"id": "bad", "class": "x", "summary": "no grants"})
    bb.write_text(json.dumps(data))
    result = _run("validate", str(bb))
    if "jsonschema not installed" in result.stdout:
        pytest.skip("jsonschema not installed; structural fallback cannot catch field-level breaks")
    assert result.returncode == 1
