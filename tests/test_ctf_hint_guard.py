"""Tests for scripts/ctf-hint-guard.py - the paid-hint human-approval gate."""
from __future__ import annotations
import json, subprocess, sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "ctf-hint-guard.py"

def run(*a, env=None):
    return subprocess.run([sys.executable, str(SCRIPT), *a],
                          capture_output=True, text=True, env=env)

FREE = '[{"id":1,"cost":0,"unlocked":false}]'
PAID_LOCKED = '[{"id":7,"cost":50,"unlocked":false}]'
PAID_UNLOCKED = '[{"id":7,"cost":50,"unlocked":true}]'

def test_free_hint_allowed():
    r = run("gate", "--hints-json", FREE, "--hint-id", "1")
    assert r.returncode == 0 and "FREE" in r.stdout

def test_paid_locked_blocked():
    r = run("gate", "--hints-json", PAID_LOCKED, "--hint-id", "7")
    assert r.returncode == 3
    assert "BLOCKED" in r.stdout and "50" in r.stdout

def test_paid_already_unlocked_allowed():
    # already unlocked -> reading it spends nothing
    r = run("gate", "--hints-json", PAID_UNLOCKED, "--hint-id", "7")
    assert r.returncode == 0 and "already unlocked" in r.stdout

def test_paid_approved_via_flag():
    r = run("gate", "--hints-json", PAID_LOCKED, "--hint-id", "7", "--approve-paid")
    assert r.returncode == 0 and "HUMAN-APPROVED" in r.stdout

def test_paid_approved_via_ids():
    r = run("gate", "--hints-json", PAID_LOCKED, "--hint-id", "7", "--approved-ids", "3,7,9")
    assert r.returncode == 0

def test_paid_approved_via_env():
    import os
    env = dict(os.environ, PARVSEC_CTF_APPROVED_HINTS="7")
    r = run("gate", "--hints-json", PAID_LOCKED, "--hint-id", "7", env=env)
    assert r.returncode == 0

def test_paid_approved_via_state(tmp_path):
    st = tmp_path / "state.json"
    # accepts both bare id and "challengeId:hintId" pairs
    st.write_text(json.dumps({"approved_hints": ["33:7"]}), encoding="utf-8")
    r = run("gate", "--hints-json", PAID_LOCKED, "--hint-id", "7", "--state", str(st))
    assert r.returncode == 0

def test_missing_hint_id_fails_closed():
    # A hint id that is not in the array has UNKNOWN cost. The gate must FAIL
    # CLOSED (treat as paid, BLOCK) rather than fall through as a usage-error
    # that callers read as "guard didn't apply" -> spend goes through unguarded.
    r = run("gate", "--hints-json", FREE, "--hint-id", "999")
    assert r.returncode == 3
    assert "UNKNOWN" in r.stdout or "BLOCKED" in r.stdout

# --- wargame regression: no hints[] array, bare POST /purchase-hint ---------
# This is the exact venatus.me shape that leaked 5 paid hints. The OLD guard
# exited 2 (usage error) on this input and the spend went through. It MUST now
# fail closed.

def test_wargame_no_array_no_cost_blocks():
    # No hints[] array anywhere, no explicit --cost -> cost UNKNOWN -> BLOCKED.
    r = run("gate", "--hint-id", "8")
    assert r.returncode == 3
    assert "UNKNOWN" in r.stdout

def test_wargame_explicit_cost_blocks_without_approval():
    r = run("gate", "--hint-id", "8", "--cost", "1")
    assert r.returncode == 3
    assert "PAID" in r.stdout and "1" in r.stdout

def test_wargame_explicit_cost_approved_allowed():
    r = run("gate", "--hint-id", "8", "--cost", "1", "--approve-paid")
    assert r.returncode == 0 and "HUMAN-APPROVED" in r.stdout

def test_wargame_explicit_free_allowed():
    r = run("gate", "--hint-id", "8", "--cost", "0")
    assert r.returncode == 0 and "FREE" in r.stdout

def test_wargame_approved_via_state(tmp_path):
    st = tmp_path / "state.json"
    st.write_text(json.dumps({"approved_hints": [8]}), encoding="utf-8")
    r = run("gate", "--hint-id", "8", "--cost", "1", "--state", str(st))
    assert r.returncode == 0

def test_classify_counts_free_and_paid():
    hints = '[{"id":1,"cost":0,"unlocked":true},{"id":2,"cost":40,"unlocked":false}]'
    r = run("classify", "--hints-json", hints)
    assert r.returncode == 0
    assert "1 free" in r.stdout and "1 PAID" in r.stdout

def test_detail_nested_under_challenge(tmp_path):
    # real codelivly shape: {"challenge":{"hints":[...]}}
    f = tmp_path / "detail.json"
    f.write_text(json.dumps({"challenge": {"hints": [{"id": 5, "cost": 80, "unlocked": False}]}}),
                 encoding="utf-8")
    r = run("gate", "--detail", str(f), "--hint-id", "5")
    assert r.returncode == 3

def test_alt_cost_key_price():
    # a platform that names the field `price` instead of `cost`
    r = run("gate", "--hints-json", '[{"id":1,"price":25,"unlocked":false}]', "--hint-id", "1")
    assert r.returncode == 3
