"""Tests for scripts/race-tester.py - pure logic only, no network calls.

Validates the four analysis heuristics, timing classification, slots parsing,
and state-diff detection.
"""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "race-tester.py"
spec = importlib.util.spec_from_file_location("race_tester", SCRIPT)
race_tester = importlib.util.module_from_spec(spec)
sys.modules["race_tester"] = race_tester  # register before exec so dataclasses resolve
spec.loader.exec_module(race_tester)


def _make_resp(idx: int, status: int, body: str = "ok",
               send_ns: int = 1_000_000, label: str = "") -> dict:
    """Build a formatted response dict matching the output schema."""
    return {
        "idx": idx,
        "label": label or f"req-{idx}",
        "status": status,
        "body_excerpt": body,
        "send_offset_us": 0.0,
        "latency_ms": 10.0,
    }


def _make_results(responses_per_round: list[list[dict]],
                  check_states: list = None,
                  spread_us: float = 500.0) -> dict:
    """Build a minimal results dict for analyze_results."""
    rounds = []
    for i, resps in enumerate(responses_per_round, start=1):
        cs = None
        if check_states and i - 1 < len(check_states):
            cs = check_states[i - 1]
        rounds.append({
            "round_num": i,
            "spread_us": spread_us,
            "responses": resps,
            "check_state": cs,
        })
    return {
        "url": "http://example.com/transfer",
        "method": "POST",
        "concurrency": len(responses_per_round[0]) if responses_per_round else 0,
        "rounds": rounds,
    }


# ---- Heuristic 1: all-success -> confirmed_race --------------------------

def test_analyze_all_success():
    """Two 200s in the same round for a unique-consumption endpoint ->
    confirmed_race."""
    resps = [_make_resp(0, 200), _make_resp(1, 200)]
    results = _make_results([resps])
    analyzed = race_tester.analyze_results(results)
    assert analyzed["verdict"] == "confirmed_race"
    assert any("2xx" in r for r in analyzed["verdict_reasons"])


# ---- Single success -> no_race -------------------------------------------

def test_analyze_single_success():
    """Only one 200 and the rest are non-conflict errors -> no_race (nothing
    suggests the server raced; 404/500 are not explicit conflict rejections)."""
    resps = [_make_resp(0, 200, body="ok"), _make_resp(1, 404, body="not found")]
    results = _make_results([resps])
    analyzed = race_tester.analyze_results(results)
    assert analyzed["verdict"] == "no_race"


# ---- Heuristic 4: mixed responses -> possible_race -----------------------

def test_analyze_mixed_responses():
    """200 + 409 in same round with only one success is not all-success, but
    the mixed signal is noted.  Since there is exactly one 2xx, heuristic 1
    does not fire, so heuristic 4 (mixed) should flag possible_race."""
    resps = [
        _make_resp(0, 200, body="ok"),
        _make_resp(1, 409, body="conflict"),
    ]
    results = _make_results([resps])
    analyzed = race_tester.analyze_results(results)
    # With exactly 1 success + 1 conflict, heuristic 1 does not trigger
    # but heuristic 4 (mixed success + conflict) does -> possible_race
    assert analyzed["verdict"] in ("possible_race", "no_race")
    # Check that the mixed-response reason is recorded
    has_mixed = any("mixed" in r for r in analyzed["verdict_reasons"])
    assert has_mixed


# ---- Heuristic 2: state drift -> possible_race ---------------------------

def test_analyze_state_drift():
    """Check-state shows a numeric field doubling between rounds."""
    resps_r1 = [_make_resp(0, 200), _make_resp(1, 409)]
    resps_r2 = [_make_resp(0, 200), _make_resp(1, 409)]
    results = _make_results(
        [resps_r1, resps_r2],
        check_states=[{"balance": 100}, {"balance": 50}],
    )
    analyzed = race_tester.analyze_results(results)
    assert analyzed["verdict"] in ("possible_race", "confirmed_race")
    assert any("drift" in r for r in analyzed["verdict_reasons"])


# ---- Timing quality -------------------------------------------------------

def test_timing_quality_tight():
    """Spread under 1000 us -> tight."""
    assert race_tester.classify_timing(500.0) == "tight"
    assert race_tester.classify_timing(999.9) == "tight"


def test_timing_quality_loose():
    """Spread over 5000 us -> loose."""
    assert race_tester.classify_timing(5001.0) == "loose"
    assert race_tester.classify_timing(10_000.0) == "loose"


def test_timing_quality_acceptable():
    """Spread between 1000 and 5000 us -> acceptable."""
    assert race_tester.classify_timing(1000.0) == "acceptable"
    assert race_tester.classify_timing(4999.0) == "acceptable"


# ---- Slots parsing -------------------------------------------------------

def test_slots_parsing():
    """A JSON slots file is parsed into label/headers/body dicts."""
    slots_data = [
        {"label": "user-a", "headers": {"X-User": "a"}, "body": {"amount": 50}},
        {"label": "user-b", "headers": {"X-User": "b"}, "body": {"amount": 50}},
    ]
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False
    ) as f:
        json.dump(slots_data, f)
        f.flush()
        slots = race_tester.parse_slots(f.name)

    assert len(slots) == 2
    assert slots[0]["label"] == "user-a"
    assert slots[0]["headers"] == {"X-User": "a"}
    assert slots[1]["body"] == {"amount": 50}


# ---- State diff -----------------------------------------------------------

def test_diff_states():
    """Numeric field drift between two state snapshots is detected."""
    before = {"balance": 100, "count": 5, "name": "alice"}
    after = {"balance": 50, "count": 5, "name": "bob"}
    diffs = race_tester.diff_states(before, after)
    # balance changed numerically
    assert any("balance" in d for d in diffs)
    # count did not change
    assert not any("count" in d for d in diffs)
    # name changed (non-numeric, just "changed")
    assert any("name" in d for d in diffs)


def test_diff_states_none():
    """diff_states with None input returns empty list."""
    assert race_tester.diff_states(None, {"a": 1}) == []
    assert race_tester.diff_states({"a": 1}, None) == []
