"""Tests for ctf-benchmark.py - park classification and metrics computation."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "ctf-benchmark.py"

sys.path.insert(0, str(ROOT / "scripts"))
import importlib
_mod = importlib.import_module("ctf-benchmark")
classify_park = _mod.classify_park
compute_metrics = _mod.compute_metrics
simulate_retry = _mod.simulate_retry
compare_runs = _mod.compare_runs


# ---------------------------------------------------------------------------
# Park classification tests (must match ctf-orchestrator.md decision tree)
# ---------------------------------------------------------------------------

def _ch(steps=0, reason="", notes=None):
    return {
        "id": "test",
        "name": "test",
        "category": "test",
        "value": 100,
        "status": "parked",
        "attempts": 0,
        "steps_used": steps,
        "flag": None,
        "notes": notes or [],
        "parked_reason": reason,
        "solved_by": None,
        "locked_by": None,
        "locked_at": None,
    }


class TestClassifyPark:
    def test_safeguard_trip_prefix(self):
        assert classify_park(_ch(5, "safeguard_trip: XSS blocked")) == "safeguard_trip_escalate"

    def test_safeguard_trip_keyword(self):
        assert classify_park(_ch(3, "cyber safeguard terminated exploit")) == "safeguard_trip_escalate"

    def test_safeguard_trip_low_steps(self):
        """Safeguard trips escalate even with low steps (not shallow_park)."""
        assert classify_park(_ch(2, "safeguard_trip: blocked")) == "safeguard_trip_escalate"

    def test_external_discord(self):
        assert classify_park(_ch(5, "requires Discord server access")) == "external_dependency"

    def test_external_human(self):
        assert classify_park(_ch(15, "needs human to paste flag from manual test")) == "external_dependency"

    def test_external_operator(self):
        assert classify_park(_ch(10, "operator must provide VPN credentials")) == "external_dependency"

    def test_shallow_park(self):
        assert classify_park(_ch(5, "no idea what to do")) == "shallow_park"

    def test_shallow_park_zero_steps(self):
        assert classify_park(_ch(0, "")) == "shallow_park"

    def test_promising_with_next_idea(self):
        assert classify_park(_ch(15, "stuck on final step", ["next_idea: try format string"])) == "promising"

    def test_promising_with_progress(self):
        assert classify_park(_ch(12, "confirmed injection point but can't close")) == "promising"

    def test_promising_with_verified(self):
        assert classify_park(_ch(20, "verified the vuln but exploit chain incomplete")) == "promising"

    def test_speculative(self):
        assert classify_park(_ch(12, "tried a few things, nothing worked")) == "speculative"

    def test_speculative_moderate_steps_no_leads(self):
        assert classify_park(_ch(15, "explored but dead end")) == "speculative"


# ---------------------------------------------------------------------------
# Metrics computation tests
# ---------------------------------------------------------------------------

def _state(challenges):
    return {"platform": "test", "challenges": challenges}


def _solved(name="s1", cat="web", value=100, steps=10):
    return {
        "id": name, "name": name, "category": cat, "value": value,
        "status": "solved", "attempts": 1, "steps_used": steps,
        "flag": "flag{test}", "notes": [], "parked_reason": None,
        "solved_by": "self", "locked_by": None, "locked_at": None,
    }


def _parked(name="p1", cat="crypto", value=200, steps=15, reason="stuck"):
    return {
        "id": name, "name": name, "category": cat, "value": value,
        "status": "parked", "attempts": 0, "steps_used": steps,
        "flag": None, "notes": [], "parked_reason": reason,
        "solved_by": None, "locked_by": None, "locked_at": None,
    }


def _unsolved(name="u1", cat="pwn", value=300):
    return {
        "id": name, "name": name, "category": cat, "value": value,
        "status": "unsolved", "attempts": 0, "steps_used": 0,
        "flag": None, "notes": [], "parked_reason": None,
        "solved_by": None, "locked_by": None, "locked_at": None,
    }


class TestComputeMetrics:
    def test_basic_counts(self):
        state = _state([_solved(), _parked(), _unsolved()])
        m = compute_metrics(state)
        assert m["summary"]["total_challenges"] == 3
        assert m["summary"]["solved"] == 1
        assert m["summary"]["parked"] == 1
        assert m["summary"]["unsolved"] == 1

    def test_solve_rate(self):
        state = _state([_solved("a"), _solved("b"), _unsolved("c"), _unsolved("d")])
        m = compute_metrics(state)
        assert m["summary"]["solve_rate_pct"] == 50.0

    def test_points(self):
        state = _state([_solved(value=100), _solved(value=200, name="s2"), _unsolved(value=500)])
        m = compute_metrics(state)
        assert m["summary"]["points_scored"] == 300
        assert m["summary"]["points_total"] == 800
        assert m["summary"]["points_pct"] == 37.5

    def test_efficiency(self):
        state = _state([_solved(steps=10, value=100), _solved(name="s2", steps=20, value=200)])
        m = compute_metrics(state)
        assert m["efficiency"]["avg_steps_solved"] == 15.0
        assert m["efficiency"]["points_per_step"] == 10.0

    def test_categories(self):
        state = _state([
            _solved(cat="web", value=100),
            _solved(cat="web", name="s2", value=200),
            _parked(cat="web", name="p1"),
            _unsolved(cat="crypto"),
        ])
        m = compute_metrics(state)
        assert m["categories"]["web"]["solved"] == 2
        assert m["categories"]["web"]["total"] == 3
        assert m["categories"]["crypto"]["solved"] == 0

    def test_empty_state(self):
        m = compute_metrics({"challenges": []})
        assert "error" in m

    def test_park_classification(self):
        state = _state([
            _parked("p1", reason="safeguard_trip: blocked"),
            _parked("p2", reason="needs Discord"),
            _parked("p3", reason="identified the vuln", steps=15),
        ])
        m = compute_metrics(state)
        assert m["park_classification"]["safeguard_trip_escalate"] == 1
        assert m["park_classification"]["external_dependency"] == 1
        assert m["park_classification"]["promising"] == 1

    def test_retry_stats(self):
        ch = _solved()
        ch["retry_count"] = 1
        ch["retry_model"] = "opus"
        ch["retry_result"] = "solved"
        ch["retry_class"] = "promising"
        state = _state([ch, _unsolved()])
        m = compute_metrics(state)
        assert m["retry"]["retried_count"] == 1
        assert m["retry"]["retry_converted"] == 1

    def test_tool_brewer_stats(self):
        ch = _solved()
        ch["tool_brewer_invoked"] = True
        ch["tool_brewer_tool"] = "fpylll"
        state = _state([ch])
        m = compute_metrics(state)
        assert m["tool_brewer"]["invoked_count"] == 1
        assert "fpylll" in m["tool_brewer"]["tools_installed"]


# ---------------------------------------------------------------------------
# Simulate tests
# ---------------------------------------------------------------------------

class TestSimulate:
    def test_no_parks(self):
        state = _state([_solved(), _unsolved()])
        r = simulate_retry(state)
        assert r["prediction"]["retryable_count"] == 0

    def test_promising_retried(self):
        state = _state([
            _solved(),
            _parked("p1", steps=15, reason="confirmed injection point"),
        ] + [_unsolved(f"u{i}") for i in range(10)])  # pad to give enough budget pool
        r = simulate_retry(state)
        assert r["prediction"]["retryable_count"] == 1
        assert r["retry_queue"][0]["retry_class"] == "promising"

    def test_safeguard_priority(self):
        state = _state([
            _parked("p1", steps=15, reason="confirmed injection"),
            _parked("p2", steps=5, reason="safeguard_trip: XSS blocked"),
        ] + [_unsolved(f"u{i}") for i in range(10)])
        r = simulate_retry(state)
        assert len(r["retry_queue"]) == 2
        # Safeguard should be first (higher priority)
        assert r["retry_queue"][0]["retry_class"] == "safeguard_trip_escalate"

    def test_external_skipped(self):
        state = _state([_parked("p1", reason="needs Discord")])
        r = simulate_retry(state)
        assert r["prediction"]["retryable_count"] == 0
        assert len(r["skipped"]) == 1

    def test_shallow_skipped(self):
        state = _state([_parked("p1", steps=3, reason="nothing found")])
        r = simulate_retry(state)
        assert r["prediction"]["retryable_count"] == 0


# ---------------------------------------------------------------------------
# Compare tests
# ---------------------------------------------------------------------------

class TestCompare:
    def test_newly_solved(self):
        baseline = _state([_solved("s1"), _parked("p1"), _unsolved("u1")])
        improved = _state([_solved("s1"), _solved("p1"), _unsolved("u1")])
        r = compare_runs(baseline, improved)
        assert r["delta"]["solved_delta"] == 1
        assert len(r["newly_solved"]) == 1
        assert r["newly_solved"][0]["name"] == "p1"

    def test_regression(self):
        baseline = _state([_solved("s1"), _solved("s2")])
        improved = _state([_solved("s1"), _parked("s2")])
        r = compare_runs(baseline, improved)
        assert "s2" in r["regressions"]

    def test_no_change(self):
        state = _state([_solved("s1"), _unsolved("u1")])
        r = compare_runs(state, state)
        assert r["delta"]["solved_delta"] == 0
        assert len(r["newly_solved"]) == 0
        assert len(r["regressions"]) == 0


# ---------------------------------------------------------------------------
# CLI smoke test
# ---------------------------------------------------------------------------

class TestCLI:
    def test_analyze_json(self, tmp_path):
        state = _state([_solved(), _parked(), _unsolved()])
        sf = tmp_path / "state.json"
        sf.write_text(json.dumps(state))
        r = subprocess.run(
            [sys.executable, str(SCRIPT), "analyze", str(sf), "--json"],
            capture_output=True, text=True,
        )
        assert r.returncode == 0
        d = json.loads(r.stdout)
        assert d["summary"]["solved"] == 1

    def test_simulate_json(self, tmp_path):
        state = _state([_solved(), _parked("p1", steps=15, reason="confirmed vuln")]
                        + [_unsolved(f"u{i}") for i in range(10)])
        sf = tmp_path / "state.json"
        sf.write_text(json.dumps(state))
        r = subprocess.run(
            [sys.executable, str(SCRIPT), "simulate", str(sf), "--json"],
            capture_output=True, text=True,
        )
        assert r.returncode == 0
        d = json.loads(r.stdout)
        assert d["prediction"]["retryable_count"] == 1

    def test_compare_json(self, tmp_path):
        base = _state([_solved(), _parked("p1")])
        improved = _state([_solved(), _solved("p1")])
        bf = tmp_path / "base.json"
        bf.write_text(json.dumps(base))
        imp_f = tmp_path / "improved.json"
        imp_f.write_text(json.dumps(improved))
        r = subprocess.run(
            [sys.executable, str(SCRIPT), "compare", str(bf), str(imp_f), "--json"],
            capture_output=True, text=True,
        )
        assert r.returncode == 0
        d = json.loads(r.stdout)
        assert d["delta"]["solved_delta"] == 1
