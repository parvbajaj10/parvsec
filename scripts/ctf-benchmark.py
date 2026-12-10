#!/usr/bin/env python3
"""ctf-benchmark.py - Post-run CTF performance analysis and comparison.

Usage:
  ctf-benchmark.py analyze STATE_JSON [--json] [--output FILE]
  ctf-benchmark.py compare BASELINE_JSON IMPROVED_JSON [--json] [--output FILE]
  ctf-benchmark.py simulate STATE_JSON [--retry-model opus] [--retry-budget-pct 40] [--json]

Reads state.json from completed CTF runs and produces performance metrics,
A/B comparisons, and retry simulation predictions.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path


# ---------------------------------------------------------------------------
# Park classification (must match ctf-orchestrator.md decision tree exactly)
# ---------------------------------------------------------------------------

def classify_park(challenge: dict) -> str:
    """Classify a parked challenge into a retry class."""
    reason = (challenge.get("parked_reason") or "").lower()
    notes = challenge.get("notes") or []
    steps = challenge.get("steps_used", 0)
    notes_lower = " ".join(n.lower() for n in notes)

    has_next_idea = "next_idea" in notes_lower
    progress_markers = ("progress", "confirmed", "verified", "identified", "found")
    has_progress = any(m in notes_lower for m in progress_markers) or any(
        m in reason for m in progress_markers
    )

    # Safeguard trip (check before shallow_park so safeguards with low steps still escalate)
    if reason.startswith("safeguard_trip:") or "cyber safeguard" in reason or "safeguard" in reason:
        return "safeguard_trip_escalate"

    # External dependency
    if any(kw in reason for kw in ("discord", "operator", "human", "manual")):
        return "external_dependency"

    # Shallow park (low steps, no leads, not safeguard)
    if steps < 10 and not has_next_idea:
        return "shallow_park"

    # Promising (substantial work + leads)
    if steps >= 10 and (has_next_idea or has_progress):
        return "promising"

    # Speculative (some work, no clear lead)
    return "speculative"


# ---------------------------------------------------------------------------
# Metrics computation
# ---------------------------------------------------------------------------

def compute_metrics(state: dict) -> dict:
    """Compute all metrics from a state.json."""
    challenges = state.get("challenges", [])
    if isinstance(challenges, dict):
        challenges = list(challenges.values())

    total = len(challenges)
    if total == 0:
        return {"error": "No challenges found"}

    solved = [c for c in challenges if c.get("status") == "solved"]
    parked = [c for c in challenges if c.get("status") == "parked"]
    unsolved = [c for c in challenges if c.get("status") == "unsolved"]
    in_progress = [c for c in challenges if c.get("status") == "in-progress"]
    unsolvable = [c for c in challenges if c.get("status") == "unsolvable"]

    total_points = sum(c.get("value", 0) for c in challenges)
    scored_points = sum(c.get("value", 0) for c in solved)
    total_steps = sum(c.get("steps_used", 0) for c in challenges)
    solved_steps = sum(c.get("steps_used", 0) for c in solved)
    parked_steps = sum(c.get("steps_used", 0) for c in parked)

    # Per-category breakdown
    cats = defaultdict(lambda: {"total": 0, "solved": 0, "points_total": 0, "points_scored": 0, "steps": 0})
    for c in challenges:
        cat = c.get("category", "unknown")
        cats[cat]["total"] += 1
        cats[cat]["points_total"] += c.get("value", 0)
        cats[cat]["steps"] += c.get("steps_used", 0)
        if c.get("status") == "solved":
            cats[cat]["solved"] += 1
            cats[cat]["points_scored"] += c.get("value", 0)

    # Park classification
    park_classes = Counter()
    park_details = defaultdict(list)
    for c in parked:
        cls = c.get("retry_class") or classify_park(c)
        park_classes[cls] += 1
        park_details[cls].append({
            "name": c.get("name", "?"),
            "category": c.get("category", "?"),
            "value": c.get("value", 0),
            "steps_used": c.get("steps_used", 0),
            "reason": (c.get("parked_reason") or "")[:120],
        })

    # Retry stats (from telemetry fields if present)
    retried = [c for c in challenges if c.get("retry_count", 0) > 0]
    retry_converted = [c for c in retried if c.get("retry_result") == "solved"]

    # Top unsolved by value
    unsolved_all = [c for c in challenges if c.get("status") != "solved"]
    unsolved_all.sort(key=lambda c: c.get("value", 0), reverse=True)
    top_unsolved = [
        {"name": c.get("name"), "category": c.get("category"), "value": c.get("value", 0),
         "status": c.get("status"), "steps": c.get("steps_used", 0)}
        for c in unsolved_all[:10]
    ]

    # Tool-brewer stats
    tb_invoked = [c for c in challenges if c.get("tool_brewer_invoked")]

    return {
        "platform": state.get("platform", "unknown"),
        "summary": {
            "total_challenges": total,
            "solved": len(solved),
            "parked": len(parked),
            "unsolved": len(unsolved),
            "in_progress": len(in_progress),
            "unsolvable": len(unsolvable),
            "solve_rate_pct": round(len(solved) / total * 100, 1),
            "points_scored": scored_points,
            "points_total": total_points,
            "points_pct": round(scored_points / total_points * 100, 1) if total_points else 0,
        },
        "efficiency": {
            "total_steps": total_steps,
            "solved_steps": solved_steps,
            "parked_steps": parked_steps,
            "avg_steps_solved": round(solved_steps / len(solved), 1) if solved else 0,
            "avg_steps_parked": round(parked_steps / len(parked), 1) if parked else 0,
            "points_per_step": round(scored_points / total_steps, 2) if total_steps else 0,
        },
        "categories": {
            cat: {
                "total": v["total"],
                "solved": v["solved"],
                "solve_rate_pct": round(v["solved"] / v["total"] * 100, 1) if v["total"] else 0,
                "points_scored": v["points_scored"],
                "points_total": v["points_total"],
                "steps": v["steps"],
            }
            for cat, v in sorted(cats.items())
        },
        "park_classification": dict(park_classes),
        "park_details": {k: sorted(v, key=lambda x: x["value"], reverse=True) for k, v in park_details.items()},
        "retry": {
            "retried_count": len(retried),
            "retry_converted": len(retry_converted),
            "retry_conversion_rate_pct": round(len(retry_converted) / len(retried) * 100, 1) if retried else 0,
            "retry_models_used": dict(Counter(c.get("retry_model", "?") for c in retried)) if retried else {},
            "retry_classes_converted": dict(Counter(c.get("retry_class", "?") for c in retry_converted)) if retry_converted else {},
        },
        "tool_brewer": {
            "invoked_count": len(tb_invoked),
            "tools_installed": [c.get("tool_brewer_tool") for c in tb_invoked if c.get("tool_brewer_tool")],
        },
        "top_unsolved_by_value": top_unsolved,
    }


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------

def compare_runs(baseline: dict, improved: dict) -> dict:
    """Compare two state.json runs and produce delta metrics."""
    bm = compute_metrics(baseline)
    im = compute_metrics(improved)

    b_challenges = baseline.get("challenges", [])
    i_challenges = improved.get("challenges", [])
    if isinstance(b_challenges, dict):
        b_challenges = list(b_challenges.values())
    if isinstance(i_challenges, dict):
        i_challenges = list(i_challenges.values())

    b_solved_names = {c["name"] for c in b_challenges if c.get("status") == "solved"}
    i_solved_names = {c["name"] for c in i_challenges if c.get("status") == "solved"}

    newly_solved = i_solved_names - b_solved_names
    regressions = b_solved_names - i_solved_names

    # Find newly solved details
    newly_solved_details = []
    for c in i_challenges:
        if c["name"] in newly_solved:
            # Check if this was a retry conversion
            bc = next((x for x in b_challenges if x["name"] == c["name"]), None)
            newly_solved_details.append({
                "name": c["name"],
                "category": c.get("category"),
                "value": c.get("value", 0),
                "baseline_status": bc.get("status") if bc else "unknown",
                "baseline_park_class": classify_park(bc) if bc and bc.get("status") == "parked" else None,
                "solved_via": c.get("retry_model") if c.get("retry_count", 0) > 0 else "first_pass",
            })
    newly_solved_details.sort(key=lambda x: x["value"], reverse=True)

    # Per-category delta
    all_cats = set(bm.get("categories", {}).keys()) | set(im.get("categories", {}).keys())
    cat_delta = {}
    for cat in sorted(all_cats):
        bc = bm.get("categories", {}).get(cat, {"solve_rate_pct": 0, "solved": 0, "total": 0})
        ic = im.get("categories", {}).get(cat, {"solve_rate_pct": 0, "solved": 0, "total": 0})
        cat_delta[cat] = {
            "baseline_solved": bc["solved"],
            "improved_solved": ic["solved"],
            "delta": ic["solved"] - bc["solved"],
            "baseline_rate": bc["solve_rate_pct"],
            "improved_rate": ic["solve_rate_pct"],
        }

    # Park reason shifts
    b_parks = {c["name"]: classify_park(c) for c in b_challenges if c.get("status") == "parked"}
    i_parks = {c["name"]: classify_park(c) for c in i_challenges if c.get("status") == "parked"}

    return {
        "baseline": bm["summary"],
        "improved": im["summary"],
        "delta": {
            "solve_rate_delta": round(im["summary"]["solve_rate_pct"] - bm["summary"]["solve_rate_pct"], 1),
            "points_delta": im["summary"]["points_scored"] - bm["summary"]["points_scored"],
            "solved_delta": im["summary"]["solved"] - bm["summary"]["solved"],
        },
        "newly_solved": newly_solved_details,
        "regressions": list(regressions),
        "category_delta": cat_delta,
        "retry_impact": im.get("retry", {}),
        "tool_brewer_impact": im.get("tool_brewer", {}),
    }


# ---------------------------------------------------------------------------
# Simulation
# ---------------------------------------------------------------------------

def simulate_retry(state: dict, retry_model: str = "opus", retry_budget_pct: float = 40.0,
                   conversion_rate: float = 0.35) -> dict:
    """Simulate which parked challenges would be retried and predict outcomes."""
    challenges = state.get("challenges", [])
    if isinstance(challenges, dict):
        challenges = list(challenges.values())

    parked = [c for c in challenges if c.get("status") == "parked"]
    solved = [c for c in challenges if c.get("status") == "solved"]

    # Estimate total step pool: use budget from state.json if available,
    # else default 30 steps per challenge as a baseline
    budget = state.get("budget", {})
    if budget and budget.get("global_steps", 0) > 0 and budget["global_steps"] < 999999:
        total_pool = budget["global_steps"]
    else:
        per_ch = budget.get("per_challenge_steps", 30) if budget else 30
        total_pool = per_ch * len(challenges)
    steps_used = sum(c.get("steps_used", 0) for c in challenges)
    total_steps_remaining = max(total_pool - steps_used, len(parked) * 30)

    # Classify all parks
    retry_queue = []
    skipped = []
    for c in parked:
        cls = classify_park(c)
        entry = {
            "name": c.get("name", "?"),
            "category": c.get("category", "?"),
            "value": c.get("value", 0),
            "steps_used": c.get("steps_used", 0),
            "retry_class": cls,
            "reason": (c.get("parked_reason") or "")[:120],
        }
        if cls in ("safeguard_trip_escalate", "promising", "speculative"):
            entry["retry_model"] = retry_model if cls != "speculative" else "sonnet"
            entry["retry_budget"] = min(c.get("steps_used", 30) * 2, 120)
            retry_queue.append(entry)
        else:
            entry["skip_reason"] = cls
            skipped.append(entry)

    # Sort retry queue by priority: safeguard > promising > speculative, then by steps desc
    priority_order = {"safeguard_trip_escalate": 0, "promising": 1, "speculative": 2}
    retry_queue.sort(key=lambda x: (priority_order.get(x["retry_class"], 9), -x["steps_used"]))

    # Apply budget guard
    budget_pool = int(total_steps_remaining * retry_budget_pct / 100)
    cumulative = 0
    within_budget = []
    over_budget = []
    for entry in retry_queue:
        cumulative += entry["retry_budget"]
        if cumulative <= budget_pool:
            within_budget.append(entry)
        else:
            entry["dropped_reason"] = "budget_exhausted"
            over_budget.append(entry)

    # Predict outcomes
    expected_solves = math.floor(len(within_budget) * conversion_rate)
    expected_points = sum(
        e["value"] for e in sorted(within_budget, key=lambda x: x["value"], reverse=True)[:expected_solves]
    )

    return {
        "current_state": {
            "solved": len(solved),
            "parked": len(parked),
            "total_challenges": len(challenges),
        },
        "retry_queue": within_budget,
        "dropped_from_queue": over_budget,
        "skipped": skipped,
        "budget": {
            "total_pool_steps": budget_pool,
            "allocated_steps": sum(e["retry_budget"] for e in within_budget),
            "retry_budget_pct": retry_budget_pct,
        },
        "prediction": {
            "retryable_count": len(within_budget),
            "conversion_rate_assumed": conversion_rate,
            "expected_additional_solves": expected_solves,
            "expected_additional_points": expected_points,
            "predicted_solve_count": len(solved) + expected_solves,
            "predicted_solve_rate_pct": round(
                (len(solved) + expected_solves) / len(challenges) * 100, 1
            ) if challenges else 0,
        },
        "by_class": {
            cls: {
                "count": len([e for e in within_budget if e["retry_class"] == cls]),
                "total_budget": sum(e["retry_budget"] for e in within_budget if e["retry_class"] == cls),
                "model": retry_model if cls != "speculative" else "sonnet",
            }
            for cls in ("safeguard_trip_escalate", "promising", "speculative")
            if any(e["retry_class"] == cls for e in within_budget)
        },
    }


# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------

def fmt_table(headers: list[str], rows: list[list], align: list[str] | None = None) -> str:
    """Simple ASCII table formatter."""
    if not rows:
        return "(empty)\n"

    # Compute column widths
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))

    if align is None:
        align = ["l"] * len(headers)

    def fmt_cell(val, width, a):
        s = str(val)
        if a == "r":
            return s.rjust(width)
        return s.ljust(width)

    lines = []
    header_line = "  ".join(fmt_cell(h, widths[i], "l") for i, h in enumerate(headers))
    lines.append(header_line)
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        lines.append("  ".join(fmt_cell(row[i], widths[i], align[i]) for i in range(len(headers))))
    return "\n".join(lines) + "\n"


def format_analyze(metrics: dict) -> str:
    """Format analyze output as human-readable text."""
    lines = []
    s = metrics["summary"]
    e = metrics["efficiency"]

    lines.append(f"CTF Performance Report  ({metrics.get('platform', '?')})")
    lines.append("=" * 60)
    lines.append("")
    lines.append(f"Challenges:  {s['solved']}/{s['total_challenges']} solved ({s['solve_rate_pct']}%)")
    lines.append(f"Points:      {s['points_scored']}/{s['points_total']} ({s['points_pct']}%)")
    lines.append(f"Steps:       {e['total_steps']} total, {e['points_per_step']} pts/step")
    lines.append(f"Avg steps:   solved={e['avg_steps_solved']}, parked={e['avg_steps_parked']}")
    lines.append("")

    # Status breakdown
    lines.append("Status breakdown:")
    for key in ("solved", "parked", "unsolved", "in_progress", "unsolvable"):
        if s.get(key, 0) > 0:
            lines.append(f"  {key:14s} {s[key]:>4d}")
    lines.append("")

    # Category breakdown
    lines.append("By category:")
    cat_rows = []
    for cat, v in sorted(metrics["categories"].items(), key=lambda x: -x[1]["points_total"]):
        cat_rows.append([cat, f"{v['solved']}/{v['total']}", f"{v['solve_rate_pct']}%",
                         f"{v['points_scored']}/{v['points_total']}", str(v['steps'])])
    lines.append(fmt_table(["Category", "Solved", "Rate", "Points", "Steps"],
                           cat_rows, ["l", "r", "r", "r", "r"]))

    # Park classification
    if metrics["park_classification"]:
        lines.append("Park classification:")
        for cls, count in sorted(metrics["park_classification"].items(), key=lambda x: -x[1]):
            lines.append(f"  {cls:30s} {count:>3d}")
        lines.append("")

        # Details per class
        for cls, details in metrics["park_details"].items():
            lines.append(f"  [{cls}]")
            for d in details[:5]:
                lines.append(f"    {d['name']:30s}  {d['category']:10s}  {d['value']:>4d}pts  {d['steps_used']:>3d} steps")
                if d["reason"]:
                    lines.append(f"      {d['reason']}")
            if len(details) > 5:
                lines.append(f"    ... and {len(details) - 5} more")
            lines.append("")

    # Retry stats
    r = metrics["retry"]
    if r["retried_count"] > 0:
        lines.append(f"Retry stats:")
        lines.append(f"  Retried:    {r['retried_count']}")
        lines.append(f"  Converted:  {r['retry_converted']} ({r['retry_conversion_rate_pct']}%)")
        lines.append(f"  Models:     {r['retry_models_used']}")
        if r["retry_classes_converted"]:
            lines.append(f"  Classes:    {r['retry_classes_converted']}")
        lines.append("")

    # Tool-brewer
    tb = metrics["tool_brewer"]
    if tb["invoked_count"] > 0:
        lines.append(f"Tool-brewer: {tb['invoked_count']} invocations")
        if tb["tools_installed"]:
            lines.append(f"  Tools: {', '.join(tb['tools_installed'])}")
        lines.append("")

    # Top unsolved
    if metrics["top_unsolved_by_value"]:
        lines.append("Top unsolved by value:")
        top_rows = []
        for c in metrics["top_unsolved_by_value"][:10]:
            top_rows.append([c["name"][:35], c["category"], str(c["value"]), c["status"], str(c["steps"])])
        lines.append(fmt_table(["Name", "Category", "Value", "Status", "Steps"],
                               top_rows, ["l", "l", "r", "l", "r"]))

    return "\n".join(lines)


def format_compare(comp: dict) -> str:
    """Format comparison output."""
    lines = []
    b = comp["baseline"]
    i = comp["improved"]
    d = comp["delta"]

    lines.append("CTF A/B Comparison")
    lines.append("=" * 60)
    lines.append("")
    lines.append(f"{'':20s}  {'Baseline':>10s}  {'Improved':>10s}  {'Delta':>10s}")
    lines.append(f"{'-'*20}  {'-'*10}  {'-'*10}  {'-'*10}")
    lines.append(f"{'Solved':20s}  {b['solved']:>10d}  {i['solved']:>10d}  {d['solved_delta']:>+10d}")
    lines.append(f"{'Solve rate':20s}  {b['solve_rate_pct']:>9.1f}%  {i['solve_rate_pct']:>9.1f}%  {d['solve_rate_delta']:>+9.1f}%")
    lines.append(f"{'Points':20s}  {b['points_scored']:>10d}  {i['points_scored']:>10d}  {d['points_delta']:>+10d}")
    lines.append("")

    if comp["newly_solved"]:
        lines.append(f"Newly solved ({len(comp['newly_solved'])}):")
        for c in comp["newly_solved"]:
            via = f" [via {c['solved_via']}]" if c.get("solved_via") else ""
            prev = f" (was: {c['baseline_status']}"
            if c.get("baseline_park_class"):
                prev += f"/{c['baseline_park_class']}"
            prev += ")"
            lines.append(f"  + {c['name']:30s}  {c['category']:10s}  {c['value']:>4d}pts{via}{prev}")
        lines.append("")

    if comp["regressions"]:
        lines.append(f"Regressions ({len(comp['regressions'])}):")
        for name in comp["regressions"]:
            lines.append(f"  - {name}")
        lines.append("")

    # Category delta
    lines.append("Per-category delta:")
    cat_rows = []
    for cat, v in comp["category_delta"].items():
        if v["delta"] != 0:
            cat_rows.append([cat, str(v["baseline_solved"]), str(v["improved_solved"]),
                             f"{v['delta']:+d}", f"{v['baseline_rate']:.0f}%", f"{v['improved_rate']:.0f}%"])
    if cat_rows:
        lines.append(fmt_table(["Category", "Base", "Improved", "Delta", "Base%", "Impr%"],
                               cat_rows, ["l", "r", "r", "r", "r", "r"]))
    else:
        lines.append("  (no category changes)")
        lines.append("")

    return "\n".join(lines)


def format_simulate(sim: dict) -> str:
    """Format simulation output."""
    lines = []
    cs = sim["current_state"]
    p = sim["prediction"]
    b = sim["budget"]

    lines.append("Retry Simulation")
    lines.append("=" * 60)
    lines.append("")
    lines.append(f"Current: {cs['solved']}/{cs['total_challenges']} solved, {cs['parked']} parked")
    lines.append(f"Budget:  {b['allocated_steps']}/{b['total_pool_steps']} steps ({b['retry_budget_pct']}% of pool)")
    lines.append("")

    lines.append(f"Retry queue ({p['retryable_count']} challenges):")
    if sim["retry_queue"]:
        q_rows = []
        for e in sim["retry_queue"]:
            q_rows.append([e["name"][:30], e["category"], str(e["value"]),
                           e["retry_class"], e["retry_model"], str(e["retry_budget"])])
        lines.append(fmt_table(["Name", "Cat", "Value", "Class", "Model", "Budget"],
                               q_rows, ["l", "l", "r", "l", "l", "r"]))

    if sim["by_class"]:
        lines.append("By retry class:")
        for cls, v in sim["by_class"].items():
            lines.append(f"  {cls:30s}  {v['count']:>2d} challs, {v['total_budget']:>4d} steps, model={v['model']}")
        lines.append("")

    if sim["skipped"]:
        lines.append(f"Skipped ({len(sim['skipped'])}):")
        for e in sim["skipped"][:5]:
            lines.append(f"  {e['name']:30s}  {e['skip_reason']}")
        if len(sim["skipped"]) > 5:
            lines.append(f"  ... and {len(sim['skipped']) - 5} more")
        lines.append("")

    if sim["dropped_from_queue"]:
        lines.append(f"Dropped from queue (budget exceeded, {len(sim['dropped_from_queue'])}):")
        for e in sim["dropped_from_queue"]:
            lines.append(f"  {e['name']:30s}  {e['retry_class']}")
        lines.append("")

    lines.append("Prediction:")
    lines.append(f"  Conversion rate (assumed): {p['conversion_rate_assumed']:.0%}")
    lines.append(f"  Expected additional solves: {p['expected_additional_solves']}")
    lines.append(f"  Expected additional points: {p['expected_additional_points']}")
    lines.append(f"  Predicted total: {p['predicted_solve_count']}/{cs['total_challenges']} ({p['predicted_solve_rate_pct']}%)")
    lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def load_state(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        print(f"Error: {path} not found", file=sys.stderr)
        sys.exit(2)
    with open(p) as f:
        return json.load(f)


def output_result(result, fmt_func, args):
    if args.json:
        text = json.dumps(result, indent=2, ensure_ascii=False)
    else:
        text = fmt_func(result)

    if args.output:
        Path(args.output).write_text(text + "\n")
        print(f"Written to {args.output}")
    else:
        print(text)


def main():
    ap = argparse.ArgumentParser(prog="ctf-benchmark", description="CTF run performance analysis")
    sub = ap.add_subparsers(dest="command", required=True)

    # analyze
    p_analyze = sub.add_parser("analyze", help="Analyze a single CTF run")
    p_analyze.add_argument("state", help="Path to state.json")
    p_analyze.add_argument("--json", action="store_true", help="Output as JSON")
    p_analyze.add_argument("--output", "-o", help="Write to file instead of stdout")

    # compare
    p_compare = sub.add_parser("compare", help="Compare two CTF runs")
    p_compare.add_argument("baseline", help="Baseline state.json")
    p_compare.add_argument("improved", help="Improved state.json")
    p_compare.add_argument("--json", action="store_true")
    p_compare.add_argument("--output", "-o")

    # simulate
    p_simulate = sub.add_parser("simulate", help="Simulate retry outcomes for parked challenges")
    p_simulate.add_argument("state", help="Path to state.json")
    p_simulate.add_argument("--retry-model", default="opus", help="Model for retry (default: opus)")
    p_simulate.add_argument("--retry-budget-pct", type=float, default=40.0, help="Budget %% for retries (default: 40)")
    p_simulate.add_argument("--conversion-rate", type=float, default=0.35, help="Assumed retry conversion rate (default: 0.35)")
    p_simulate.add_argument("--json", action="store_true")
    p_simulate.add_argument("--output", "-o")

    args = ap.parse_args()

    if args.command == "analyze":
        state = load_state(args.state)
        metrics = compute_metrics(state)
        output_result(metrics, format_analyze, args)

    elif args.command == "compare":
        baseline = load_state(args.baseline)
        improved = load_state(args.improved)
        result = compare_runs(baseline, improved)
        output_result(result, format_compare, args)

    elif args.command == "simulate":
        state = load_state(args.state)
        result = simulate_retry(state, args.retry_model, args.retry_budget_pct, args.conversion_rate)
        output_result(result, format_simulate, args)


if __name__ == "__main__":
    main()
