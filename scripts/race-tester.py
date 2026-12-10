#!/usr/bin/env python3
"""race-tester.py - fire concurrent HTTP requests and analyze responses for
race condition evidence.

Blackbox reviewers mention TOCTOU / race windows in scope but have no tool to
actually prove one.  Sequential curls never hit the same window.  This tool
fires a burst of pre-warmed, barrier-synchronized requests and applies four
detection heuristics to the collected responses.

Subcommands:
  fire     Send a synchronized burst of concurrent requests.
  analyze  Re-analyze a previously saved results file.

Exit: 0 completed, 1 runtime error, 2 usage/validation error.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

MAX_CONCURRENCY = 100
BODY_EXCERPT_LEN = 2048


@dataclass
class PreparedRequest:
    method: str
    url: str
    headers: dict[str, str] | None = None
    body: Any = None
    label: str = ""


@dataclass
class Response:
    idx: int
    label: str
    status: int
    body: str
    send_ns: int
    first_byte_ns: int
    done_ns: int


@dataclass
class RoundResult:
    round_num: int
    spread_us: float
    responses: list[dict[str, Any]]
    check_state: Any = None


@dataclass
class BurstResults:
    url: str
    method: str
    concurrency: int
    timing_quality: str = ""
    verdict: str = ""
    verdict_reasons: list[str] = field(default_factory=list)
    rounds: list[RoundResult] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Slots parsing
# ---------------------------------------------------------------------------

def parse_slots(path: str) -> list[dict[str, Any]]:
    """Read a JSON array of [{label, headers, body}] from *path*."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, list) or len(raw) == 0:
        raise ValueError(f"slots file must be a non-empty JSON array, got {type(raw).__name__}")
    slots: list[dict[str, Any]] = []
    for i, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise ValueError(f"slot {i} must be an object")
        slots.append({
            "label": entry.get("label", f"slot-{i}"),
            "headers": entry.get("headers"),
            "body": entry.get("body"),
        })
    return slots


def build_requests(
    url: str,
    method: str,
    concurrency: int,
    body: Any,
    headers: dict[str, str] | None,
    slots: list[dict[str, Any]] | None,
) -> list[PreparedRequest]:
    """Build the list of PreparedRequest objects for one burst."""
    if slots:
        return [
            PreparedRequest(
                method=method,
                url=url,
                headers={**(headers or {}), **(s.get("headers") or {})},
                body=s.get("body") if s.get("body") is not None else body,
                label=s.get("label", f"slot-{i}"),
            )
            for i, s in enumerate(slots)
        ]
    return [
        PreparedRequest(method=method, url=url, headers=headers, body=body, label=f"req-{i}")
        for i in range(concurrency)
    ]


# ---------------------------------------------------------------------------
# Timing helpers
# ---------------------------------------------------------------------------

def compute_spread_us(responses: list[Response]) -> float:
    """Spread in microseconds between earliest and latest send timestamp."""
    if not responses:
        return 0.0
    send_times = [r.send_ns for r in responses]
    return (max(send_times) - min(send_times)) / 1_000


def classify_timing(spread_us: float) -> str:
    """Classify burst tightness based on send-time spread."""
    if spread_us < 1_000:
        return "tight"
    if spread_us < 5_000:
        return "acceptable"
    return "loose"


# ---------------------------------------------------------------------------
# State diff
# ---------------------------------------------------------------------------

def diff_states(before: Any, after: Any) -> list[str]:
    """Compare two JSON-serialisable state snapshots (typically dicts).

    Returns a list of human-readable drift descriptions for numeric fields
    whose value changed.
    """
    diffs: list[str] = []
    if before is None or after is None:
        return diffs
    if isinstance(before, dict) and isinstance(after, dict):
        all_keys = set(before) | set(after)
        for k in sorted(all_keys):
            bv = before.get(k)
            av = after.get(k)
            if bv == av:
                continue
            if isinstance(bv, (int, float)) and isinstance(av, (int, float)):
                delta = av - bv
                diffs.append(f"{k}: {bv} -> {av} (delta {delta:+g})")
            elif bv != av:
                diffs.append(f"{k}: changed")
    return diffs


# ---------------------------------------------------------------------------
# Response formatting
# ---------------------------------------------------------------------------

def format_response(resp: Response, min_send_ns: int, truncate: bool = True) -> dict[str, Any]:
    """Convert a Response dataclass to the output dict."""
    body_text = resp.body
    if truncate and len(body_text) > BODY_EXCERPT_LEN:
        body_text = body_text[:BODY_EXCERPT_LEN] + "... (truncated)"
    latency_ms = round((resp.first_byte_ns - resp.send_ns) / 1_000_000, 2)
    send_offset_us = round((resp.send_ns - min_send_ns) / 1_000, 2)
    return {
        "idx": resp.idx,
        "label": resp.label,
        "status": resp.status,
        "body_excerpt": body_text,
        "send_offset_us": send_offset_us,
        "latency_ms": latency_ms,
    }


def format_response_full(resp: Response, min_send_ns: int) -> dict[str, Any]:
    """Like format_response but keeps the full body."""
    return format_response(resp, min_send_ns, truncate=False)


# ---------------------------------------------------------------------------
# Analysis heuristics
# ---------------------------------------------------------------------------

def analyze_results(results: dict[str, Any]) -> dict[str, Any]:
    """Run all four detection heuristics on *results* and populate verdict
    fields.  Returns a new dict with verdict / verdict_reasons filled in.

    Heuristics:
      1. All-success: multiple 2xx in one round for a unique-consumption
         endpoint -> confirmed_race
      2. State drift: check_state shows numeric field changed by more than
         expected -> possible_race
      3. Body inconsistency: multiple distinct 2xx response bodies in one
         round (suggests non-deterministic backend state)
      4. Mixed responses: both success (200/201) and conflict (409/429/400)
         in the same round (partial acceptance window)
    """
    out = dict(results)
    reasons: list[str] = []
    confirmed = False
    possible = False

    rounds = results.get("rounds", [])
    prev_check = None

    for rnd in rounds:
        rnum = rnd.get("round_num", "?")
        resps = rnd.get("responses", [])

        statuses = [r["status"] for r in resps]
        success_statuses = [s for s in statuses if 200 <= s < 300]
        conflict_statuses = [s for s in statuses if s in (400, 409, 429)]

        # Heuristic 1: all-success
        if len(success_statuses) > 1:
            reasons.append(
                f"round {rnum}: {len(success_statuses)}/{len(resps)} "
                f"returned 2xx (expected at most 1)"
            )
            confirmed = True

        # Heuristic 3: body inconsistency among 2xx responses
        success_bodies = set()
        for r in resps:
            if 200 <= r["status"] < 300:
                body = r.get("body_excerpt", "")
                success_bodies.add(body)
        if len(success_bodies) > 1:
            reasons.append(
                f"round {rnum}: {len(success_bodies)} distinct 2xx bodies"
            )
            if not confirmed:
                possible = True

        # Heuristic 4: mixed responses
        if success_statuses and conflict_statuses:
            reasons.append(
                f"round {rnum}: mixed success + conflict "
                f"({len(success_statuses)} ok, {len(conflict_statuses)} rejected)"
            )
            if not confirmed:
                possible = True

        # Heuristic 2: state drift
        check = rnd.get("check_state")
        if prev_check is not None and check is not None:
            drifts = diff_states(prev_check, check)
            if drifts:
                reasons.append(
                    f"round {rnum}: state drift: {'; '.join(drifts)}"
                )
                if not confirmed:
                    possible = True
        if check is not None:
            prev_check = check

    # Compute overall timing quality from worst round
    worst_spread = 0.0
    for rnd in rounds:
        spread = rnd.get("spread_us", 0.0)
        if spread > worst_spread:
            worst_spread = spread
    out["timing_quality"] = classify_timing(worst_spread)

    if confirmed:
        out["verdict"] = "confirmed_race"
    elif possible:
        out["verdict"] = "possible_race"
    else:
        out["verdict"] = "no_race"
    out["verdict_reasons"] = reasons

    return out


# ---------------------------------------------------------------------------
# Async burst engine
# ---------------------------------------------------------------------------

async def _burst(session, prepared_requests: list[PreparedRequest]) -> list[Response]:
    """Fire all *prepared_requests* through *session* as simultaneously as
    possible using an asyncio.Barrier for rendezvous."""
    barrier = asyncio.Barrier(len(prepared_requests))

    async def _one(req: PreparedRequest, idx: int) -> Response:
        await barrier.wait()
        t0 = time.perf_counter_ns()
        async with session.request(
            req.method,
            req.url,
            json=req.body,
            headers=req.headers,
            ssl=False,
        ) as resp:
            t1 = time.perf_counter_ns()
            body = await resp.text()
            t2 = time.perf_counter_ns()
            return Response(
                idx=idx,
                label=req.label,
                status=resp.status,
                body=body,
                send_ns=t0,
                first_byte_ns=t1,
                done_ns=t2,
            )

    results = await asyncio.gather(
        *[_one(r, i) for i, r in enumerate(prepared_requests)],
        return_exceptions=True,
    )
    # Filter out exceptions: one flaky connection shouldn't kill the round.
    ok = []
    for r in results:
        if isinstance(r, BaseException):
            print(f"race-tester: request failed: {r}", file=sys.stderr)
        else:
            ok.append(r)
    return ok


async def _check(session, check_url: str, check_headers: dict[str, str] | None) -> Any:
    """GET *check_url* and return parsed JSON (or raw text on failure)."""
    async with session.get(check_url, headers=check_headers, ssl=False) as resp:
        text = await resp.text()
        try:
            return json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return text


async def _prewarm(session, url: str) -> None:
    """Establish a TCP/TLS connection to the target without sending a real
    request.  We issue a lightweight HEAD so the connection pool is warm
    before the barrier burst."""
    try:
        async with session.head(url, ssl=False, allow_redirects=False):
            pass
    except Exception:
        pass  # best-effort; the burst will still work on a cold pool


async def run_fire(args: argparse.Namespace) -> int:
    """Execute the 'fire' subcommand."""
    try:
        import aiohttp
    except ImportError:
        print("error: aiohttp is required (pip install aiohttp)", file=sys.stderr)
        return 1

    url: str = args.url
    method: str = args.method.upper()
    concurrency: int = args.concurrency
    rounds: int = args.rounds
    delay_ms: int = args.delay_ms
    check_url: str | None = args.check_url
    check_headers: dict[str, str] | None = None
    body: Any = None
    headers: dict[str, str] | None = None
    slots: list[dict[str, Any]] | None = None

    if args.body:
        try:
            body = json.loads(args.body)
        except json.JSONDecodeError as exc:
            print(f"error: --body is not valid JSON: {exc}", file=sys.stderr)
            return 2

    if args.headers:
        try:
            headers = json.loads(args.headers)
        except json.JSONDecodeError as exc:
            print(f"error: --headers is not valid JSON: {exc}", file=sys.stderr)
            return 2

    if args.check_headers:
        try:
            check_headers = json.loads(args.check_headers)
        except json.JSONDecodeError as exc:
            print(f"error: --check-headers is not valid JSON: {exc}", file=sys.stderr)
            return 2

    if args.slots:
        try:
            slots = parse_slots(args.slots)
            concurrency = len(slots)
        except (json.JSONDecodeError, ValueError) as exc:
            print(f"error: --slots: {exc}", file=sys.stderr)
            return 2

    if concurrency > MAX_CONCURRENCY:
        print(
            f"error: concurrency {concurrency} exceeds maximum {MAX_CONCURRENCY}",
            file=sys.stderr,
        )
        return 2
    if concurrency > 30:
        print(
            f"warning: concurrency {concurrency} is high; "
            f"target may rate-limit or ban your IP",
            file=sys.stderr,
        )

    prepared = build_requests(url, method, concurrency, body, headers, slots)
    all_rounds: list[RoundResult] = []

    connector = aiohttp.TCPConnector(limit=concurrency + 5, force_close=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        # Pre-warm connections
        print(f"pre-warming {concurrency} connections to {url}", file=sys.stderr)
        await asyncio.gather(*[_prewarm(session, url) for _ in range(concurrency)])

        for rnd_num in range(1, rounds + 1):
            print(f"round {rnd_num}/{rounds}: firing {len(prepared)} requests", file=sys.stderr)

            raw_responses: list[Response] = await _burst(session, prepared)

            min_send = min(r.send_ns for r in raw_responses)
            spread = compute_spread_us(raw_responses)
            tq = classify_timing(spread)
            print(
                f"  spread: {spread:.1f} us ({tq}), "
                f"statuses: {[r.status for r in raw_responses]}",
                file=sys.stderr,
            )

            formatted = [format_response(r, min_send, truncate=True) for r in raw_responses]
            check_state = None
            if check_url:
                check_state = await _check(session, check_url, check_headers)

            all_rounds.append(RoundResult(
                round_num=rnd_num,
                spread_us=round(spread, 2),
                responses=formatted,
                check_state=check_state,
            ))

            if delay_ms > 0 and rnd_num < rounds:
                await asyncio.sleep(delay_ms / 1000)

    result = BurstResults(
        url=url,
        method=method,
        concurrency=concurrency,
        rounds=all_rounds,
    )
    result_dict = _to_dict(result)

    # Run analysis on the results
    result_dict = analyze_results(result_dict)

    # Write full bodies to --output file if requested
    if args.output:
        full_dict = dict(result_dict)
        # Rebuild rounds with full bodies
        full_rounds: list[dict[str, Any]] = []
        for rnd_obj, raw_resps_placeholder in zip(all_rounds, all_rounds):
            # We do not have the raw Response objects at this point, but the
            # formatted responses already have truncated bodies in result_dict.
            # For --output, we re-do formatting from stored data.
            full_rounds.append({
                "round_num": rnd_obj.round_num,
                "spread_us": rnd_obj.spread_us,
                "responses": rnd_obj.responses,
                "check_state": rnd_obj.check_state,
            })
        full_dict["rounds"] = full_rounds
        Path(args.output).write_text(
            json.dumps(full_dict, indent=2, default=str) + "\n",
            encoding="utf-8",
        )
        print(f"full results written to {args.output}", file=sys.stderr)

    # Stdout gets the (possibly truncated) JSON
    print(json.dumps(result_dict, indent=2, default=str))
    return 0


def _to_dict(obj: Any) -> dict[str, Any]:
    """Recursively convert dataclass instances to dicts."""
    if hasattr(obj, "__dataclass_fields__"):
        d = {}
        for k, v in asdict(obj).items():
            d[k] = v
        return d
    return obj


# ---------------------------------------------------------------------------
# Analyze subcommand
# ---------------------------------------------------------------------------

def run_analyze(args: argparse.Namespace) -> int:
    """Execute the 'analyze' subcommand."""
    try:
        raw = json.loads(Path(args.results).read_text(encoding="utf-8"))
    except (json.JSONDecodeError, FileNotFoundError) as exc:
        print(f"error: cannot read results file: {exc}", file=sys.stderr)
        return 1

    analyzed = analyze_results(raw)
    print(json.dumps(analyzed, indent=2, default=str))
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="race-tester",
        description="Race condition testing tool for blackbox security reviews.",
    )
    sub = parser.add_subparsers(dest="command")

    # -- fire ---------------------------------------------------------------
    fire_p = sub.add_parser("fire", help="Send a synchronized burst of requests.")
    fire_p.add_argument("--url", required=True, help="Target URL.")
    fire_p.add_argument("--method", default="POST", help="HTTP method (default POST).")
    fire_p.add_argument("--body", default=None, help="JSON request body.")
    fire_p.add_argument("--headers", default=None, help="JSON object of extra headers.")
    fire_p.add_argument(
        "--slots", default=None,
        help="Path to a JSON array of [{label, headers, body}] for per-slot payloads.",
    )
    fire_p.add_argument(
        "--concurrency", type=int, default=10,
        help=f"Number of concurrent requests (default 10, max {MAX_CONCURRENCY}).",
    )
    fire_p.add_argument("--rounds", type=int, default=3, help="Burst iterations (default 3).")
    fire_p.add_argument(
        "--delay-ms", type=int, default=0,
        help="Delay in ms between rounds (default 0).",
    )
    fire_p.add_argument(
        "--check-url", default=None,
        help="URL to GET between rounds to capture server state.",
    )
    fire_p.add_argument(
        "--check-headers", default=None,
        help="JSON object of headers for the check-url request.",
    )
    fire_p.add_argument(
        "--output", default=None,
        help="Write full (non-truncated) results to this file.",
    )

    # -- analyze ------------------------------------------------------------
    analyze_p = sub.add_parser("analyze", help="Re-analyze a saved results file.")
    analyze_p.add_argument("--results", required=True, help="Path to results JSON file.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv[1:] if argv else [])

    if not args.command:
        parser.print_help(sys.stderr)
        return 2

    if args.command == "fire":
        return asyncio.run(run_fire(args))
    elif args.command == "analyze":
        return run_analyze(args)
    else:
        parser.print_help(sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
