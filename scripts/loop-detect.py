#!/usr/bin/env python3
"""loop-detect.py - detect when a solver is stuck repeating itself.

Adapted from the sliding-window tool-signature detector in
verialabs/ctf-agent (MIT), reimplemented as a stateful CLI so it works across
separate agent tool calls rather than inside one long-lived Python process.

The mechanism: hash each (tool, args) pair into a signature, keep the last
`--window` signatures, and count how many times the newest one appears. Three
identical calls is a warning; five is a break.

Why this and not just a step budget: a step budget catches a *long* attempt,
but not a *circular* one. An agent that runs the same grep eight times has
burned eight steps and learned nothing, and the budget alone will not notice
until it is exhausted.

Usage:
    loop-detect.py check --state S --tool NAME [--args JSON]
    loop-detect.py reset --state S
    loop-detect.py status --state S

`check` prints one of: ok | warn | break   (and exits 0)
Exit codes: 0 ok/warn/break decided, 2 usage error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

WARN_MESSAGE = (
    "STUCK: you have run this same command with identical arguments several "
    "times and gotten the same result. Stop repeating it. Change approach: if "
    "you were grepping, write a script; if you were inspecting one aspect of "
    "the artefact, switch to another; if you were guessing, go find a fact. "
    "Name the new angle before acting."
)
BREAK_MESSAGE = (
    "LOOP BREAK: this command has repeated past the break threshold. Abandon "
    "this line of attack now. Record what you learned and what you would try "
    "next, then park the challenge and return a 'parked' result so the "
    "orchestrator can rotate to another one."
)


def _load(state: Path) -> dict:
    if not state.exists():
        return {"window": 12, "warn": 3, "break": 5, "recent": []}
    try:
        data = json.loads(state.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        # A corrupt state file must not wedge a run; degrade to a fresh window.
        return {"window": 12, "warn": 3, "break": 5, "recent": []}
    if not isinstance(data, dict) or not isinstance(data.get("recent"), list):
        return {"window": 12, "warn": 3, "break": 5, "recent": []}
    data.setdefault("window", 12)
    data.setdefault("warn", 3)
    data.setdefault("break", 5)
    return data


def _save(state: Path, data: dict) -> None:
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")


def signature(tool: str, args: str | None) -> str:
    if not args:
        return tool
    try:
        parsed = json.loads(args)
        raw = json.dumps(parsed, sort_keys=True)
    except (json.JSONDecodeError, TypeError):
        raw = str(args)
    return f"{tool}:{raw[:500]}"


def cmd_check(a: argparse.Namespace) -> int:
    state = Path(a.state)
    data = _load(state)
    if a.window:
        data["window"] = a.window
    if a.warn:
        data["warn"] = a.warn
    if a.brk:
        data["break"] = a.brk

    sig = signature(a.tool, a.args)
    recent: list = data["recent"]
    recent.append(sig)
    del recent[: max(0, len(recent) - int(data["window"]))]

    count = sum(1 for s in recent if s == sig)
    data["recent"] = recent
    data["last_signature"] = sig
    data["last_count"] = count
    _save(state, data)

    if count >= int(data["break"]):
        print("break")
        print(BREAK_MESSAGE, file=sys.stderr)
    elif count >= int(data["warn"]):
        print("warn")
        print(WARN_MESSAGE, file=sys.stderr)
    else:
        print("ok")
    return 0


def cmd_reset(a: argparse.Namespace) -> int:
    state = Path(a.state)
    data = _load(state)
    data["recent"] = []
    data.pop("last_signature", None)
    data.pop("last_count", None)
    _save(state, data)
    print("reset")
    return 0


def cmd_status(a: argparse.Namespace) -> int:
    data = _load(Path(a.state))
    distinct = len(set(data["recent"]))
    print(json.dumps({
        "tracked": len(data["recent"]),
        "distinct": distinct,
        "window": data["window"],
        "warn_threshold": data["warn"],
        "break_threshold": data["break"],
        "last_signature": data.get("last_signature", ""),
        "last_count": data.get("last_count", 0),
    }, indent=2))
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="loop-detect.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check")
    c.add_argument("--state", required=True)
    c.add_argument("--tool", required=True)
    c.add_argument("--args", default=None)
    c.add_argument("--window", type=int, default=None)
    c.add_argument("--warn", type=int, default=None)
    c.add_argument("--break", dest="brk", type=int, default=None)
    c.set_defaults(fn=cmd_check)

    r = sub.add_parser("reset")
    r.add_argument("--state", required=True)
    r.set_defaults(fn=cmd_reset)

    s = sub.add_parser("status")
    s.add_argument("--state", required=True)
    s.set_defaults(fn=cmd_status)

    ns = ap.parse_args(argv[1:])
    return ns.fn(ns)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
