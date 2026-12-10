#!/usr/bin/env python3
"""ctf-hint-guard.py - see hint costs, and HARD-BLOCK unlocking a paid hint.

Two facts about CTF hints the agent must never get wrong:
  1. It can SEE the cost before unlocking. Every platform exposes a per-hint
     `cost` (0 = free, >0 = points/XP the operator effectively pays). So the
     agent never has to guess whether a hint is free - `classify` tells it.
  2. Spending the operator's points is THE OPERATOR's call, never the agent's.
     `gate` refuses to green-light a paid unlock unless a human explicitly
     approved THAT specific hint. This is the enforcement, not just guidance:
     every unlock the agent is about to POST must pass `gate` first, and a
     paid hint with no human approval exits 3 (BLOCKED) - the agent then PARKS
     the challenge and asks the operator instead of spending points.

The agent still performs the actual unlock HTTP call itself (this script does
no network). The contract is procedural: NEVER POST an unlock the guard did not
exit-0 approve.

Usage:
  classify --detail FILE               # challenge-detail JSON (hints[] or challenge.hints[])
  classify --hints-json '[{...}]'      # or a raw hints array (also accepts stdin: --hints-json -)
  gate --detail FILE --hint-id N [--approve-paid] [--approved-ids 94,95] [--state STATE.json]
  gate --hint-id N --cost 1 [--endpoint purchase-hint] [--state STATE.json]  # wargame: no hints[] array
       exit 0 = OK to unlock  (free / already unlocked / human-approved)
       exit 3 = BLOCKED       (paid OR cost-unknown, no human approval -> PARK + ask operator)
       exit 2 = usage error (classify only)

  FAIL-CLOSED: when no hints[] array is available and no --cost is given, the cost
  is UNKNOWN and the hint is treated as PAID (exit 3). A safety gate that fails
  OPEN on unrecognized input is not a gate. Wargames with a bare
  `POST /purchase-hint {level}` MUST be gated with an explicit `--cost N` (parse
  it from the api.hint doc string, e.g. "(costs 1pt)" -> --cost 1).

Human approval channels (any one suffices for a given hint id):
  --approve-paid           approve exactly the --hint-id on this call
  --approved-ids 94,95     an explicit allow-list of hint ids
  --state STATE.json       reads state["approved_hints"] (list of ids, or
                           ["<challengeId>:<hintId>"] pairs) - lets the operator
                           record approvals durably instead of via a flag.
Environment:
  PARVSEC_CTF_APPROVED_HINTS="94,95"  comma-list of globally pre-approved hint ids.
"""
from __future__ import annotations
import argparse, json, os, sys
from pathlib import Path

_COST_KEYS = ("cost", "price", "points", "costPoints", "cost_points", "xp")
_UNLOCKED_KEYS = ("unlocked", "is_unlocked", "isUnlocked", "purchased")


def _load_hints(a) -> list[dict] | None:
    """Return the hints array, or None when no array can be located.

    IMPORTANT: returns None (not sys.exit) on a missing array so the caller can
    decide policy. For `gate`, a missing array means "cost unknown" which is
    treated as PAID and BLOCKED (fail-CLOSED) - a wargame with a bare
    `POST /purchase-hint` and no hints[] must NOT slip through as "guard didn't
    apply". Only `classify` (informational) treats None as a soft usage error."""
    if getattr(a, "hints_json", None) is not None:
        raw = sys.stdin.read() if a.hints_json == "-" else a.hints_json
        data = json.loads(raw)
    elif getattr(a, "detail", None):
        obj = json.loads(Path(a.detail).read_text(encoding="utf-8"))
        # tolerate {challenge:{hints:[]}}, {data:{hints:[]}}, {hints:[]}, or a bare list
        node = obj
        for key in ("challenge", "data"):
            if isinstance(node, dict) and key in node and isinstance(node[key], dict):
                node = node[key]
        data = node.get("hints", node) if isinstance(node, dict) else node
    else:
        return None
    if not isinstance(data, list):
        return None
    return data


def _cost(h: dict) -> int:
    for k in _COST_KEYS:
        if k in h and h[k] is not None:
            try:
                return int(h[k])
            except (TypeError, ValueError):
                pass
    return 0


def _unlocked(h: dict) -> bool:
    return any(bool(h.get(k)) for k in _UNLOCKED_KEYS)


def _hid(h: dict):
    return h.get("id", h.get("hintId", h.get("order")))


def _approved_ids(a) -> set[str]:
    ids: set[str] = set()
    if getattr(a, "approved_ids", None):
        ids |= {s.strip() for s in a.approved_ids.split(",") if s.strip()}
    env = os.environ.get("PARVSEC_CTF_APPROVED_HINTS", "")
    ids |= {s.strip() for s in env.split(",") if s.strip()}
    if getattr(a, "state", None):
        try:
            st = json.loads(Path(a.state).read_text(encoding="utf-8"))
            for v in st.get("approved_hints", []) or []:
                # accept 94, "94", or "33:94" (challengeId:hintId) -> keep the hint id
                s = str(v)
                ids.add(s.split(":")[-1] if ":" in s else s)
        except Exception:
            pass
    return ids


def cmd_classify(a) -> int:
    hints = _load_hints(a)
    if hints is None:
        print("hint-guard: could not locate a hints array", file=sys.stderr)
        return 2
    free = [h for h in hints if _cost(h) == 0]
    paid = [h for h in hints if _cost(h) > 0]
    print(f"# hints: {len(hints)} total | {len(free)} free | {len(paid)} PAID")
    for h in hints:
        c = _cost(h)
        tag = "FREE " if c == 0 else f"PAID({c})"
        lock = "unlocked" if _unlocked(h) else "locked"
        print(f"  id={_hid(h)} order={h.get('order','?')} {tag} {lock}")
    if paid:
        print("# NOTE: PAID hints require human approval to unlock (see `gate`).")
    return 0


def cmd_gate(a) -> int:
    want = str(a.hint_id)
    hints = _load_hints(a)

    # ---- Fail-CLOSED path for platforms with no hints[] array (wargames) ----
    # A progressive wargame exposes hints as a bare `POST /purchase-hint {level}`
    # with no per-hint cost array. The OLD behaviour exited 2 (usage error) here,
    # which callers treated as "guard didn't apply" => the spend went through
    # unguarded. That is the venatus hint-gate bug. Now: if we cannot see a hints
    # array OR cannot find this hint id in it, we fall back to an EXPLICIT --cost
    # (e.g. parsed from the api.hint doc string "costs 1pt"); and if cost is STILL
    # unknown, we treat it as PAID and BLOCK. Cost-unknown never means free.
    h = None
    if hints is not None:
        h = next((x for x in hints if str(_hid(x)) == want), None)

    if h is None:
        # No array, or id not present. Decide from --cost / --endpoint.
        explicit_cost = getattr(a, "cost", None)
        if explicit_cost is not None:
            cost = int(explicit_cost)
            if cost == 0:
                print(f"ALLOW: hint {want} is FREE (explicit --cost 0) - unlock freely.")
                return 0
            if a.approve_paid or (want in _approved_ids(a)):
                print(f"ALLOW: hint {want} is PAID (cost {cost}) but HUMAN-APPROVED.")
                return 0
            print(f"BLOCKED: hint {want} is PAID (cost {cost}) with no human approval. "
                  f"Do NOT POST the unlock/purchase. PARK the challenge and ask the "
                  f"operator (record next_idea: 'paid hint {want} cost {cost} - "
                  f"operator must approve').")
            return 3
        # Cost genuinely unknown -> FAIL CLOSED (treat as paid).
        if a.approve_paid or (want in _approved_ids(a)):
            print(f"ALLOW: hint {want} cost UNKNOWN but HUMAN-APPROVED "
                  f"(operator accepted the spend).")
            return 0
        print(f"BLOCKED: hint {want} cost is UNKNOWN (no hints[] array and no "
              f"--cost given) -> treated as PAID (fail-closed). Do NOT POST the "
              f"purchase. PARK and ask the operator, or re-run with an explicit "
              f"--cost N once you know it (e.g. from the api.hint doc string).")
        return 3

    # ---- Standard CTFd/rCTF path: the hint is in a cost-bearing array ----
    cost = _cost(h)
    if _unlocked(h):
        print(f"ALLOW: hint {want} already unlocked (no spend).")
        return 0
    if cost == 0:
        print(f"ALLOW: hint {want} is FREE (cost 0) - unlock freely.")
        return 0
    approved = a.approve_paid or (want in _approved_ids(a))
    if approved:
        print(f"ALLOW: hint {want} is PAID (cost {cost}) but HUMAN-APPROVED.")
        return 0
    print(f"BLOCKED: hint {want} is PAID (cost {cost}) with no human approval. "
          f"Do NOT POST the unlock. PARK the challenge and ask the operator "
          f"(record next_idea: 'paid hint {want} cost {cost} - operator must approve').")
    return 3


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="ctf-hint-guard.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("classify", "gate"):
        sp = sub.add_parser(name)
        sp.add_argument("--detail")
        sp.add_argument("--hints-json")
    g = sub.choices["gate"]
    g.add_argument("--hint-id", required=True)
    g.add_argument("--approve-paid", action="store_true")
    g.add_argument("--approved-ids")
    g.add_argument("--state")
    g.add_argument("--cost", type=int, default=None,
                   help="explicit hint cost for platforms with no hints[] array "
                        "(wargames). 0 = free; >0 = paid. Omit => cost UNKNOWN => "
                        "treated as PAID (fail-closed).")
    g.add_argument("--endpoint", default=None,
                   help="informational: the hint endpoint shape, e.g. purchase-hint")
    sub.choices["classify"].set_defaults(func=cmd_classify)
    g.set_defaults(func=cmd_gate)
    a = ap.parse_args(argv[1:])
    # `gate` may run with just --cost (wargame path: no hints[] array). `classify`
    # still needs a source. For gate, absence of every source is not an error - it
    # is the fail-closed "cost unknown" case handled inside cmd_gate.
    if a.cmd == "classify" and not (a.detail or a.hints_json):
        print("give --detail FILE or --hints-json '[...]'", file=sys.stderr)
        return 2
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
