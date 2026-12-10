#!/usr/bin/env python3
"""
Validates state.json against the canonical schema contract.

Usage:
    python3 validate-ctf-state.py /path/to/state.json

Exit 0 = valid. Exit 1 = violations found (printed to stderr).
Warnings are printed to stderr but do not affect the exit code.
Run this after every state.json write during development. The orchestrator
should call it after Phase 4 to catch schema drift before the dashboard
or resume logic ever sees the file.
"""

import json
import sys

CANONICAL_STATUSES = {"unsolved", "in-progress", "parked", "solved", "unsolvable"}
REQUIRED_CHALLENGE_FIELDS = {
    "id": (int, str), "name": str, "category": str, "value": int,
    "status": str, "attempts": int, "steps_used": int,
    "flag": (str, type(None)), "notes": list,
    "parked_reason": (str, type(None)),
}
WRONG_FIELD_NAMES = {
    "cat": "category", "pts": "value", "points": "value",
}
VALID_SOLVED_BY = {"self", "teammate", "external"}
VALID_SOLVER_STATUSES = {"active", "idle", "disconnected"}
REQUIRED_SOLVER_FIELDS = {
    "id": str, "name": str, "status": str,
    "current_challenge": (str, type(None)),
    "last_heartbeat": str, "started_at": str,
}


def validate(path: str) -> tuple[list[str], list[str]]:
    errors = []
    warnings = []

    with open(path) as f:
        state = json.load(f)

    # challenges must be an array
    challs = state.get("challenges")
    if challs is None:
        errors.append("Missing 'challenges' field")
        return errors, warnings

    if isinstance(challs, dict):
        errors.append(
            "challenges is an object (keyed by name). "
            "MUST be an array of objects. Each object needs a 'name' field."
        )
        return errors, warnings

    if not isinstance(challs, list):
        errors.append(f"challenges has unexpected type: {type(challs).__name__}")
        return errors, warnings

    for i, c in enumerate(challs):
        prefix = f"challenges[{i}] ({c.get('name', '?')})"

        # Check for wrong field names
        for wrong, right in WRONG_FIELD_NAMES.items():
            if wrong in c and right not in c:
                errors.append(f"{prefix}: uses '{wrong}' instead of '{right}'")

        # Check required fields
        for field, expected_type in REQUIRED_CHALLENGE_FIELDS.items():
            if field not in c:
                errors.append(f"{prefix}: missing required field '{field}'")
                continue
            val = c[field]
            # bool is a subclass of int in Python; reject bools for int fields
            if isinstance(val, bool) and expected_type in (int, float):
                errors.append(
                    f"{prefix}.{field}: got bool, expected {expected_type.__name__}"
                )
            elif isinstance(expected_type, tuple):
                if isinstance(val, bool) and bool not in expected_type:
                    errors.append(
                        f"{prefix}.{field}: got bool, expected {expected_type}"
                    )
                elif not isinstance(val, expected_type):
                    errors.append(
                        f"{prefix}.{field}: expected {expected_type}, got {type(val).__name__}"
                    )
            else:
                if not isinstance(val, expected_type):
                    errors.append(
                        f"{prefix}.{field}: expected {expected_type.__name__}, got {type(val).__name__}"
                    )

        # Check status is canonical and lowercase
        status = c.get("status", "")
        if status != status.lower():
            errors.append(
                f"{prefix}.status: '{status}' is not lowercase. Use '{status.lower()}'."
            )
        if status.lower() not in CANONICAL_STATUSES:
            errors.append(
                f"{prefix}.status: '{status}' is not canonical. "
                f"Must be one of: {', '.join(sorted(CANONICAL_STATUSES))}"
            )

        # -- Optional field: solved_by --
        if "solved_by" in c:
            sb = c["solved_by"]
            if sb is not None and sb not in VALID_SOLVED_BY:
                errors.append(
                    f"{prefix}.solved_by: '{sb}' is not valid. "
                    f"Must be one of: {', '.join(sorted(VALID_SOLVED_BY))}, or null"
                )
        else:
            if status == "solved":
                warnings.append(
                    f"{prefix}: status is 'solved' but 'solved_by' is missing "
                    "(old state file?)"
                )

        # -- Optional field: locked_by --
        if "locked_by" in c:
            lb = c["locked_by"]
            if lb is not None and not isinstance(lb, str):
                errors.append(
                    f"{prefix}.locked_by: expected string or null, "
                    f"got {type(lb).__name__}"
                )
        else:
            if status == "in-progress":
                warnings.append(
                    f"{prefix}: status is 'in-progress' but 'locked_by' is missing "
                    "(old state file?)"
                )

        # -- Optional field: locked_at --
        if "locked_at" in c:
            la = c["locked_at"]
            if la is not None and not isinstance(la, str):
                errors.append(
                    f"{prefix}.locked_at: expected string (ISO timestamp) or null, "
                    f"got {type(la).__name__}"
                )
        # Cross-field: locked_by and locked_at consistency
        lb_val = c.get("locked_by")
        la_val = c.get("locked_at")
        has_lb = "locked_by" in c
        has_la = "locked_at" in c
        if has_lb and has_la:
            if lb_val is not None and la_val is None:
                errors.append(
                    f"{prefix}: locked_by is set but locked_at is null "
                    "(must be set when locked_by is set)"
                )
            if lb_val is None and la_val is not None:
                errors.append(
                    f"{prefix}: locked_by is null but locked_at is set "
                    "(must be null when locked_by is null)"
                )
        elif has_lb and not has_la and lb_val is not None:
            warnings.append(
                f"{prefix}: locked_by is set but locked_at key is missing "
                "(should be present when locked_by is set)"
            )
        elif has_la and not has_lb and la_val is not None:
            warnings.append(
                f"{prefix}: locked_at is set but locked_by key is missing "
                "(should be present when locked_at is set)"
            )

    # Check flags_obtained keys (if present)
    flags = state.get("flags_obtained")
    if isinstance(flags, dict):
        for key in flags:
            if "(" in key:
                errors.append(
                    f"flags_obtained key '{key}' contains a category suffix. "
                    f"Use plain challenge name: '{key.split(' (')[0].strip()}'"
                )

    # -- Optional top-level: solvers --
    if "solvers" in state:
        solvers = state["solvers"]
        if not isinstance(solvers, list):
            errors.append(
                f"solvers: expected array, got {type(solvers).__name__}"
            )
        else:
            for j, s in enumerate(solvers):
                sp = f"solvers[{j}]"
                if not isinstance(s, dict):
                    errors.append(f"{sp}: expected object, got {type(s).__name__}")
                    continue
                for field, expected_type in REQUIRED_SOLVER_FIELDS.items():
                    if field not in s:
                        errors.append(f"{sp}: missing required field '{field}'")
                        continue
                    val = s[field]
                    if isinstance(expected_type, tuple):
                        if not isinstance(val, expected_type):
                            errors.append(
                                f"{sp}.{field}: expected {expected_type}, "
                                f"got {type(val).__name__}"
                            )
                    else:
                        if not isinstance(val, expected_type):
                            errors.append(
                                f"{sp}.{field}: expected {expected_type.__name__}, "
                                f"got {type(val).__name__}"
                            )
                # Validate solver status value
                solver_status = s.get("status", "")
                if solver_status and solver_status not in VALID_SOLVER_STATUSES:
                    errors.append(
                        f"{sp}.status: '{solver_status}' is not valid. "
                        f"Must be one of: {', '.join(sorted(VALID_SOLVER_STATUSES))}"
                    )

    # -- Optional top-level: solve_check --
    if "solve_check" in state:
        sc = state["solve_check"]
        if not isinstance(sc, dict):
            errors.append(
                f"solve_check: expected object, got {type(sc).__name__}"
            )
        elif "enabled" not in sc:
            errors.append("solve_check: missing required field 'enabled'")
        elif not isinstance(sc["enabled"], bool):
            errors.append(
                f"solve_check.enabled: expected bool, "
                f"got {type(sc['enabled']).__name__}"
            )

    # -- Optional top-level: rapid_fire --
    if "rapid_fire" in state and state["rapid_fire"] is not None:
        rf = state["rapid_fire"]
        if not isinstance(rf, dict):
            errors.append(
                f"rapid_fire: expected object or null, got {type(rf).__name__}"
            )
        elif rf.get("active"):
            # When active, require the full set of fields
            rf_required = {
                "time_budget_minutes": (int, float),
                "challenge_count": int,
                "started_at": str,
                "started_at_epoch": (int, float),
                "steps_per_minute": (int, float),
                "adaptive_spm": (int, float, type(None)),
                "solved": int,
                "parked": int,
                "steps_used": int,
            }
            for field, expected_type in rf_required.items():
                if field not in rf:
                    errors.append(
                        f"rapid_fire: active is true but missing '{field}'"
                    )
                    continue
                val = rf[field]
                # bool is a subclass of int; reject bools for numeric fields
                if isinstance(val, bool) and expected_type in (int, float):
                    errors.append(
                        f"rapid_fire.{field}: got bool, expected {expected_type.__name__}"
                    )
                elif isinstance(expected_type, tuple):
                    if isinstance(val, bool) and bool not in expected_type:
                        errors.append(
                            f"rapid_fire.{field}: got bool, expected {expected_type}"
                        )
                    elif not isinstance(val, expected_type):
                        errors.append(
                            f"rapid_fire.{field}: expected {expected_type}, "
                            f"got {type(val).__name__}"
                        )
                else:
                    if not isinstance(val, expected_type):
                        errors.append(
                            f"rapid_fire.{field}: expected {expected_type.__name__}, "
                            f"got {type(val).__name__}"
                        )

    return errors, warnings


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <state.json>", file=sys.stderr)
        sys.exit(2)

    path = sys.argv[1]
    try:
        errors, warnings = validate(path)
    except (json.JSONDecodeError, FileNotFoundError) as e:
        print(f"Cannot read {path}: {e}", file=sys.stderr)
        sys.exit(1)

    if warnings:
        print(f"state.json warnings ({len(warnings)}):", file=sys.stderr)
        for w in warnings:
            print(f"  [WARN] {w}", file=sys.stderr)

    if errors:
        print(f"state.json schema violations ({len(errors)}):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        sys.exit(1)
    else:
        print("state.json: valid")
        sys.exit(0)


if __name__ == "__main__":
    main()
