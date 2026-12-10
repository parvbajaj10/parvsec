#!/usr/bin/env python3
"""oast-dispatch.py - unified OAST dispatcher for parvsec agents.

This is the ONLY script agents should call for out-of-band (OOB) testing.
It auto-selects between Burp Collaborator and interactsh, or respects an
explicit backend override via $PARVSEC_OAST_BACKEND.

Backend selection (in order):
  1. $PARVSEC_OAST_BACKEND set to "burp" or "interactsh" -> use that
  2. Burp: port 9876 is listening -> use Burp Collaborator via burp-mcp-call.py
  3. interactsh: interactsh-client is on PATH -> use via oast-client.py
  4. Neither available -> exit 1 with actionable hint

Usage:
    python3 scripts/oast-dispatch.py generate [--custom-data TAG]
      -> {"backend": "burp|interactsh", "payload_url": "...", "session_ref": "..."}

    python3 scripts/oast-dispatch.py poll --session-ref REF [--timeout 30]
      -> {"backend": "...", "interactions": [...], "has_callbacks": true/false}

    python3 scripts/oast-dispatch.py cleanup --session-ref REF
      -> cleans up backend resources

Session ref format: <backend>:<identifier>
  e.g. "burp:abc123" or "interactsh:/tmp/parvsec-oast-1234.json"

Exit codes:
    0 - success
    1 - runtime error (no backend, backend failure)
    2 - usage / argument error
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path


SCRIPTS_DIR = Path(__file__).resolve().parent
BURP_MCP_PORT = int(os.environ.get("BURP_MCP_PORT", "9876"))


def _err(msg: str) -> None:
    """Print a diagnostic to stderr."""
    print(f"oast-dispatch: {msg}", file=sys.stderr)


def _fatal_json(msg: str, hint: str = "", code: int = 1) -> None:
    """Print error JSON to stdout and exit."""
    out: dict = {"error": msg}
    if hint:
        out["hint"] = hint
    print(json.dumps(out))
    _err(msg)
    sys.exit(code)


# ---------------------------------------------------------------------------
# Backend detection
# ---------------------------------------------------------------------------

def _burp_available() -> bool:
    """Check if Burp MCP is listening on its SSE port."""
    try:
        with socket.create_connection(("127.0.0.1", BURP_MCP_PORT), timeout=2):
            return True
    except (ConnectionRefusedError, TimeoutError, OSError):
        return False


def _interactsh_available() -> bool:
    """Check if interactsh-client is on PATH."""
    return shutil.which("interactsh-client") is not None


def _select_backend() -> str:
    """Pick the best available OAST backend.

    Returns "burp", "interactsh", or calls _fatal_json if neither is available.
    """
    forced = os.environ.get("PARVSEC_OAST_BACKEND", "").lower().strip()
    if forced in ("burp", "interactsh"):
        _err(f"backend forced by $PARVSEC_OAST_BACKEND: {forced}")
        return forced

    if _burp_available():
        _err("auto-selected backend: burp (port 9876 responding)")
        return "burp"

    if _interactsh_available():
        _err("auto-selected backend: interactsh (binary on PATH)")
        return "interactsh"

    _fatal_json(
        "no-oast-backend",
        hint="Install interactsh-client (brew install interactsh) or start Burp Suite",
    )
    return ""  # unreachable, keeps type checkers happy


def _parse_session_ref(ref: str) -> tuple[str, str]:
    """Split a session ref like 'burp:abc123' into (backend, identifier)."""
    if ":" not in ref:
        _fatal_json(f"invalid session_ref format (expected backend:id): {ref}")
    backend, identifier = ref.split(":", 1)
    if backend not in ("burp", "interactsh"):
        _fatal_json(f"unknown backend in session_ref: {backend}")
    return backend, identifier


# ---------------------------------------------------------------------------
# Subprocess helpers
# ---------------------------------------------------------------------------

def _run_script(script: str, args: list[str]) -> dict:
    """Run a sibling script and parse its stdout as JSON."""
    cmd = [sys.executable, str(SCRIPTS_DIR / script)] + args
    _err(f"running: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.stderr:
        for line in result.stderr.strip().split("\n"):
            _err(f"  [{script}] {line}")

    if result.returncode != 0:
        _fatal_json(
            f"{script} failed (exit {result.returncode})",
            hint=result.stderr.strip()[:500] if result.stderr else "",
        )

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        _fatal_json(
            f"{script} produced non-JSON output",
            hint=result.stdout.strip()[:500],
        )
    return {}  # unreachable


# ---------------------------------------------------------------------------
# Burp backend
# ---------------------------------------------------------------------------

def _burp_generate(custom_data: str) -> dict:
    """Generate a Collaborator payload via burp-mcp-call.py."""
    mcp_args: dict = {}
    if custom_data:
        mcp_args["customData"] = custom_data

    cmd = [
        sys.executable,
        str(SCRIPTS_DIR / "burp-mcp-call.py"),
        "generate_collaborator_payload",
        json.dumps(mcp_args),
    ]
    _err(f"running: {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode != 0:
        _fatal_json(
            "burp-mcp-call.py generate_collaborator_payload failed",
            hint=result.stderr.strip()[:500] if result.stderr else "",
        )

    # burp-mcp-call.py prints the text content from the MCP response
    stdout = result.stdout.strip()
    try:
        payload_data = json.loads(stdout)
    except json.JSONDecodeError:
        # Burp might return a plain URL string
        payload_data = {"payload": stdout}

    # Extract the payload URL/ID
    payload_url = payload_data.get("payload", payload_data.get("url", stdout))
    payload_id = payload_data.get("id", payload_data.get("payloadId", payload_url))

    session_ref = f"burp:{payload_id}"
    return {
        "backend": "burp",
        "payload_url": payload_url,
        "session_ref": session_ref,
    }


def _burp_poll(identifier: str, timeout: int) -> dict:
    """Poll Burp Collaborator for interactions.

    Retries up to `timeout` seconds to match the wait-for-callbacks semantic
    that the interactsh backend provides. Without this, Burp returns empty
    immediately and agents report false negatives.
    """
    import time as _time

    deadline = _time.monotonic() + timeout
    interactions: list[dict] = []

    while True:
        mcp_args = {"payloadId": identifier}
        cmd = [
            sys.executable,
            str(SCRIPTS_DIR / "burp-mcp-call.py"),
            "get_collaborator_interactions",
            json.dumps(mcp_args),
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)

        if result.returncode != 0:
            _fatal_json(
                "burp-mcp-call.py get_collaborator_interactions failed",
                hint=result.stderr.strip()[:500] if result.stderr else "",
            )

        stdout = result.stdout.strip()
        try:
            raw_data = json.loads(stdout)
        except json.JSONDecodeError:
            raw_data = {}

        # Normalize Burp interactions to the unified schema
        raw_interactions = []
        if isinstance(raw_data, list):
            raw_interactions = raw_data
        elif isinstance(raw_data, dict):
            raw_interactions = raw_data.get("interactions", raw_data.get("items", []))

        for item in raw_interactions:
            interactions.append({
                "protocol": item.get("protocol", item.get("type", "unknown")).lower(),
                "remote_address": item.get("client_ip", item.get("remoteAddress", "")),
                "timestamp": item.get("timestamp", item.get("time", "")),
                "raw_request": item.get("request", item.get("raw_request", ""))[:4000],
                "custom_data": item.get("custom_data", item.get("customData", "")),
                "source": "burp",
            })

        if interactions or _time.monotonic() >= deadline:
            break

        _time.sleep(2)

    return {
        "backend": "burp",
        "interactions": interactions,
        "has_callbacks": len(interactions) > 0,
    }


def _burp_cleanup(identifier: str) -> dict:
    """Cleanup for Burp is a no-op (Collaborator payloads expire on their own)."""
    _err("burp cleanup is a no-op (payloads expire automatically)")
    return {"backend": "burp", "cleaned": True, "note": "no-op for burp"}


# ---------------------------------------------------------------------------
# Interactsh backend
# ---------------------------------------------------------------------------

def _interactsh_generate(custom_data: str) -> dict:
    """Generate a payload via oast-client.py."""
    args = ["generate"]
    if custom_data:
        args.extend(["--custom-data", custom_data])

    result = _run_script("oast-client.py", args)
    session_ref = f"interactsh:{result['session_file']}"
    return {
        "backend": "interactsh",
        "payload_url": result["payload_url"],
        "session_ref": session_ref,
    }


def _interactsh_poll(identifier: str, timeout: int) -> dict:
    """Poll for interactions via oast-client.py."""
    args = ["poll", "--session-file", identifier, "--timeout", str(timeout)]
    result = _run_script("oast-client.py", args)
    return {
        "backend": "interactsh",
        "interactions": result.get("interactions", []),
        "has_callbacks": result.get("has_callbacks", False),
    }


def _interactsh_cleanup(identifier: str) -> dict:
    """Cleanup via oast-client.py."""
    result = _run_script("oast-client.py", ["cleanup", "--session-file", identifier])
    return {"backend": "interactsh", "cleaned": result.get("cleaned", True)}


# ---------------------------------------------------------------------------
# Dispatch table
# ---------------------------------------------------------------------------

DISPATCH = {
    "burp": {
        "generate": _burp_generate,
        "poll": _burp_poll,
        "cleanup": _burp_cleanup,
    },
    "interactsh": {
        "generate": _interactsh_generate,
        "poll": _interactsh_poll,
        "cleanup": _interactsh_cleanup,
    },
}


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------

def cmd_generate(args: argparse.Namespace) -> None:
    backend = _select_backend()
    result = DISPATCH[backend]["generate"](args.custom_data or "")
    print(json.dumps(result, indent=2))


def cmd_poll(args: argparse.Namespace) -> None:
    backend, identifier = _parse_session_ref(args.session_ref)
    result = DISPATCH[backend]["poll"](identifier, args.timeout)
    print(json.dumps(result, indent=2))


def cmd_cleanup(args: argparse.Namespace) -> None:
    backend, identifier = _parse_session_ref(args.session_ref)
    result = DISPATCH[backend]["cleanup"](identifier)
    print(json.dumps(result, indent=2))


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="oast-dispatch.py",
        description="Unified OAST dispatcher for parvsec agents",
    )
    subs = parser.add_subparsers(dest="command")

    # generate
    gen = subs.add_parser("generate", help="Generate an OOB payload URL")
    gen.add_argument("--custom-data", default="", help="Tag to associate with this payload")

    # poll
    poll = subs.add_parser("poll", help="Poll for OOB interactions")
    poll.add_argument("--session-ref", required=True, help="Session reference (backend:id)")
    poll.add_argument("--timeout", type=int, default=30, help="Max seconds to wait")

    # cleanup
    clean = subs.add_parser("cleanup", help="Clean up backend resources")
    clean.add_argument("--session-ref", required=True, help="Session reference (backend:id)")

    args = parser.parse_args(argv[1:])

    if not args.command:
        parser.print_help(sys.stderr)
        return 2

    try:
        if args.command == "generate":
            cmd_generate(args)
        elif args.command == "poll":
            cmd_poll(args)
        elif args.command == "cleanup":
            cmd_cleanup(args)
    except SystemExit:
        raise
    except Exception as exc:
        _fatal_json(f"unexpected error: {exc}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
