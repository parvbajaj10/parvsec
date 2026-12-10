#!/usr/bin/env python3
"""oast-client.py - subprocess wrapper around interactsh-client.

Manages the lifecycle of an interactsh-client process: generate a payload
URL, poll for out-of-band interactions, and clean up when done.

Usage:
    python3 scripts/oast-client.py generate [--custom-data TAG] [--server HOST]
      -> stdout JSON: {"payload_url": "abc123.oast.fun", "session_file": "/tmp/parvsec-oast-<pid>.json"}

    python3 scripts/oast-client.py poll --session-file FILE [--timeout 30]
      -> stdout JSON: {"interactions": [...], "has_callbacks": true/false}

    python3 scripts/oast-client.py cleanup --session-file FILE
      -> kills background process, removes temp files

Exit codes:
    0 - success
    1 - runtime error (tool missing, process failed, bad session file)
    2 - usage / argument error
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def _err(msg: str) -> None:
    """Print a diagnostic to stderr."""
    print(f"oast-client: {msg}", file=sys.stderr)


def _fatal(msg: str, code: int = 1) -> None:
    """Print error JSON to stdout and diagnostic to stderr, then exit."""
    print(json.dumps({"error": msg}))
    _err(msg)
    sys.exit(code)


# ---------------------------------------------------------------------------
# generate
# ---------------------------------------------------------------------------

def _parse_payload_url(line: str) -> str | None:
    """Extract the generated payload URL from interactsh-client output.

    interactsh-client prints a line like:
        [INF] Using Interactsh Server: oast.fun
    followed by the generated URL on its own line, e.g.:
        abc123xyz.oast.fun
    We look for a hostname-shaped token that contains a dot.
    """
    line = line.strip()
    # Skip log lines that are clearly informational
    if line.startswith("[") and "] " in line:
        # Could still contain the URL after the bracket prefix
        after_bracket = line.split("] ", 1)[-1]
        # Some versions print "Listing 1 payload for OOB Testing\nabc.oast.fun"
        if re.match(r"^[a-z0-9]+\.[a-z0-9.\-]+\.[a-z]{2,}$", after_bracket, re.I):
            return after_bracket
        return None
    # Plain line that looks like a hostname
    if re.match(r"^[a-z0-9]+\.[a-z0-9.\-]+\.[a-z]{2,}$", line, re.I):
        return line
    return None


def cmd_generate(args: argparse.Namespace) -> None:
    """Spawn interactsh-client and capture the generated payload URL."""
    if not shutil.which("interactsh-client"):
        _fatal(
            "interactsh-client not found on PATH. "
            "Install it: python3 scripts/ensure-tool.py interactsh-client"
        )

    # Determine the OAST server
    server = args.server or os.environ.get("PARVSEC_OAST_HOST", "")

    # Temp output file for JSON interaction lines
    output_file = f"/tmp/parvsec-oast-output-{os.getpid()}.jsonl"

    # Build the command
    cmd: list[str] = ["interactsh-client", "-json", "-o", output_file]
    if server:
        cmd.extend(["-server", server])

    _err(f"spawning: {' '.join(cmd)}")

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    # Read stdout lines until we find the payload URL (or timeout)
    payload_url: str | None = None
    deadline = time.monotonic() + 30  # 30s to start up

    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            # Process exited before producing a URL
            rc = proc.poll()
            if rc is not None:
                _fatal(f"interactsh-client exited early (code {rc})")
            continue

        _err(f"[interactsh] {line.rstrip()}")
        url = _parse_payload_url(line)
        if url:
            payload_url = url
            break

    if payload_url is None:
        proc.terminate()
        _fatal("timed out waiting for interactsh-client to produce a payload URL")

    # Close the stdout pipe so interactsh-client doesn't deadlock when its
    # 64KB pipe buffer fills. All interaction data goes to the -o output file;
    # we only needed stdout for the initial payload URL.
    proc.stdout.close()

    # Write session file
    session_file = f"/tmp/parvsec-oast-{proc.pid}.json"
    session = {
        "pid": proc.pid,
        "output_file": output_file,
        "payload_url": payload_url,
        "custom_data": args.custom_data or "",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "poll_offset": 0,
    }
    Path(session_file).write_text(json.dumps(session, indent=2), encoding="utf-8")

    # Success output
    result = {
        "payload_url": payload_url,
        "session_file": session_file,
    }
    print(json.dumps(result, indent=2))


# ---------------------------------------------------------------------------
# poll
# ---------------------------------------------------------------------------

def _normalize_interaction(raw: dict, custom_data: str) -> dict:
    """Normalize a single interactsh JSON interaction line."""
    # interactsh JSON fields vary by version; common ones:
    #   protocol, unique-id, full-id, raw-request, raw-response,
    #   remote-address, timestamp
    protocol = raw.get("protocol", raw.get("type", "unknown")).lower()
    remote = raw.get("remote-address", raw.get("remote_address", ""))
    ts = raw.get("timestamp", datetime.now(timezone.utc).isoformat())
    raw_request = raw.get("raw-request", raw.get("raw_request", ""))
    # interactsh sometimes nests the request body
    if not raw_request and "raw-response" in raw:
        raw_request = raw.get("raw-response", "")

    return {
        "protocol": protocol,
        "remote_address": remote,
        "timestamp": ts,
        "raw_request": raw_request[:4000],  # cap for sanity
        "custom_data": custom_data,
        "source": "interactsh",
    }


def cmd_poll(args: argparse.Namespace) -> None:
    """Read new interaction lines from the interactsh output file."""
    session_file = Path(args.session_file)
    if not session_file.is_file():
        _fatal(f"session file not found: {args.session_file}")

    session = json.loads(session_file.read_text(encoding="utf-8"))
    output_file = Path(session["output_file"])
    custom_data = session.get("custom_data", "")
    poll_offset = session.get("poll_offset", 0)

    # Wait up to --timeout seconds for the output file to have new data.
    # Track by byte offset (not line count) to avoid losing interactions
    # when read_text() catches a partial line mid-write by interactsh-client.
    timeout = args.timeout
    deadline = time.monotonic() + timeout

    interactions: list[dict] = []

    while time.monotonic() < deadline:
        if not output_file.is_file():
            time.sleep(1)
            continue

        content = output_file.read_bytes()
        new_content = content[poll_offset:]
        if not new_content:
            time.sleep(1)
            continue

        # Only process complete lines (ending with \n). If the file is
        # mid-write, the last chunk won't end with \n and we leave it
        # for the next poll.
        text = new_content.decode("utf-8", errors="replace")
        last_newline = text.rfind("\n")
        if last_newline < 0:
            time.sleep(1)
            continue

        safe_text = text[:last_newline + 1]
        consumed_bytes = len(safe_text.encode("utf-8"))

        for line in safe_text.split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
                interactions.append(_normalize_interaction(raw, custom_data))
            except json.JSONDecodeError:
                _err(f"skipping non-JSON line: {line[:120]}")

        poll_offset += consumed_bytes

        if interactions:
            break  # got at least one interaction, return immediately

        time.sleep(1)

    # Persist the new poll offset (now byte-based)
    session["poll_offset"] = poll_offset
    session_file.write_text(json.dumps(session, indent=2), encoding="utf-8")

    result = {
        "interactions": interactions,
        "has_callbacks": len(interactions) > 0,
    }
    print(json.dumps(result, indent=2))


# ---------------------------------------------------------------------------
# cleanup
# ---------------------------------------------------------------------------

def cmd_cleanup(args: argparse.Namespace) -> None:
    """Kill the interactsh-client process and remove temp files."""
    session_file = Path(args.session_file)
    if not session_file.is_file():
        _err(f"session file not found (already cleaned?): {args.session_file}")
        print(json.dumps({"cleaned": True, "note": "session file already absent"}))
        return

    session = json.loads(session_file.read_text(encoding="utf-8"))
    pid = session.get("pid")
    output_file = session.get("output_file", "")

    # Kill the process
    if pid:
        try:
            os.kill(pid, signal.SIGTERM)
            _err(f"sent SIGTERM to pid {pid}")
            # Give it a moment, then force-kill if still alive
            time.sleep(1)
            try:
                os.kill(pid, 0)  # check if still alive
                os.kill(pid, signal.SIGKILL)
                _err(f"sent SIGKILL to pid {pid}")
            except ProcessLookupError:
                pass  # already gone
        except ProcessLookupError:
            _err(f"pid {pid} already exited")
        except PermissionError:
            _err(f"no permission to kill pid {pid}")

    # Remove temp files
    for f in [output_file, args.session_file]:
        p = Path(f)
        if p.is_file():
            p.unlink()
            _err(f"removed {f}")

    print(json.dumps({"cleaned": True}))


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="oast-client.py",
        description="Manage interactsh-client lifecycle for OOB testing",
    )
    subs = parser.add_subparsers(dest="command")

    # generate
    gen = subs.add_parser("generate", help="Spawn interactsh-client and get a payload URL")
    gen.add_argument("--custom-data", default="", help="Tag to associate with this payload")
    gen.add_argument("--server", default="", help="Interactsh server host (overrides $PARVSEC_OAST_HOST)")

    # poll
    poll = subs.add_parser("poll", help="Poll for new OOB interactions")
    poll.add_argument("--session-file", required=True, help="Path to the session JSON file")
    poll.add_argument("--timeout", type=int, default=30, help="Max seconds to wait for interactions")

    # cleanup
    clean = subs.add_parser("cleanup", help="Kill background process and remove temp files")
    clean.add_argument("--session-file", required=True, help="Path to the session JSON file")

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
        _fatal(f"unexpected error: {exc}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
