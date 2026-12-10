#!/usr/bin/env python3
"""burp-mcp-call.py - Call Burp MCP tools via the stdio proxy.

Bridges parvsec agents to Burp MCP when the MCP server isn't directly
available as a Claude tool (e.g. during the session that configured it).

Usage:
    # Disable intercept
    python3 burp-mcp-call.py set_proxy_intercept_state '{"intercepting": false}'

    # Get proxy history
    python3 burp-mcp-call.py get_proxy_http_history '{}'

    # Get scanner issues
    python3 burp-mcp-call.py get_scanner_issues '{}'

    # Generate collaborator payload
    python3 burp-mcp-call.py generate_collaborator_payload '{}'

    # List all tools
    python3 burp-mcp-call.py --list-tools

    # Add target to auto-approved list
    python3 burp-mcp-call.py set_project_options '{"proxy":{"http_history":{"display_filter":{}}}}'
"""

import argparse
import json
import os
import select
import subprocess
import sys
import time
from pathlib import Path


def find_java():
    """Find Java binary (prefer Burp's bundled JRE)."""
    burp_jre = "/Applications/Burp Suite Professional.app/Contents/Resources/jre.bundle/Contents/Home/bin/java"
    if Path(burp_jre).is_file():
        return burp_jre
    return "java"


def find_proxy_jar():
    """Find mcp-proxy-all.jar, auto-running health-check --fix if missing."""
    paths = [
        Path.home() / ".BurpSuite" / "mcp-proxy" / "mcp-proxy-all.jar",
        Path.home() / ".BurpSuite" / "mcp-proxy" / "mcp-proxy.jar",
    ]
    for p in paths:
        if p.is_file():
            return str(p)
    # Auto-fix: run health-check to configure what it can
    health_check = Path(__file__).resolve().parent / "burp-health-check.py"
    if health_check.is_file():
        print("[auto-fix] mcp-proxy jar not found, running burp-health-check.py --fix", file=sys.stderr)
        subprocess.run([sys.executable, str(health_check), "--fix"], capture_output=True)
        # Re-check after fix attempt
        for p in paths:
            if p.is_file():
                return str(p)
    raise FileNotFoundError(
        "mcp-proxy-all.jar not found. Extract it from Burp MCP tab "
        "to ~/.BurpSuite/mcp-proxy/"
    )


def call_burp_mcp(tool_name: str, arguments: dict, sse_url: str = "http://127.0.0.1:9876") -> dict:
    """Call a Burp MCP tool and return the result."""
    java = find_java()
    jar = find_proxy_jar()

    proc = subprocess.Popen(
        [java, "-jar", jar, "--sse-url", sse_url],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )

    def rpc(msg_id, method, params=None):
        msg = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params:
            msg["params"] = params
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        time.sleep(2)
        output = ""
        while True:
            ready, _, _ = select.select([proc.stdout], [], [], 1)
            if ready:
                line = proc.stdout.readline()
                if line:
                    output += line
                else:
                    break
            else:
                break
        return output

    try:
        # Initialize
        rpc(1, "initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "parvsec", "version": "2.1.0"}
        })
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        proc.stdin.flush()
        time.sleep(1)

        if tool_name == "__list_tools__":
            result = rpc(2, "tools/list", {})
            for line in result.strip().split("\n"):
                try:
                    msg = json.loads(line)
                    if "result" in msg and "tools" in msg["result"]:
                        return msg["result"]
                except json.JSONDecodeError:
                    pass
            return {"tools": []}

        # Call tool
        result = rpc(3, "tools/call", {"name": tool_name, "arguments": arguments})

        for line in result.strip().split("\n"):
            try:
                msg = json.loads(line)
                if "result" in msg:
                    return msg["result"]
            except json.JSONDecodeError:
                pass

        return {"error": "No response received"}

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


def main():
    parser = argparse.ArgumentParser(description="Call Burp MCP tools")
    parser.add_argument("tool", nargs="?", help="Tool name to call")
    parser.add_argument("args_json", nargs="?", default="{}", help="JSON arguments")
    parser.add_argument("--list-tools", action="store_true", help="List available tools")
    parser.add_argument("--sse-url", default="http://127.0.0.1:9876", help="Burp SSE URL")
    args = parser.parse_args()

    if args.list_tools:
        result = call_burp_mcp("__list_tools__", {}, args.sse_url)
        for t in result.get("tools", []):
            schema = t.get("inputSchema", {})
            params = ", ".join(f"{k}: {v.get('type', '?')}" for k, v in schema.get("properties", {}).items())
            print(f"  {t['name']}({params})")
        return

    if not args.tool:
        parser.print_help()
        sys.exit(1)

    try:
        arguments = json.loads(args.args_json)
    except json.JSONDecodeError as e:
        print(f"ERROR: Invalid JSON arguments: {e}", file=sys.stderr)
        sys.exit(1)

    result = call_burp_mcp(args.tool, arguments, args.sse_url)

    if result.get("isError"):
        print(f"ERROR: {json.dumps(result)}", file=sys.stderr)
        sys.exit(1)

    # Extract text content
    for content in result.get("content", []):
        if content.get("type") == "text":
            text = content["text"]
            # Try to parse as JSON for pretty printing
            try:
                parsed = json.loads(text)
                print(json.dumps(parsed, indent=2))
            except (json.JSONDecodeError, TypeError):
                print(text)


if __name__ == "__main__":
    main()
