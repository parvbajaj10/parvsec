#!/usr/bin/env python3
"""burp-health-check.py - Verify Burp Suite MCP + proxy readiness for parvsec.

Checks:
  1. MCP SSE server on 127.0.0.1:9876
  2. Proxy listener on 127.0.0.1:8080
  3. REST API on 127.0.0.1:1337 (optional)
  4. mcp-proxy-all.jar exists for Claude Code stdio bridge
  5. Claude Code MCP config is present

Exit codes:
  0 - all required services ready
  1 - required service(s) missing
  2 - Burp not running at all

Usage:
    python3 burp-health-check.py
    python3 burp-health-check.py --json           # machine-readable output
    python3 burp-health-check.py --fix             # attempt to fix issues
"""

import argparse
import json
import os
import socket
import sys
from pathlib import Path


def check_port(host: str, port: int, timeout: float = 2.0) -> bool:
    """Check if a TCP port is accepting connections."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (ConnectionRefusedError, TimeoutError, OSError):
        return False


def check_proxy_jar() -> dict:
    """Check if mcp-proxy-all.jar exists."""
    paths = [
        Path.home() / ".BurpSuite" / "mcp-proxy" / "mcp-proxy-all.jar",
        Path.home() / ".BurpSuite" / "mcp-proxy" / "mcp-proxy.jar",
    ]
    for p in paths:
        if p.is_file():
            return {"ok": True, "path": str(p), "size_mb": round(p.stat().st_size / 1024 / 1024, 1)}
    return {"ok": False, "path": None, "hint": "Extract proxy jar from Burp MCP tab or download from PortSwigger"}


def check_claude_code_mcp_config() -> dict:
    """Check if Burp MCP is configured in Claude Code settings."""
    settings_path = Path.home() / ".claude" / "settings.json"
    if not settings_path.is_file():
        return {"ok": False, "hint": "No ~/.claude/settings.json found"}

    try:
        settings = json.loads(settings_path.read_text())
    except json.JSONDecodeError:
        return {"ok": False, "hint": "~/.claude/settings.json is malformed"}

    mcp_servers = settings.get("mcpServers", {})
    for name, config in mcp_servers.items():
        args_str = " ".join(config.get("args", []))
        if "mcp-proxy" in args_str or "9876" in args_str or "burp" in name.lower():
            return {"ok": True, "server_name": name, "config": config}

    return {
        "ok": False,
        "hint": "Add Burp MCP server to ~/.claude/settings.json mcpServers",
        "existing_servers": list(mcp_servers.keys()),
    }


def check_claude_desktop_mcp_config() -> dict:
    """Check if Burp MCP is configured in Claude Desktop."""
    config_path = Path.home() / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    if not config_path.is_file():
        return {"ok": False, "hint": "Claude Desktop config not found"}

    try:
        config = json.loads(config_path.read_text())
    except json.JSONDecodeError:
        return {"ok": False, "hint": "Claude Desktop config is malformed"}

    mcp_servers = config.get("mcpServers", {})
    for name, cfg in mcp_servers.items():
        if "burp" in name.lower() or "mcp-proxy" in " ".join(cfg.get("args", [])):
            return {"ok": True, "server_name": name}

    return {"ok": False, "hint": "Use Burp MCP tab > Install to Claude Desktop"}


def generate_claude_code_config(proxy_jar_path: str) -> dict:
    """Generate the MCP server config for Claude Code."""
    burp_jre = "/Applications/Burp Suite Professional.app/Contents/Resources/jre.bundle/Contents/Home/bin/java"
    java_cmd = burp_jre if Path(burp_jre).is_file() else "java"

    return {
        "burp": {
            "command": java_cmd,
            "args": [
                "-jar",
                proxy_jar_path,
                "--sse-url",
                "http://127.0.0.1:9876"
            ]
        }
    }


def main():
    parser = argparse.ArgumentParser(description="Verify Burp MCP readiness")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--fix", action="store_true", help="Attempt to fix issues")
    args = parser.parse_args()

    mcp_port = int(os.environ.get("BURP_MCP_PORT", "9876"))
    proxy_port = int(os.environ.get("BURP_PROXY_PORT", "8080"))
    rest_port = int(os.environ.get("BURP_REST_PORT", "1337"))

    results = {
        "mcp_server": {"port": mcp_port, "ok": check_port("127.0.0.1", mcp_port)},
        "proxy": {"port": proxy_port, "ok": check_port("127.0.0.1", proxy_port)},
        "rest_api": {"port": rest_port, "ok": check_port("127.0.0.1", rest_port), "required": False},
        "proxy_jar": check_proxy_jar(),
        "claude_code_config": check_claude_code_mcp_config(),
        "claude_desktop_config": check_claude_desktop_mcp_config(),
    }

    # Determine overall status
    required_checks = ["mcp_server", "proxy", "proxy_jar"]
    all_required_ok = all(results[k]["ok"] for k in required_checks)
    burp_running = results["mcp_server"]["ok"] or results["proxy"]["ok"]

    results["overall"] = {
        "ready": all_required_ok,
        "burp_running": burp_running,
        "claude_code_ready": results["claude_code_config"]["ok"],
        "claude_desktop_ready": results["claude_desktop_config"]["ok"],
    }

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print("=== Burp MCP Health Check ===\n")

        for name, check in results.items():
            if name == "overall":
                continue
            ok = check.get("ok", False)
            status = "OK" if ok else "MISSING"
            icon = "+" if ok else "x"
            port_info = f" (:{check['port']})" if "port" in check else ""
            required = " [optional]" if check.get("required") is False else ""
            print(f"  [{icon}] {name}{port_info}{required}: {status}")
            if not ok and "hint" in check:
                print(f"      hint: {check['hint']}")

        print()
        if all_required_ok:
            print("STATUS: READY for autonomous scanning")
            if not results["claude_code_config"]["ok"]:
                print("\nNOTE: Burp MCP not configured in Claude Code settings.")
                if results["proxy_jar"]["ok"]:
                    config = generate_claude_code_config(results["proxy_jar"]["path"])
                    print("Add this to ~/.claude/settings.json under mcpServers:")
                    print(json.dumps(config, indent=2))
        elif not burp_running:
            print("STATUS: Burp Suite not running. Launch with:")
            print("  scripts/burp-launcher.sh")
        else:
            print("STATUS: Partially ready. Fix the issues above.")

    if args.fix and results["proxy_jar"]["ok"] and not results["claude_code_config"]["ok"]:
        settings_path = Path.home() / ".claude" / "settings.json"
        if settings_path.is_file():
            try:
                settings = json.loads(settings_path.read_text())
            except json.JSONDecodeError:
                print(f"WARNING: {settings_path} is malformed, creating fresh config")
                settings = {}
        else:
            settings = {}

        if "mcpServers" not in settings:
            settings["mcpServers"] = {}

        config = generate_claude_code_config(results["proxy_jar"]["path"])
        settings["mcpServers"].update(config)
        settings_path.write_text(json.dumps(settings, indent=2))
        print(f"\nFIXED: Added Burp MCP config to {settings_path}")
        print("Restart Claude Code for the change to take effect.")

    sys.exit(0 if all_required_ok else (2 if not burp_running else 1))


if __name__ == "__main__":
    main()
