#!/usr/bin/env bash
# burp-launcher.sh - Launch Burp Suite Professional with MCP + proxy ready
#
# Usage:
#   scripts/burp-launcher.sh              # launch Burp, wait for readiness
#   scripts/burp-launcher.sh --check      # check if Burp is already running
#   scripts/burp-launcher.sh --wait-only  # don't launch, just wait for ports
#
# Environment:
#   BURP_MCP_PORT     - MCP SSE server port (default: 9876)
#   BURP_PROXY_PORT   - Proxy listener port (default: 8080)
#   BURP_REST_PORT    - REST API port (default: 1337)
#   BURP_WAIT_TIMEOUT - Max seconds to wait for readiness (default: 60)

set -euo pipefail

BURP_MCP_PORT="${BURP_MCP_PORT:-9876}"
BURP_PROXY_PORT="${BURP_PROXY_PORT:-8080}"
BURP_REST_PORT="${BURP_REST_PORT:-1337}"
BURP_WAIT_TIMEOUT="${BURP_WAIT_TIMEOUT:-60}"
BURP_APP="/Applications/Burp Suite Professional.app"

check_port() {
    local port="$1"
    nc -z 127.0.0.1 "$port" 2>/dev/null
}

check_burp_running() {
    local mcp_ok=false proxy_ok=false
    check_port "$BURP_MCP_PORT" && mcp_ok=true
    check_port "$BURP_PROXY_PORT" && proxy_ok=true

    if $mcp_ok && $proxy_ok; then
        echo "burp_status=running"
        echo "mcp_port=$BURP_MCP_PORT"
        echo "proxy_port=$BURP_PROXY_PORT"
        check_port "$BURP_REST_PORT" && echo "rest_port=$BURP_REST_PORT" || echo "rest_port=unavailable"
        return 0
    elif $proxy_ok; then
        echo "burp_status=running_no_mcp"
        echo "proxy_port=$BURP_PROXY_PORT"
        echo "mcp_port=unavailable"
        return 1
    else
        echo "burp_status=not_running"
        return 1
    fi
}

wait_for_readiness() {
    local elapsed=0
    echo "Waiting for Burp readiness (timeout: ${BURP_WAIT_TIMEOUT}s)..."
    while [ "$elapsed" -lt "$BURP_WAIT_TIMEOUT" ]; do
        if check_port "$BURP_MCP_PORT" && check_port "$BURP_PROXY_PORT"; then
            echo "Burp ready: MCP on :${BURP_MCP_PORT}, Proxy on :${BURP_PROXY_PORT}"
            check_port "$BURP_REST_PORT" && echo "REST API on :${BURP_REST_PORT}"
            return 0
        fi
        sleep 2
        elapsed=$((elapsed + 2))
        if [ $((elapsed % 10)) -eq 0 ]; then
            echo "  ...still waiting (${elapsed}s)"
        fi
    done
    echo "ERROR: Burp did not become ready within ${BURP_WAIT_TIMEOUT}s"
    return 1
}

launch_burp() {
    if check_port "$BURP_PROXY_PORT"; then
        echo "Burp already running on proxy port $BURP_PROXY_PORT"
        if check_port "$BURP_MCP_PORT"; then
            echo "MCP server also ready on port $BURP_MCP_PORT"
            return 0
        else
            echo "WARNING: Burp proxy is running but MCP server not detected on port $BURP_MCP_PORT"
            echo "Ensure the MCP Server extension is installed and enabled in Burp"
            return 1
        fi
    fi

    if [ ! -d "$BURP_APP" ]; then
        echo "ERROR: Burp Suite Professional not found at $BURP_APP"
        return 1
    fi

    echo "Launching Burp Suite Professional..."
    open -a "$BURP_APP"
    wait_for_readiness
}

case "${1:-}" in
    --check)
        check_burp_running
        ;;
    --wait-only)
        wait_for_readiness
        ;;
    *)
        launch_burp
        ;;
esac
