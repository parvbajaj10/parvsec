#!/usr/bin/env python3
"""hackerone-mcp.py - a read-only MCP server over the HackerOne Hacker API.

Gives parvsec (or any MCP client) hands on a sanctioned bug-bounty data source:
list accessible programs, read their structured scope and accepted weaknesses,
search disclosed hacktivity for prior art, and read the hacker's own reports and
their state. This is the "hands + persistence" ROI axis a bare chat session
cannot touch - a persistent, authenticated API session exposed as tools.

READ ONLY by design. There is deliberately NO submit/draft tool here: writing a
report under the researcher's name is a human decision and belongs behind a
default-BLOCKED gate (a later, separate build), never in the read MVP.

Auth: HTTP Basic, from two env secrets (never read from a file/artifact):
    H1_API_IDENTIFIER  - the API token's identifier (the Basic username)
    H1_API_TOKEN       - the API token value (the Basic password)
The token is stable (no rotation/refresh), so session persistence is trivial.
Base: https://api.hackerone.com  (Accept: application/json).

Transport: minimal MCP over stdio - newline-delimited JSON-RPC 2.0. Implements
initialize / tools/list / tools/call / ping and the initialized notification.
Bundle via .mcp.json (see mcp/parvsec.mcp.json).
"""
from __future__ import annotations
import base64, json, os, sys, urllib.parse, urllib.request
from pathlib import Path

BASE = "https://api.hackerone.com"
PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "parvsec-hackerone"
SERVER_VERSION = "0.1.0"

# ---- read-tool registry: name -> (path template, description, input schema) ----
# {handle}/{id}/{query} are filled from the call args; every tool is a GET.
TOOLS = {
    "h1_list_programs": {
        "desc": "List bug-bounty programs the authenticated account can access (paginated).",
        "path": "/v1/hackers/programs",
        "args": {"page_number": "integer", "page_size": "integer"},
    },
    "h1_get_program": {
        "desc": "Get one program's detail and policy by its handle.",
        "path": "/v1/hackers/programs/{handle}",
        "args": {"handle": "string!"},
    },
    "h1_get_program_scope": {
        "desc": "Structured in-scope assets for a program (feeds the engagement pack's scope).",
        "path": "/v1/hackers/programs/{handle}/structured_scopes",
        "args": {"handle": "string!"},
    },
    "h1_get_program_weaknesses": {
        "desc": "Accepted vulnerability categories for a program (feeds severity calibration).",
        "path": "/v1/hackers/programs/{handle}/weaknesses",
        "args": {"handle": "string!"},
    },
    "h1_search_hacktivity": {
        "desc": "Search public disclosed reports (Lucene query syntax) for recon / prior art.",
        "path": "/v1/hackers/hacktivity",
        "args": {"query": "string", "page_number": "integer", "page_size": "integer"},
    },
    "h1_list_my_reports": {
        "desc": "List the authenticated hacker's own reports and their state.",
        "path": "/v1/hackers/me/reports",
        "args": {"page_number": "integer", "page_size": "integer"},
    },
    "h1_get_report": {
        "desc": "Get one report's full detail and state by numeric id.",
        "path": "/v1/hackers/reports/{id}",
        "args": {"id": "string!"},
    },
}


class AuthError(RuntimeError):
    pass


_DOTENV_LOADED = False


def _load_dotenv() -> None:
    """Populate H1_API_* from env files if not already in the environment.

    Resolution order (first file that exists wins for each key; existing env
    vars always take precedence via os.environ.setdefault):
      1. ~/.parvsec/env.sh  (persisted by install scripts)
      2. Active context pack's credentials.env  ($PARVSEC_CONTEXT_PACK/credentials.env)
      3. $CLAUDE_PLUGIN_ROOT/.env
      4. Repo-root .env  (scripts/../.env)
    """
    global _DOTENV_LOADED
    if _DOTENV_LOADED:
        return
    _DOTENV_LOADED = True
    candidates = [
        Path.home() / ".parvsec" / "env.sh",
    ]
    pack = os.environ.get("PARVSEC_CONTEXT_PACK")
    if pack:
        candidates.append(Path(pack) / "credentials.env")
    root = os.environ.get("CLAUDE_PLUGIN_ROOT")
    if root:
        candidates.append(Path(root) / ".env")
    candidates.append(Path(__file__).resolve().parent.parent / ".env")
    for p in candidates:
        try:
            if p.is_file():
                for line in p.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.removeprefix("export ").split("=", 1)
                        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
        except OSError:
            continue


def _creds() -> tuple[str, str]:
    _load_dotenv()
    ident, tok = os.environ.get("H1_API_IDENTIFIER", ""), os.environ.get("H1_API_TOKEN", "")
    if not ident or not tok:
        raise AuthError("H1_API_IDENTIFIER and H1_API_TOKEN must be set (env or a gitignored .env)")
    return ident, tok


def build_request(path: str, params: dict | None) -> tuple[str, dict]:
    """Return (url, headers) for a GET - pure, so it is unit-tested without network.
    Maps page_number/page_size to HackerOne's page[number]/page[size] and the
    hacktivity `query` to `queryString`."""
    ident, tok = _creds()
    q = {}
    params = params or {}
    if params.get("page_number") is not None:
        q["page[number]"] = params["page_number"]
    if params.get("page_size") is not None:
        q["page[size]"] = params["page_size"]
    if params.get("query"):
        q["queryString"] = params["query"]
    url = BASE + path
    if q:
        url += "?" + urllib.parse.urlencode(q)
    auth = base64.b64encode(f"{ident}:{tok}".encode()).decode()
    return url, {"Authorization": f"Basic {auth}", "Accept": "application/json"}


def _live_get(path: str, params: dict | None) -> dict:
    url, headers = build_request(path, params)
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def _fill_path(template: str, args: dict) -> str:
    out = template
    for key in ("handle", "id"):
        if "{" + key + "}" in out:
            val = str(args.get(key, "")).strip()
            if not val:
                raise ValueError(f"missing required argument '{key}'")
            out = out.replace("{" + key + "}", urllib.parse.quote(val, safe=""))
    return out


def call_tool(name: str, args: dict, get=_live_get) -> dict:
    """Run a read tool. `get(path, params) -> dict` is injectable for tests.
    Returns a normalized {data, next_page?} dict."""
    spec = TOOLS.get(name)
    if spec is None:
        raise ValueError(f"unknown tool '{name}'")
    path = _fill_path(spec["path"], args or {})
    raw = get(path, args or {})
    out = {"data": raw.get("data", raw)}
    nxt = (raw.get("links") or {}).get("next")
    if nxt:
        out["next_page_url"] = nxt
    return out


# ---- MCP JSON-RPC (newline-delimited over stdio) --------------------------
def _input_schema(spec: dict) -> dict:
    props, required = {}, []
    for arg, typ in spec["args"].items():
        req = typ.endswith("!")
        base = typ.rstrip("!")
        props[arg] = {"type": "integer" if base == "integer" else "string"}
        if req:
            required.append(arg)
    return {"type": "object", "properties": props, "required": required}


def _tools_list() -> list[dict]:
    return [{"name": n, "description": s["desc"], "inputSchema": _input_schema(s)}
            for n, s in TOOLS.items()]


def dispatch(msg: dict, get=_live_get) -> dict | None:
    """Handle one JSON-RPC message; return a response dict, or None for a
    notification (no id). Pure w.r.t. `get`, so it is unit-tested without stdio."""
    mid = msg.get("id")
    method = msg.get("method")

    def ok(result):
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def err(code, message):
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}

    if method == "initialize":
        return ok({"protocolVersion": PROTOCOL_VERSION,
                   "capabilities": {"tools": {}},
                   "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}})
    if method in ("notifications/initialized", "initialized"):
        return None  # notification, no response
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": _tools_list()})
    if method == "tools/call":
        params = msg.get("params") or {}
        name, args = params.get("name"), params.get("arguments") or {}
        try:
            result = call_tool(name, args, get=get)
            text = json.dumps(result, indent=2)
            return ok({"content": [{"type": "text", "text": text}], "isError": False})
        except (AuthError, ValueError) as e:
            return ok({"content": [{"type": "text", "text": f"error: {e}"}], "isError": True})
        except Exception as e:  # network/HTTP - surface, don't crash the server
            return ok({"content": [{"type": "text", "text": f"request failed: {e}"}], "isError": True})
    if mid is None:
        return None
    return err(-32601, f"method not found: {method}")


def serve() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = dispatch(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve())
