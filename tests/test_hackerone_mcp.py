"""Tests for scripts/hackerone-mcp.py - the read-only HackerOne MCP server.
Covers the pure request-building, path-filling, tool dispatch, and JSON-RPC
handling. No network: `get` is injected."""
from __future__ import annotations
import base64, importlib.util, json
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("h1mcp", ROOT / "scripts" / "hackerone-mcp.py")
h1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h1)


@pytest.fixture
def creds(monkeypatch):
    monkeypatch.setenv("H1_API_IDENTIFIER", "ident1")
    monkeypatch.setenv("H1_API_TOKEN", "tok1")


def test_build_request_auth_and_query(creds):
    url, headers = h1.build_request("/v1/hackers/hacktivity",
                                    {"page_number": 2, "page_size": 50, "query": "ssrf"})
    assert url.startswith("https://api.hackerone.com/v1/hackers/hacktivity?")
    assert "page%5Bnumber%5D=2" in url and "page%5Bsize%5D=50" in url
    assert "queryString=ssrf" in url
    assert headers["Accept"] == "application/json"
    decoded = base64.b64decode(headers["Authorization"].split()[1]).decode()
    assert decoded == "ident1:tok1"


def test_build_request_requires_creds(monkeypatch):
    monkeypatch.delenv("H1_API_IDENTIFIER", raising=False)
    monkeypatch.delenv("H1_API_TOKEN", raising=False)
    with pytest.raises(h1.AuthError):
        h1.build_request("/v1/hackers/programs", {})


def test_fill_path_required_and_quoted():
    assert h1._fill_path("/v1/hackers/programs/{handle}", {"handle": "acme"}) == "/v1/hackers/programs/acme"
    assert h1._fill_path("/v1/hackers/reports/{id}", {"id": "129329"}).endswith("/129329")
    # special chars quoted
    assert "%2F" in h1._fill_path("/v1/hackers/programs/{handle}", {"handle": "a/b"})
    with pytest.raises(ValueError):
        h1._fill_path("/v1/hackers/programs/{handle}", {})


def test_call_tool_normalizes_data_and_next(monkeypatch):
    def fake_get(path, params):
        assert path == "/v1/hackers/programs"
        return {"data": [{"id": "1", "attributes": {"handle": "acme"}}],
                "links": {"next": "https://api.hackerone.com/v1/hackers/programs?page[number]=2"}}
    out = h1.call_tool("h1_list_programs", {"page_number": 1}, get=fake_get)
    assert out["data"][0]["attributes"]["handle"] == "acme"
    assert "next_page_url" in out


def test_call_tool_unknown():
    with pytest.raises(ValueError):
        h1.call_tool("h1_nope", {}, get=lambda p, q: {})


def test_dispatch_initialize():
    r = h1.dispatch({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert r["result"]["serverInfo"]["name"] == "parvsec-hackerone"
    assert r["result"]["protocolVersion"] == h1.PROTOCOL_VERSION
    assert "tools" in r["result"]["capabilities"]


def test_dispatch_tools_list_has_seven_read_tools():
    r = h1.dispatch({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = r["result"]["tools"]
    names = {t["name"] for t in tools}
    assert names == {"h1_list_programs", "h1_get_program", "h1_get_program_scope",
                     "h1_get_program_weaknesses", "h1_search_hacktivity",
                     "h1_list_my_reports", "h1_get_report"}
    # no write tool leaked into the read MVP
    assert not any("submit" in n or "report_intent" in n for n in names)
    # get_program requires handle
    gp = next(t for t in tools if t["name"] == "h1_get_program")
    assert gp["inputSchema"]["required"] == ["handle"]


def test_dispatch_tools_call_success():
    r = h1.dispatch({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                     "params": {"name": "h1_get_program", "arguments": {"handle": "acme"}}},
                    get=lambda path, params: {"data": {"attributes": {"handle": "acme"}}})
    assert r["result"]["isError"] is False
    payload = json.loads(r["result"]["content"][0]["text"])
    assert payload["data"]["attributes"]["handle"] == "acme"


def test_dispatch_tools_call_auth_error_is_iserror():
    def boom(path, params):
        raise h1.AuthError("no creds")
    r = h1.dispatch({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                     "params": {"name": "h1_list_programs", "arguments": {}}}, get=boom)
    assert r["result"]["isError"] is True
    assert "no creds" in r["result"]["content"][0]["text"]


def test_dispatch_notification_returns_none():
    assert h1.dispatch({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_dispatch_unknown_method_errors():
    r = h1.dispatch({"jsonrpc": "2.0", "id": 5, "method": "does/not/exist"})
    assert r["error"]["code"] == -32601


def test_load_dotenv_populates_from_file(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("H1_API_IDENTIFIER=fromenvfile\nH1_API_TOKEN=tokfile\n# comment\n")
    monkeypatch.setenv("CLAUDE_PLUGIN_ROOT", str(tmp_path))
    monkeypatch.delenv("H1_API_IDENTIFIER", raising=False)
    monkeypatch.delenv("H1_API_TOKEN", raising=False)
    monkeypatch.setattr(h1, "_DOTENV_LOADED", False)
    ident, tok = h1._creds()
    assert (ident, tok) == ("fromenvfile", "tokfile")


def test_env_var_wins_over_dotenv(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("H1_API_IDENTIFIER=fromfile\nH1_API_TOKEN=tokfile\n")
    monkeypatch.setenv("CLAUDE_PLUGIN_ROOT", str(tmp_path))
    monkeypatch.setenv("H1_API_IDENTIFIER", "fromenv")   # explicit env set
    monkeypatch.setenv("H1_API_TOKEN", "tokenv")
    monkeypatch.setattr(h1, "_DOTENV_LOADED", False)
    ident, tok = h1._creds()
    assert (ident, tok) == ("fromenv", "tokenv")          # env wins, .env does not override
