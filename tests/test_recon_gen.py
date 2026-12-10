"""Tests for scripts/recon-gen.py - recon target generators."""
from __future__ import annotations
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("recon", ROOT / "scripts" / "recon-gen.py")
rg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rg)


def test_internal_hosts_would_have_solved_chimera():
    # the exact URL the paid hint revealed, that our brute force missed
    urls = rg.internal_hosts("Project Chimera")
    assert "http://chimera-core.internal/" in urls
    # theme token + role + tld all covered
    assert "http://chimera.internal/" in urls
    assert "http://core.internal/" in urls


def test_internal_hosts_includes_metadata_and_dedups():
    urls = rg.internal_hosts("acme")
    assert "http://169.254.169.254/latest/meta-data/" in urls
    assert "http://metadata.google.internal/computeMetadata/v1/" in urls
    assert len(urls) == len(set(urls))          # deduped


def test_internal_hosts_custom_roles_tlds_schemes():
    urls = rg.internal_hosts("x", roles=["vault"], tlds=["local"], schemes=["http", "gopher"])
    assert "http://x-vault.local/" in urls
    assert any(u.startswith("gopher://x-vault.local") for u in urls)


def test_js_endpoints_mines_routes_hosts_services():
    js = '''
    const API = "/api/v1/fetch"; fetch("/internal/admin");
    const svc = "chimera-core"; const u = "http://vault-service.internal/x";
    connect("https://api.example.com:8443/graphql"); host="db.svc";
    '''
    found = rg.js_endpoints(js)
    assert "/api/v1/fetch" in found
    assert "/internal/admin" in found
    assert "chimera-core" in found
    assert "http://vault-service.internal/x" in found
    assert "https://api.example.com:8443/graphql" in found
    assert "vault-service.internal" in found or "db.svc" in found


def test_source_paths_lang_specific():
    py = rg.source_paths("py")
    assert "app.py" in py and ".git/config" in py and ".env" in py
    js = rg.source_paths("js")
    assert "server.js" in js and "static/js/app.js" in js
    anyp = rg.source_paths("any")
    assert "app.py" in anyp and "server.js" in anyp


def test_web_paths_and_params():
    wp = rg.web_paths()
    assert ".git/config" in wp and "api/v2" in wp and "swagger.json" in wp
    assert len(wp) == len(set(wp))
    pn = rg.param_names()
    assert "redirect" in pn and "cmd" in pn and "url" in pn


def test_api_versions_permutes():
    v = rg.api_versions("/api")
    assert "/api/v2" in v and "/v1/api" in v and "/api/beta" in v
    assert len(v) == len(set(v))


def test_cli_internal_hosts(tmp_path):
    import subprocess, sys
    out = subprocess.run([sys.executable, str(ROOT / "scripts" / "recon-gen.py"),
                          "internal-hosts", "--theme", "Project Chimera"],
                         capture_output=True, text=True)
    assert out.returncode == 0
    assert "http://chimera-core.internal/" in out.stdout.splitlines()
