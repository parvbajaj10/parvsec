"""browser-driver gives the CTF/blackbox lanes a real headless browser. The
render/run paths need a live browser+network (validated manually), but the
cookie-domain derivation and jar parsing are pure and are tested here - getting
the cookie domain wrong means an authenticated CTF session silently doesn't apply.
"""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("bdriver", ROOT / "scripts" / "browser-driver.py")
bd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bd)


def test_domain_derivation():
    assert bd._domain("https://ctf.example.com/chal/1") == ".example.com"
    assert bd._domain("http://sub.deep.target.io/") == ".target.io"
    # Port must be stripped from the domain (bug fix: port was leaking into cookie domain)
    assert bd._domain("https://localhost:8080/") == "localhost"
    assert bd._domain("http://challenge.ctfd.io:1337/") == ".ctfd.io"


def test_cookies_header_format(tmp_path):
    jar = tmp_path / "c.txt"
    jar.write_text("session=abc; token=xyz")
    ck = bd._cookies(str(jar), "https://ctf.example.com/")
    names = {c["name"]: c["value"] for c in ck}
    assert names == {"session": "abc", "token": "xyz"}
    assert all(c["domain"] == ".example.com" for c in ck)


def test_cookies_netscape_format(tmp_path):
    jar = tmp_path / "c.txt"
    jar.write_text("# Netscape HTTP Cookie File\n"
                   ".ctf.io\tTRUE\t/\tTRUE\t0\tsession\tsekret\n")
    ck = bd._cookies(str(jar), "https://play.ctf.io/")
    assert ck[0]["name"] == "session" and ck[0]["value"] == "sekret"
    assert ck[0]["domain"] == ".ctf.io"


class _FakeCtx:
    """Minimal stand-in for a Playwright context - just .cookies()."""
    def __init__(self, cookies): self._c = cookies
    def cookies(self): return self._c


def test_dump_cookies_strips_cloudflare(tmp_path):
    out = tmp_path / "jar.txt"
    ctx = _FakeCtx([
        {"name": "token", "value": "T"},
        {"name": "refreshToken", "value": "R"},
        {"name": "csrf-token", "value": "C"},
        {"name": "cf_clearance", "value": "SHOULD_NOT_PERSIST"},
        {"name": "__cf_bm", "value": "bot"},
        {"name": "cf_chl_2", "value": "challenge"},
    ])
    bd._dump_cookies(ctx, str(out))
    written = out.read_text()
    # the real session cookies survive
    assert "token=T" in written and "refreshToken=R" in written and "csrf-token=C" in written
    # every Cloudflare cookie is stripped
    assert "cf_clearance" not in written
    assert "__cf_bm" not in written
    assert "cf_chl_2" not in written


def test_is_cf_cookie_matches_families():
    assert bd._is_cf_cookie("cf_clearance")
    assert bd._is_cf_cookie("__cf_bm")
    assert bd._is_cf_cookie("cf_chl_opt")
    assert not bd._is_cf_cookie("token")
    assert not bd._is_cf_cookie("refreshToken")
