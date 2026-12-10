"""ctf-session keeps a CTF login alive across the three real auth models:
JWT-Bearer (codelivly/rCTF, exp + proactive refresh), opaque rotating-refresh
sessions, and plain session-cookie platforms (CTFd, no JWT, no refresh). The
network paths need a live platform, but the load-bearing safety logic is pure and
tested here: JWT exp decoding, tolerant jar parsing, atomic jar writes, auth-model
resolution, the "still-valid token is returned without a refresh" path, and (most
important) that a refresh returning empty cookies or any failure is NEVER persisted
- the exact bug that wiped the jar and killed a live run.
"""
import base64
import importlib.util
import json
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse as _urlparse

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "ctf-session.py"
spec = importlib.util.spec_from_file_location("ctfsession", SCRIPT)
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)


# ---- helpers -------------------------------------------------------------
def _jwt(exp):
    payload = base64.urlsafe_b64encode(json.dumps({"exp": exp}).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJIUzI1NiJ9.{payload}.sig"


def _jwt_no_exp():
    payload = base64.urlsafe_b64encode(json.dumps({"sub": "u"}).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJIUzI1NiJ9.{payload}.sig"


def _token_args(jar, **kw):
    """A Namespace matching the `token` subparser defaults, so cmd_token can be
    driven directly (no subprocess/network)."""
    d = dict(jar=str(jar), refresh_url="", auth_model="auto", token_cookie="token",
             csrf_cookie="csrf-token", min_ttl=120, origin="")
    d.update(kw)
    return type("A", (), d)()


def _check_args(jar, auth_url, token_cookie="token"):
    return type("A", (), dict(jar=str(jar), auth_url=auth_url, token_cookie=token_cookie))()


def _resp(cookie_dict=None, status=200, text="", headers=None):
    """Build a fake `requests` response with a .cookies.get_dict(), status, text, headers."""
    class Cookies:
        @staticmethod
        def get_dict():
            return cookie_dict if cookie_dict is not None else {}
    hdrs = headers if headers is not None else {}
    return type("Resp", (), {"status_code": status, "cookies": Cookies, "text": text,
                             "headers": hdrs})


def _fake_requests(post=None, get=None):
    ns = {}
    if post is not None:
        ns["post"] = staticmethod(post)
    if get is not None:
        ns["get"] = staticmethod(get)
    return type("R", (), ns)


# ---- jwt_exp -------------------------------------------------------------
def test_jwt_exp_decodes():
    assert cs.jwt_exp(_jwt(1788411474)) == 1788411474.0
    assert cs.jwt_exp("not-a-jwt") is None


def test_jwt_exp_none_when_no_exp_claim():
    # some platforms omit exp - jwt_exp must report None (caller then refreshes to be safe)
    assert cs.jwt_exp(_jwt_no_exp()) is None
    assert cs.jwt_exp("") is None
    assert cs.jwt_exp("a.b.c") is None  # 3 segments but not decodable -> None, no crash


# ---- read_jar (tolerant) -------------------------------------------------
def test_jar_roundtrip(tmp_path):
    jar = tmp_path / "c.txt"
    cs.write_jar(str(jar), {"token": "abc", "refreshToken": "xyz", "csrf-token": "n"})
    d = cs.read_jar(str(jar))
    assert d == {"token": "abc", "refreshToken": "xyz", "csrf-token": "n"}
    assert oct(jar.stat().st_mode)[-3:] == "600"


def test_read_jar_missing_file_returns_empty(tmp_path):
    assert cs.read_jar(str(tmp_path / "does-not-exist.txt")) == {}


def test_read_jar_empty_file_returns_empty(tmp_path):
    jar = tmp_path / "empty.txt"
    jar.write_text("")
    assert cs.read_jar(str(jar)) == {}


def test_read_jar_tolerates_garbage_and_newlines(tmp_path):
    jar = tmp_path / "garbage.txt"
    # blank lines, a line with no '=', newline separators instead of "; "
    jar.write_text("token=abc\n\ngarbage-no-equals\nrefreshToken=xyz;  csrf-token=n ")
    d = cs.read_jar(str(jar))
    assert d == {"token": "abc", "refreshToken": "xyz", "csrf-token": "n"}


# ---- write_jar (atomic-ish) ----------------------------------------------
def test_write_jar_atomic_leaves_no_tmp_and_replaces(tmp_path):
    jar = tmp_path / "c.txt"
    cs.write_jar(str(jar), {"token": "first"})
    cs.write_jar(str(jar), {"token": "second", "refreshToken": "r"})
    assert cs.read_jar(str(jar)) == {"token": "second", "refreshToken": "r"}
    # no leftover temp files beside the jar
    assert [p.name for p in tmp_path.iterdir()] == ["c.txt"]
    assert oct(jar.stat().st_mode)[-3:] == "600"


# ---- auth-model resolution ----------------------------------------------
def test_resolve_auth_model():
    valid = _jwt(int(time.time()) + 3600)
    assert cs.resolve_auth_model("auto", valid, "http://x/refresh") == "jwt-bearer"
    assert cs.resolve_auth_model("auto", valid, "") == "jwt-bearer"          # JWT => reason about exp
    assert cs.resolve_auth_model("auto", "plain-session", "") == "session-cookie"
    assert cs.resolve_auth_model("auto", "plain-session", "http://x/r") == "jwt-bearer"  # opaque+refresh
    # explicit override always wins
    assert cs.resolve_auth_model("session-cookie", valid, "http://x/r") == "session-cookie"
    assert cs.resolve_auth_model("jwt-bearer", "plain", "") == "jwt-bearer"


# ---- token: valid path (no refresh) --------------------------------------
def test_token_returns_valid_without_refresh(tmp_path):
    """A token comfortably in-date is printed as-is; no refresh URL is contacted."""
    jar = tmp_path / "c.txt"
    jar.write_text(f"token={_jwt(int(time.time()) + 3600)}; refreshToken=r; csrf-token=n")
    out = subprocess.run(
        [sys.executable, str(SCRIPT), "token", "--jar", str(jar),
         "--refresh-url", "http://127.0.0.1:1/never-contacted"],
        capture_output=True, text=True, timeout=20)
    assert out.returncode == 0
    assert out.stdout.strip().startswith("eyJ")  # printed the valid token, didn't refresh


def test_token_custom_cookie_name(tmp_path, capsys):
    jar = tmp_path / "c.txt"
    jar.write_text(f"accessToken={_jwt(int(time.time()) + 3600)}; csrf-token=n")
    rc = cs.cmd_token(_token_args(jar, token_cookie="accessToken"))
    assert rc == 0
    assert capsys.readouterr().out.strip().startswith("eyJ")


# ---- token: clock-skew / boundary ---------------------------------------
def test_token_exp_far_future_never_refreshes(tmp_path, capsys, monkeypatch):
    jar = tmp_path / "c.txt"
    jar.write_text(f"token={_jwt(int(time.time()) + 3600)}")
    monkeypatch.setattr(cs, "do_refresh", lambda *a, **k: pytest.fail("must not refresh"))
    rc = cs.cmd_token(_token_args(jar, refresh_url="http://x/r"))
    assert rc == 0 and capsys.readouterr().out.strip().startswith("eyJ")


def test_token_exp_just_passed_triggers_refresh(tmp_path, capsys, monkeypatch):
    jar = tmp_path / "c.txt"
    jar.write_text(f"token={_jwt(int(time.time()) - 5)}; refreshToken=r")
    called = {}

    def fake_refresh(url, jard, csrf, origin):
        called["yes"] = True
        return True, {**jard, "token": _jwt(int(time.time()) + 3600)}, "ok"

    monkeypatch.setattr(cs, "do_refresh", fake_refresh)
    rc = cs.cmd_token(_token_args(jar, refresh_url="http://x/r"))
    assert rc == 0 and called.get("yes") and capsys.readouterr().out.strip().startswith("eyJ")


def test_token_min_ttl_zero_returns_barely_valid(tmp_path, capsys, monkeypatch):
    # exp 5s in the future with --min-ttl 0 => (exp-now)>0 => returned as-is, no refresh
    jar = tmp_path / "c.txt"
    jar.write_text(f"token={_jwt(int(time.time()) + 5)}")
    monkeypatch.setattr(cs, "do_refresh", lambda *a, **k: pytest.fail("must not refresh"))
    rc = cs.cmd_token(_token_args(jar, min_ttl=0, refresh_url="http://x/r"))
    assert rc == 0 and capsys.readouterr().out.strip().startswith("eyJ")


# ---- token: no exp claim => refresh to be safe ---------------------------
def test_token_no_exp_claim_refreshes(tmp_path, capsys, monkeypatch):
    jar = tmp_path / "c.txt"
    jar.write_text(f"token={_jwt_no_exp()}; refreshToken=r")
    called = {}

    def fake_refresh(url, jard, csrf, origin):
        called["yes"] = True
        return True, {**jard, "token": "refreshed"}, "ok"

    monkeypatch.setattr(cs, "do_refresh", fake_refresh)
    rc = cs.cmd_token(_token_args(jar, refresh_url="http://x/r"))
    assert rc == 0 and called.get("yes")
    assert capsys.readouterr().out.strip() == "refreshed"


# ---- token: refresh-lock (browser owns rotation) -------------------------
def test_token_refresh_lock_held_rides_valid_token(tmp_path, capsys, monkeypatch):
    # lock present + token within min_ttl window but positive TTL => ride it, NO refresh
    jar = tmp_path / "c.txt"
    jar.write_text(f"token={_jwt(int(time.time()) + 60)}; refreshToken=r")
    lock = tmp_path / "browser.lock"; lock.write_text("123")
    monkeypatch.setattr(cs, "do_refresh", lambda *a, **k: pytest.fail("locked: must not refresh"))
    rc = cs.cmd_token(_token_args(jar, refresh_url="http://x/r", min_ttl=120,
                                  refresh_lock=str(lock)))
    assert rc == 0 and capsys.readouterr().out.strip().startswith("eyJ")


def test_token_refresh_lock_held_expired_token_exit2(tmp_path, capsys, monkeypatch):
    # lock present + token already expired => refuse to refresh, exit 2 (wait for release)
    jar = tmp_path / "c.txt"
    jar.write_text(f"token={_jwt(int(time.time()) - 5)}; refreshToken=r")
    lock = tmp_path / "browser.lock"; lock.write_text("123")
    monkeypatch.setattr(cs, "do_refresh", lambda *a, **k: pytest.fail("locked: must not refresh"))
    rc = cs.cmd_token(_token_args(jar, refresh_url="http://x/r", refresh_lock=str(lock)))
    assert rc == 2
    assert "locked by browser" in capsys.readouterr().err


def test_token_refresh_lock_absent_refreshes_normally(tmp_path, capsys, monkeypatch):
    # a --refresh-lock path that does NOT exist must not block the normal refresh
    jar = tmp_path / "c.txt"
    jar.write_text(f"token={_jwt(int(time.time()) - 5)}; refreshToken=r")
    called = {}
    def fake_refresh(url, jard, csrf, origin):
        called["yes"] = True
        return True, {**jard, "token": _jwt(int(time.time()) + 3600)}, "ok"
    monkeypatch.setattr(cs, "do_refresh", fake_refresh)
    rc = cs.cmd_token(_token_args(jar, refresh_url="http://x/r",
                                  refresh_lock=str(tmp_path / "nonexistent.lock")))
    assert rc == 0 and called.get("yes")


# ---- token: session-cookie model (CTFd) ----------------------------------
def test_token_session_cookie_present_is_noop(tmp_path, capsys, monkeypatch):
    """CTFd: no JWT, no refresh. `token` must ONLY confirm the cookie, never refresh."""
    jar = tmp_path / "c.txt"
    jar.write_text("session=abcSESSIONvalue")
    monkeypatch.setattr(cs, "do_refresh", lambda *a, **k: pytest.fail("session-cookie must not refresh"))
    rc = cs.cmd_token(_token_args(jar, auth_model="session-cookie", token_cookie="session"))
    assert rc == 0
    assert capsys.readouterr().out.strip() == "abcSESSIONvalue"


def test_token_session_cookie_missing_is_dead(tmp_path, capsys):
    jar = tmp_path / "c.txt"
    jar.write_text("othercookie=1")
    rc = cs.cmd_token(_token_args(jar, auth_model="session-cookie", token_cookie="session"))
    assert rc == 3
    assert "CTF_SESSION_DEAD" in capsys.readouterr().err


def test_token_auto_detects_session_cookie_no_jwt_no_refresh_url(tmp_path, capsys, monkeypatch):
    """Auto: a non-JWT token cookie with no --refresh-url resolves to session-cookie (no-op)."""
    jar = tmp_path / "c.txt"
    jar.write_text("token=plainopaquevalue")
    monkeypatch.setattr(cs, "do_refresh", lambda *a, **k: pytest.fail("must not refresh"))
    rc = cs.cmd_token(_token_args(jar))  # refresh_url="" by default
    assert rc == 0
    assert capsys.readouterr().out.strip() == "plainopaquevalue"


# ---- token: missing --refresh-url when a refresh is actually needed -------
def test_token_needs_refresh_but_no_refresh_url_is_error(tmp_path, capsys):
    jar = tmp_path / "c.txt"
    jar.write_text(f"token={_jwt(int(time.time()) - 5)}")  # expired JWT
    rc = cs.cmd_token(_token_args(jar, auth_model="jwt-bearer", refresh_url=""))
    assert rc == 2  # operational error, not a "dead session"
    assert "no --refresh-url" in capsys.readouterr().err


# ---- token: refresh outcomes wired to exit codes -------------------------
def test_token_refresh_network_error_is_transient_exit2(tmp_path, capsys, monkeypatch):
    jar = tmp_path / "c.txt"
    jar.write_text(f"token={_jwt(int(time.time()) - 5)}; refreshToken=r")
    monkeypatch.setattr(cs, "do_refresh", lambda *a, **k: (False, {"token": "x"}, "network"))
    rc = cs.cmd_token(_token_args(jar, refresh_url="http://x/r"))
    assert rc == 2  # transient - retry, do not declare the session dead
    assert "CTF_SESSION_DEAD" not in capsys.readouterr().err


def test_token_refresh_http_reject_is_dead_exit3_and_jar_untouched(tmp_path, capsys, monkeypatch):
    jar = tmp_path / "c.txt"
    before = f"token={_jwt(int(time.time()) - 5)}; refreshToken=GOOD"
    jar.write_text(before)
    monkeypatch.setattr(cs, "do_refresh",
                        lambda url, jard, csrf, origin: (False, jard, "http"))
    rc = cs.cmd_token(_token_args(jar, refresh_url="http://x/r"))
    assert rc == 3
    assert "CTF_SESSION_DEAD" in capsys.readouterr().err
    assert jar.read_text() == before  # failed refresh NEVER rewrites the jar


def test_token_persists_rotated_jar_on_success(tmp_path, capsys, monkeypatch):
    jar = tmp_path / "c.txt"
    jar.write_text(f"token={_jwt(int(time.time()) - 5)}; refreshToken=OLD; csrf-token=keep")

    def fake_refresh(url, jard, csrf, origin):
        return True, {**jard, "token": "NEWTOK", "refreshToken": "NEWREF"}, "ok"

    monkeypatch.setattr(cs, "do_refresh", fake_refresh)
    rc = cs.cmd_token(_token_args(jar, refresh_url="http://x/r"))
    assert rc == 0 and capsys.readouterr().out.strip() == "NEWTOK"
    saved = cs.read_jar(str(jar))
    assert saved["token"] == "NEWTOK" and saved["refreshToken"] == "NEWREF"
    assert saved["csrf-token"] == "keep"


# ---- do_refresh: safety + reasons ----------------------------------------
def test_do_refresh_never_persists_empty_cookies(monkeypatch):
    """The exact live-run failure: a refresh that clears cookies must NOT wipe the jar."""
    monkeypatch.setattr(cs, "_requests",
                        lambda: _fake_requests(post=lambda *a, **k: _resp(
                            {"token": "", "refreshToken": ""}, status=200)))
    jar = {"token": "GOOD", "refreshToken": "GOOD", "csrf-token": "n"}
    ok, new, reason = cs.do_refresh("http://x/refresh", jar, "csrf-token", "")
    assert ok is False and reason == "empty_cookies"
    assert new == jar  # jar untouched - not wiped to empty


def test_do_refresh_merges_a_good_rotation(monkeypatch):
    monkeypatch.setattr(cs, "_requests",
                        lambda: _fake_requests(post=lambda *a, **k: _resp(
                            {"token": "NEW", "refreshToken": "NEW2"}, status=200)))
    jar = {"token": "OLD", "refreshToken": "OLD2", "csrf-token": "keepme"}
    ok, new, reason = cs.do_refresh("http://x/refresh", jar, "csrf-token", "")
    assert ok is True and reason == "ok"
    assert new["token"] == "NEW" and new["refreshToken"] == "NEW2"
    assert new["csrf-token"] == "keepme"  # non-rotated cookies preserved


def test_do_refresh_2xx_no_setcookie_keeps_jar(monkeypatch):
    """A 2xx refresh that sets no cookies means 'still valid, nothing to rotate'."""
    monkeypatch.setattr(cs, "_requests",
                        lambda: _fake_requests(post=lambda *a, **k: _resp({}, status=200)))
    jar = {"token": "SAME", "refreshToken": "R"}
    ok, new, reason = cs.do_refresh("http://x/refresh", jar, "", "")
    assert ok is True and reason == "ok" and new is jar


def test_do_refresh_5xx_is_dead(monkeypatch):
    monkeypatch.setattr(cs, "_requests",
                        lambda: _fake_requests(post=lambda *a, **k: _resp({}, status=503)))
    jar = {"token": "GOOD", "refreshToken": "GOOD"}
    ok, new, reason = cs.do_refresh("http://x/refresh", jar, "", "")
    assert ok is False and reason == "http" and new == jar


def test_do_refresh_network_error_is_transient(monkeypatch):
    def boom(*a, **k):
        raise ConnectionError("timed out")
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(post=boom))
    jar = {"token": "GOOD"}
    ok, new, reason = cs.do_refresh("http://x/refresh", jar, "", "")
    assert ok is False and reason == "network" and new is jar


def test_do_refresh_uses_latest_rotating_refresh_token(tmp_path, capsys, monkeypatch):
    """Rotating-refresh platform: each refresh rotates BOTH cookies; the next refresh
    must present the LATEST refresh token, not the original."""
    seen = []

    def post(url, cookies=None, headers=None, timeout=None):
        seen.append(cookies.get("refreshToken"))
        n = len(seen)
        return _resp({"token": f"opaque{n}", "refreshToken": f"R{n + 1}"}, status=200)

    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(post=post))
    jar = tmp_path / "c.txt"
    jar.write_text("token=opaque0; refreshToken=R1; csrf-token=n")  # opaque => no exp => refresh
    args = _token_args(jar, refresh_url="http://x/r")
    assert cs.cmd_token(args) == 0
    capsys.readouterr()
    assert cs.cmd_token(args) == 0
    assert seen == ["R1", "R2"]  # second refresh presented the rotated token, not R1
    assert cs.read_jar(str(jar))["refreshToken"] == "R3"


# ---- check: health primitive, robust to non-JSON bodies ------------------
def test_check_authed_ok(tmp_path, capsys, monkeypatch):
    jar = tmp_path / "c.txt"
    jar.write_text(f"token={_jwt(int(time.time()) + 600)}")
    monkeypatch.setattr(cs, "_requests",
                        lambda: _fake_requests(get=lambda *a, **k: _resp(status=200, text='{"id":1}')))
    rc = cs.cmd_check(_check_args(jar, "http://x/me"))
    body = json.loads(capsys.readouterr().out)
    assert rc == 0 and body["authed"] is True and body["token_ttl_seconds"] > 0


def test_check_html_error_body_does_not_crash(tmp_path, capsys, monkeypatch):
    jar = tmp_path / "c.txt"
    jar.write_text("session=x")
    html = "<html><body>502 Bad Gateway</body></html>"
    monkeypatch.setattr(cs, "_requests",
                        lambda: _fake_requests(get=lambda *a, **k: _resp(status=502, text=html)))
    rc = cs.cmd_check(_check_args(jar, "http://x/me"))
    body = json.loads(capsys.readouterr().out)  # must still emit valid JSON
    assert rc == 3 and body["authed"] is False
    assert body["token_ttl_seconds"] is None  # no JWT -> None, not a crash
    assert "502" in body["body_head"]


def test_check_network_error_exit2(tmp_path, capsys, monkeypatch):
    jar = tmp_path / "c.txt"
    jar.write_text("session=x")

    def boom(*a, **k):
        raise ConnectionError("refused")
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=boom))
    rc = cs.cmd_check(_check_args(jar, "http://x/me"))
    assert rc == 2
    assert "auth check failed" in capsys.readouterr().err


# ---- discover: platform fingerprinting + --json output -------------------
def _discover_args(base, jar="", use_json=False):
    return type("A", (), dict(base=base, jar=jar, json=use_json))()


def test_discover_rctf_fingerprint(capsys, monkeypatch):
    """Discover identifies rCTF when /api/v1/challs returns JSON."""
    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        if "/api/v1/challs" in url:
            return _resp(status=200, headers={"content-type": "application/json"})
        return _resp(status=404, headers={"content-type": "text/html"})
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    rc = cs.cmd_discover(_discover_args("https://nnsc.tf"))
    assert rc == 0
    out = capsys.readouterr().out
    assert "rCTF" in out


def test_discover_ctfd_fingerprint(capsys, monkeypatch):
    """Discover identifies CTFd when /api/v1/challenges returns JSON."""
    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        if "/api/v1/challenges" in url:
            return _resp(status=200, headers={"content-type": "application/json"})
        return _resp(status=404, headers={"content-type": "text/html"})
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    rc = cs.cmd_discover(_discover_args("https://ctf.example.com"))
    assert rc == 0
    out = capsys.readouterr().out
    assert "CTFd" in out


def test_discover_ctfd_private_302(capsys, monkeypatch):
    """Private CTFd instances 302-redirect /api/v1/challenges to /login."""
    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        if "/api/v1/challenges" in url:
            return _resp(status=302, headers={"content-type": "text/html",
                                              "location": "/login?next=%2Fapi%2Fv1%2Fchallenges"})
        return _resp(status=404, headers={"content-type": "text/html"})
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    rc = cs.cmd_discover(_discover_args("https://ctf.private.com"))
    assert rc == 0
    out = capsys.readouterr().out
    assert "CTFd" in out and "private instance" in out


def test_discover_json_output(capsys, monkeypatch):
    """--json flag emits clean JSON to stdout, human text to stderr."""
    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        if "/api/v1/challs" in url:
            return _resp(status=200, headers={"content-type": "application/json"})
        return _resp(status=404, headers={"content-type": "text/html"})
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    rc = cs.cmd_discover(_discover_args("https://nnsc.tf", use_json=True))
    assert rc == 0
    captured = capsys.readouterr()
    # stdout must be valid JSON
    data = json.loads(captured.out)
    assert data["platform"] == "rCTF"
    assert data["known_adapter"] is True
    assert "api_contract" in data
    # human text went to stderr, not stdout
    assert "fingerprint" in captured.err


def test_discover_custom_json_output(capsys, monkeypatch):
    """Custom platform --json output includes active endpoints."""
    call_count = {"n": 0}
    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        call_count["n"] += 1
        # Known platform probes all return 404 (not a stock platform)
        for known_probe in ["/api/v1/challenges", "/api/v1/challs", "/challenge"]:
            if url.endswith(known_probe) and call_count["n"] <= 3:
                return _resp(status=404, headers={"content-type": "text/html"})
        # Custom probes: some endpoints are alive
        if "/auth/login" in url or "/challenge/submit" in url:
            return _resp(status=200, headers={"content-type": "application/json"})
        return _resp(status=404, headers={"content-type": "text/html"})
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    rc = cs.cmd_discover(_discover_args("https://api.custom-ctf.com", use_json=True))
    assert rc == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["platform"] == "custom"
    assert data["known_adapter"] is False
    assert len(data.get("custom_endpoints", [])) > 0


# ---- cookie hygiene -------------------------------------------------------
def test_filter_cookies_strips_bot_detection():
    """filter_cookies removes cf_clearance and other bot-detection cookies."""
    jar = {
        "session": "abc123",
        "cf_clearance": "WVfCuZrez9Rs7oT...",
        "__cf_bm": "abcdef",
        "_cfuvid": "xyz",
        "datadome": "dd123",
        "CSRF-Token": "nonce123",
    }
    clean = cs.filter_cookies(jar)
    assert "session" in clean
    assert "CSRF-Token" in clean
    assert "cf_clearance" not in clean
    assert "__cf_bm" not in clean
    assert "_cfuvid" not in clean
    assert "datadome" not in clean
    assert len(clean) == 2


def test_write_jar_strips_cf_clearance(tmp_path):
    """write_jar silently strips bot-detection cookies before persisting."""
    jar_path = tmp_path / "cookies.txt"
    cs.write_jar(str(jar_path), {
        "session": "s123",
        "cf_clearance": "DANGER",
        "__cf_bm": "ALSO_DANGER",
        "token": "safe",
    })
    saved = cs.read_jar(str(jar_path))
    assert saved == {"session": "s123", "token": "safe"}
    assert "cf_clearance" not in saved
    assert "__cf_bm" not in saved


def test_filter_cookies_preserves_all_auth_cookies():
    """Auth-relevant cookies are all preserved."""
    jar = {
        "session": "abc",
        "token": "jwt...",
        "refreshToken": "ref...",
        "csrf-token": "nonce",
        "accessToken": "at...",
        "PHPSESSID": "php123",
    }
    clean = cs.filter_cookies(jar)
    assert clean == jar  # all should survive


# ---- ingest ---------------------------------------------------------------
def test_ingest_strips_and_writes_clean_jar(tmp_path, capsys):
    """ingest parses raw cookies, strips bot-detection, writes clean jar."""
    jar_path = tmp_path / "cookies.txt"
    raw = ("session=bcbd27ba-732a-4ce9-9306-b0c6502f19d8; "
           "cf_clearance=WVfCuZrez9Rs7oT; "
           "__cf_bm=abc123; "
           "CSRF-Token=db8a7105dfd7")
    args = type("A", (), dict(
        jar=str(jar_path), cookies=raw, base="", upgrade_token=False))()
    rc = cs.cmd_ingest(args)
    assert rc == 0
    saved = cs.read_jar(str(jar_path))
    assert "session" in saved
    assert "CSRF-Token" in saved
    assert "cf_clearance" not in saved
    assert "__cf_bm" not in saved
    err = capsys.readouterr().err
    assert "stripped" in err and "cf_clearance" in err


def test_ingest_empty_cookies_returns_error(capsys):
    """ingest with no cookies should fail gracefully."""
    args = type("A", (), dict(jar="/dev/null", cookies="", base="", upgrade_token=False))()
    # Monkeypatch stdin to be a tty (so it doesn't try to read)
    import io
    old_stdin = sys.stdin
    sys.stdin = io.StringIO("")
    try:
        rc = cs.cmd_ingest(args)
    finally:
        sys.stdin = old_stdin
    # Empty stdin with isatty() = False reads empty string
    assert rc == 1


def test_ingest_outputs_session_cookie_to_stdout(tmp_path, capsys):
    """ingest prints the session cookie value to stdout for capture."""
    jar_path = tmp_path / "cookies.txt"
    raw = "session=my-session-value; other=x"
    args = type("A", (), dict(
        jar=str(jar_path), cookies=raw, base="", upgrade_token=False))()
    rc = cs.cmd_ingest(args)
    assert rc == 0
    assert capsys.readouterr().out.strip() == "my-session-value"


# ---- filter_cookies with keep_cf_clearance --------------------------------
def test_filter_cookies_keep_cf_clearance():
    """keep_cf_clearance=True preserves cf_clearance for one-time upgrade use."""
    jar = {
        "session": "abc",
        "cf_clearance": "valid_cf",
        "__cf_bm": "should_strip",
    }
    # Without keep: strips cf_clearance
    clean_strict = cs.filter_cookies(jar)
    assert "cf_clearance" not in clean_strict
    assert "__cf_bm" not in clean_strict
    # With keep: preserves cf_clearance only, still strips __cf_bm
    clean_keep = cs.filter_cookies(jar, keep_cf_clearance=True)
    assert clean_keep["cf_clearance"] == "valid_cf"
    assert "__cf_bm" not in clean_keep
    assert clean_keep["session"] == "abc"


# ---- discover: Cloudflare WAF detection ---------------------------------
def test_discover_cloudflare_detection_ctfd(capsys, monkeypatch):
    """Discover detects Cloudflare WAF challenge, infers CTFd from URL with 'ctfd'."""
    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        # All probes return CF challenge
        return _resp(status=403,
                     text='<!DOCTYPE html><html><title>Just a moment...</title></html>',
                     headers={"content-type": "text/html",
                              "cf-mitigated": "challenge",
                              "server": "cloudflare"})
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    # URL with "ctfd" triggers CTFd inference
    rc = cs.cmd_discover(_discover_args("https://ctfd.catreloaded.org", use_json=True))
    assert rc == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["cloudflare_waf"] is True
    # Should infer CTFd from URL pattern (contains "ctfd")
    assert data["platform"] == "CTFd"
    # stderr should have guidance
    assert "Cloudflare" in captured.err
    assert "ingest" in captured.err or "browser" in captured.err


def test_discover_cloudflare_detection_no_ctfd_inference(capsys, monkeypatch):
    """CF-blocked URL without 'ctfd' should NOT infer CTFd (server:cloudflare alone
    is not enough -- many non-CTFd platforms sit behind CF)."""
    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        return _resp(status=403,
                     text='<!DOCTYPE html><html><title>Just a moment...</title></html>',
                     headers={"content-type": "text/html",
                              "cf-mitigated": "challenge",
                              "server": "cloudflare"})
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    # URL with "ctf." but NOT "ctfd" -- should NOT infer CTFd
    rc = cs.cmd_discover(_discover_args("https://ctf.catreloaded.org", use_json=True))
    assert rc == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["cloudflare_waf"] is True
    assert data["platform"] == "custom"  # NOT "CTFd"


def test_discover_cf_blocked_frontend_api_subdomain_fallback(capsys, monkeypatch):
    """When CF blocks the frontend, discover should still try api.{host}.
    If the api subdomain is NOT behind CF, it should fingerprint successfully
    and clear the cf_blocked flag."""
    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        parsed = _urlparse(url)
        host = parsed.hostname or ""
        # Frontend host (ctf.example.com): CF blocks everything
        if not host.startswith("api."):
            return _resp(status=403,
                         text='<!DOCTYPE html><html><title>Just a moment...</title></html>',
                         headers={"content-type": "text/html",
                                  "cf-mitigated": "challenge",
                                  "server": "cloudflare"})
        # API subdomain (api.ctf.example.com): NOT behind CF, responds normally
        if host.startswith("api.") and url.endswith("/challenge"):
            return _resp(status=401,
                         headers={"content-type": "application/json"},
                         text='{"error":"unauthorized"}')
        if host.startswith("api.") and "/login" in url:
            return _resp(status=200, text='<html>login</html>')
        return _resp(status=404, headers={"content-type": "text/html"})

    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    rc = cs.cmd_discover(_discover_args("https://ctf.example.com", use_json=True))
    assert rc == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    # Should have found TFCC via api subdomain despite CF blocking frontend
    assert data["platform"] == "TFCC"
    assert "api." in data["base_url"]
    # Should preserve the frontend URL
    assert data["frontend_url"] == "https://ctf.example.com"
    # CF flag should be cleared since api subdomain works
    assert data["cloudflare_waf"] is False
    # stderr should mention bypassing CF
    assert "bypasses Cloudflare" in captured.err


# ---- discover: CTFd enrichment in --json mode ----------------------------
def test_discover_ctfd_json_enrichment(capsys, monkeypatch):
    """CTFd --json output includes ctf_name, user_mode, csrf_nonce from root page."""
    ctfd_html = """<html>
    <title>CatReloaded CTF 2026</title>
    <script>
    window.init = {
        "csrfNonce": "db8a7105dfd71453b2c962b46a988f7cdf935c281aa3e6743f9ab484777e9fb5",
        "userMode": "teams",
        "ctfName": "CatReloaded CTF"
    }
    </script></html>"""
    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        if "/api/v1/challenges" in url:
            return _resp(status=200, headers={"content-type": "application/json"})
        if url.endswith("/"):
            return _resp(status=200, text=ctfd_html, headers={"content-type": "text/html"})
        return _resp(status=404, headers={"content-type": "text/html"})
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    rc = cs.cmd_discover(_discover_args("https://ctf.catreloaded.org", use_json=True))
    assert rc == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["platform"] == "CTFd"
    assert data["ctf_name"] == "CatReloaded CTF 2026"
    assert data["user_mode"] == "teams"
    assert data["csrf_nonce"] == "db8a7105dfd71453b2c962b46a988f7cdf935c281aa3e6743f9ab484777e9fb5"


# ---- discover: TFCC fingerprint -----------------------------------------
def test_discover_tfcc_fingerprint(capsys, monkeypatch):
    """Discover identifies TFCC when /challenge returns JSON."""
    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        if url.endswith("/challenge"):
            return _resp(status=200, headers={"content-type": "application/json"})
        return _resp(status=404, headers={"content-type": "text/html"})
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    rc = cs.cmd_discover(_discover_args("https://api.ctf.thefewchosen.com"))
    assert rc == 0
    out = capsys.readouterr().out
    assert "TFCC" in out


# ---- classify_api_error ---------------------------------------------------
class TestClassifyApiError:
    """Unit tests for the response classifier used by the orchestrator on every
    API call to decide the correct recovery action."""

    def test_2xx_is_ok(self):
        assert cs.classify_api_error(200, {}, '{"success":true}') == "ok"
        assert cs.classify_api_error(201, {}, "") == "ok"
        assert cs.classify_api_error(204, {}, "") == "ok"

    def test_cloudflare_cf_mitigated_header(self):
        """Cloudflare intercept via Cf-Mitigated: challenge header."""
        assert cs.classify_api_error(403, {"cf-mitigated": "challenge"}, "") == "cloudflare_waf"
        # Case variant (some CDNs capitalize differently)
        assert cs.classify_api_error(403, {"Cf-Mitigated": "challenge"}, "") == "cloudflare_waf"

    def test_cloudflare_just_a_moment_body(self):
        """Cloudflare challenge page detected from body content."""
        body = '<!DOCTYPE html><html><title>Just a moment...</title></html>'
        headers = {"server": "cloudflare"}
        assert cs.classify_api_error(403, headers, body) == "cloudflare_waf"

    def test_cloudflare_just_a_moment_needs_server_header(self):
        """'Just a moment' without server:cloudflare is NOT classified as CF WAF
        (could be a legitimate page with that text)."""
        body = '<!DOCTYPE html><html><title>Just a moment...</title></html>'
        assert cs.classify_api_error(403, {}, body) != "cloudflare_waf"

    def test_not_started_signals(self):
        """Various pre-event messages return not_started on both 401 and 403."""
        for msg in ["The CTF has not started yet",
                     "Competition has not started",
                     "Event has not started",
                     "CTF hasn't started yet",
                     "not yet started"]:
            assert cs.classify_api_error(403, {}, msg) == "not_started", f"Failed on 403: {msg}"
            assert cs.classify_api_error(401, {}, msg) == "not_started", f"Failed on 401: {msg}"

    def test_rctf_badnotstarted_401(self):
        """rCTF returns 401 with kind:badNotStarted -- must be not_started, NOT auth_expired.
        This is the exact scenario from the NNS CTF validation run."""
        body = '{"kind":"badNotStarted","message":"The CTF has not started yet."}'
        assert cs.classify_api_error(401, {}, body) == "not_started"

    def test_rctf_badnotended_401(self):
        """rCTF returns 401 with kind:badNotEnded for post-event."""
        body = '{"kind":"badNotEnded","message":"The CTF has ended."}'
        assert cs.classify_api_error(401, {}, body) == "event_ended"

    def test_401_without_event_signal_is_still_auth_expired(self):
        """A plain 401 without event-state signals remains auth_expired."""
        assert cs.classify_api_error(401, {}, "") == "auth_expired"
        assert cs.classify_api_error(401, {}, '{"error":"invalid token"}') == "auth_expired"

    def test_event_ended_signals(self):
        """Post-event messages return event_ended on both 401 and 403."""
        for msg in ["The CTF has ended",
                     "Event ended at 2026-09-06",
                     "Competition ended",
                     "The CTF is over"]:
            assert cs.classify_api_error(403, {}, msg) == "event_ended", f"Failed on 403: {msg}"
            assert cs.classify_api_error(401, {}, msg) == "event_ended", f"Failed on 401: {msg}"

    def test_rate_limited_429(self):
        assert cs.classify_api_error(429, {}, "") == "rate_limited"

    def test_rate_limited_ctfd_body(self):
        """CTFd returns 403 with 'ratelimited' status in the body."""
        assert cs.classify_api_error(403, {}, '{"data":{"status":"ratelimited"}}') == "rate_limited"

    def test_auth_expired_401(self):
        assert cs.classify_api_error(401, {}, "") == "auth_expired"

    def test_auth_expired_403_signals(self):
        """403 with auth-specific messages is auth_expired, not a generic 403."""
        for msg in ["authentication_required",
                     "Token expired",
                     "Session expired",
                     "Not authenticated",
                     "Login required"]:
            assert cs.classify_api_error(403, {}, msg) == "auth_expired", f"Failed on: {msg}"

    def test_not_found_404(self):
        assert cs.classify_api_error(404, {}, "Not Found") == "not_found"

    def test_server_error_5xx(self):
        assert cs.classify_api_error(500, {}, "Internal Server Error") == "server_error"
        assert cs.classify_api_error(502, {}, "Bad Gateway") == "server_error"
        assert cs.classify_api_error(503, {}, "Service Unavailable") == "server_error"

    def test_unknown_fallback(self):
        """Unclassifiable errors return 'unknown' rather than crashing."""
        assert cs.classify_api_error(418, {}, "I'm a teapot") == "unknown"
        assert cs.classify_api_error(403, {}, "Access denied by policy XYZ") == "unknown"

    def test_cloudflare_takes_priority_over_not_started(self):
        """CF WAF is detected BEFORE content-based signals (CF blocks the origin)."""
        body = "CTF has not started"
        headers = {"cf-mitigated": "challenge"}
        assert cs.classify_api_error(403, headers, body) == "cloudflare_waf"

    def test_rate_limited_takes_priority_over_auth_403(self):
        """CTFd 403 with 'ratelimited' is rate_limited, not auth_expired."""
        body = '{"data":{"status":"ratelimited"}}'
        assert cs.classify_api_error(403, {}, body) == "rate_limited"


# ---- cmd_check with error_class in JSON output ----------------------------
def test_check_outputs_error_class_cloudflare(tmp_path, capsys, monkeypatch):
    """cmd_check includes error_class in JSON output; cloudflare_waf detected."""
    jar = tmp_path / "c.txt"
    jar.write_text("session=x")
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(
        get=lambda *a, **k: _resp(
            status=403,
            text='<!DOCTYPE html><title>Just a moment...</title>',
            headers={"cf-mitigated": "challenge", "server": "cloudflare"})))
    rc = cs.cmd_check(_check_args(jar, "http://x/me", "session"))
    body = json.loads(capsys.readouterr().out)
    assert rc == 3
    assert body["error_class"] == "cloudflare_waf"


def test_check_outputs_error_class_not_started(tmp_path, capsys, monkeypatch):
    """cmd_check classifies CTF-not-started as not_started."""
    jar = tmp_path / "c.txt"
    jar.write_text("session=x")
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(
        get=lambda *a, **k: _resp(
            status=403,
            text='{"message":"The CTF has not started yet"}',
            headers={"content-type": "application/json"})))
    rc = cs.cmd_check(_check_args(jar, "http://x/me", "session"))
    body = json.loads(capsys.readouterr().out)
    assert rc == 3
    assert body["error_class"] == "not_started"


def test_check_outputs_error_class_ok_when_authed(tmp_path, capsys, monkeypatch):
    """Successful auth check has error_class=ok."""
    jar = tmp_path / "c.txt"
    jar.write_text(f"token={_jwt(int(time.time()) + 600)}")
    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(
        get=lambda *a, **k: _resp(status=200, text='{"id":1}')))
    rc = cs.cmd_check(_check_args(jar, "http://x/me"))
    body = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert body["error_class"] == "ok"


# ---- detect_auth_blockers -------------------------------------------------
class TestDetectAuthBlockers:
    """Tests for OAuth/CAPTCHA/SSO detection on login pages."""

    def test_detects_recaptcha(self):
        html = '<div class="g-recaptcha" data-sitekey="abc"></div>'
        req = _fake_requests(get=lambda *a, **k: _resp(status=200, text=html))
        blockers = cs.detect_auth_blockers("https://ctf.example.com", {}, req)
        assert "recaptcha" in blockers

    def test_detects_hcaptcha(self):
        html = '<div class="h-captcha" data-sitekey="abc"></div>'
        req = _fake_requests(get=lambda *a, **k: _resp(status=200, text=html))
        blockers = cs.detect_auth_blockers("https://ctf.example.com", {}, req)
        assert "hcaptcha" in blockers

    def test_detects_cloudflare_turnstile(self):
        html = '<div class="cf-turnstile" data-sitekey="abc"></div>'
        req = _fake_requests(get=lambda *a, **k: _resp(status=200, text=html))
        blockers = cs.detect_auth_blockers("https://ctf.example.com", {}, req)
        assert "cloudflare_turnstile" in blockers

    def test_detects_oauth_discord(self):
        html = '<a href="https://discord.com/api/oauth2/authorize?client_id=123">Login with Discord</a>'
        req = _fake_requests(get=lambda *a, **k: _resp(status=200, text=html))
        blockers = cs.detect_auth_blockers("https://ctf.example.com", {}, req)
        assert "oauth_discord" in blockers

    def test_detects_oauth_github(self):
        html = '<a href="https://github.com/login/oauth/authorize?client_id=abc">Login with GitHub</a>'
        req = _fake_requests(get=lambda *a, **k: _resp(status=200, text=html))
        blockers = cs.detect_auth_blockers("https://ctf.example.com", {}, req)
        assert "oauth_github" in blockers

    def test_no_blockers_on_clean_login(self):
        html = '<form action="/login"><input name="username"><input name="password"><button>Login</button></form>'
        req = _fake_requests(get=lambda *a, **k: _resp(status=200, text=html))
        blockers = cs.detect_auth_blockers("https://ctf.example.com", {}, req)
        assert blockers == []

    def test_no_blockers_on_404(self):
        req = _fake_requests(get=lambda *a, **k: _resp(status=404, text="Not Found"))
        blockers = cs.detect_auth_blockers("https://ctf.example.com", {}, req)
        assert blockers == []

    def test_no_crash_on_network_error(self):
        def boom(*a, **k):
            raise ConnectionError("refused")
        req = _fake_requests(get=boom)
        blockers = cs.detect_auth_blockers("https://ctf.example.com", {}, req)
        assert blockers == []

    def test_multiple_blockers_detected(self):
        html = ('<div class="g-recaptcha"></div>'
                '<a href="https://discord.com/api/oauth2/authorize">Discord</a>')
        req = _fake_requests(get=lambda *a, **k: _resp(status=200, text=html))
        blockers = cs.detect_auth_blockers("https://ctf.example.com", {}, req)
        assert "recaptcha" in blockers
        assert "oauth_discord" in blockers


# ---- discover: SPA catch-all detection ------------------------------------
def test_discover_spa_catchall_filtered(capsys, monkeypatch):
    """SPA catch-all routes (identical body to root page) are filtered out."""
    spa_html = '<html><head><title>CTF App</title></head><body><app-root></app-root>'
    spa_html += '<script src="/main.js"></script></body></html>'

    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        # All known adapter probes miss (not CTFd/rCTF/TFCC)
        for probe in ["/api/v1/challenges", "/api/v1/challs", "/challenge"]:
            if url.endswith(probe):
                return _resp(status=404, headers={"content-type": "text/html"})
        # Root page and all SPA routes serve the same HTML
        return _resp(status=200, text=spa_html, headers={"content-type": "text/html"})

    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    rc = cs.cmd_discover(_discover_args("https://ctf.example.com", use_json=True))
    assert rc == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    # SPA catch-all should filter out all routes that return identical body to root
    assert data["platform"] == "custom"
    assert "custom_endpoints" not in data or len(data.get("custom_endpoints", [])) == 0
    # stderr should mention filtering
    assert "SPA catch-all" in captured.err


def test_discover_spa_catchall_preserves_real_endpoints(capsys, monkeypatch):
    """SPA catch-all filtering keeps endpoints that return different content."""
    spa_html = '<html><app-root></app-root><script src="/main.js"></script></html>'
    api_json = '{"status":"ok","routes":["auth","challenge"]}'

    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        # Known adapter probes miss
        for probe in ["/api/v1/challenges", "/api/v1/challs", "/challenge"]:
            if url.endswith(probe):
                return _resp(status=404, headers={"content-type": "text/html"})
        # /auth/login returns real JSON (not the SPA shell)
        if "/auth/login" in url:
            return _resp(status=200, text=api_json,
                         headers={"content-type": "application/json"})
        # Everything else is the SPA catch-all
        return _resp(status=200, text=spa_html, headers={"content-type": "text/html"})

    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    rc = cs.cmd_discover(_discover_args("https://ctf.example.com", use_json=True))
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    # /auth/login should survive (different body), SPA routes should be filtered
    endpoints = data.get("custom_endpoints", [])
    assert any("/auth/login" in ep for ep in endpoints)


# ---- discover: api subdomain fallback ------------------------------------
def test_discover_api_subdomain_fallback(capsys, monkeypatch):
    """When primary URL misses all adapters, tries api.{host} and finds one."""
    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        # Primary host (ctf.thefewchosen.com) - all probes return 404
        if "api." not in url:
            return _resp(status=404, headers={"content-type": "text/html"})
        # API subdomain (api.ctf.thefewchosen.com) - /challenge returns JSON
        if "api." in url and url.endswith("/challenge"):
            return _resp(status=401, headers={"content-type": "application/json"},
                         text='{"error":"unauthorized"}')
        return _resp(status=404, headers={"content-type": "text/html"})

    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    rc = cs.cmd_discover(_discover_args("https://ctf.thefewchosen.com", use_json=True))
    assert rc == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    # Should have found TFCC via the api subdomain fallback
    assert data["platform"] == "TFCC"
    assert data["known_adapter"] is True
    assert "api." in data["base_url"]
    # Should include the original frontend URL so orchestrator knows both
    assert data["frontend_url"] == "https://ctf.thefewchosen.com"
    # stderr should mention the api subdomain attempt
    assert "api subdomain" in captured.err


# ---- discover: auth_blockers skipped for token-auth platforms -------------
def test_discover_skips_auth_blockers_for_rctf(capsys, monkeypatch):
    """rCTF uses token auth (no login page needed), so auth_blockers should
    NOT be detected even if the SPA page contains recaptcha/hcaptcha JS."""
    recaptcha_html = '<html><div class="g-recaptcha"></div></html>'

    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        if "/api/v1/challs" in url:
            return _resp(status=200, headers={"content-type": "application/json"})
        # Login page has recaptcha (for browser registration, not token auth)
        if "/login" in url:
            return _resp(status=200, text=recaptcha_html)
        return _resp(status=404, headers={"content-type": "text/html"})

    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    rc = cs.cmd_discover(_discover_args("https://nnsc.tf", use_json=True))
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["platform"] == "rCTF"
    # auth_blockers should NOT be present -- rCTF is in the skip list
    assert "auth_blockers" not in data


def test_discover_auth_blockers_uses_frontend_url_after_api_fallback(capsys, monkeypatch):
    """When api subdomain fallback fires, auth_blockers should probe the
    ORIGINAL frontend URL (where recaptcha lives), not the API host."""
    recaptcha_html = '<html><div class="g-recaptcha" data-sitekey="abc"></div></html>'

    def fake_get(url, cookies=None, headers=None, timeout=None, allow_redirects=None):
        # Primary host (ctf.example.com) -- all adapter probes miss
        if "api." not in url:
            for probe in ["/api/v1/challenges", "/api/v1/challs", "/challenge"]:
                if url.endswith(probe):
                    return _resp(status=404, headers={"content-type": "text/html"})
            # Frontend login page has recaptcha
            if "/login" in url:
                return _resp(status=200, text=recaptcha_html)
            return _resp(status=200, text="<html>SPA root</html>",
                         headers={"content-type": "text/html"})
        # API subdomain (api.ctf.example.com) -- /challenge matches TFCC
        if "api." in url and url.endswith("/challenge"):
            return _resp(status=401, headers={"content-type": "application/json"},
                         text='{"error":"unauthorized"}')
        # API /login returns 404 (no login page on API host)
        if "api." in url and "/login" in url:
            return _resp(status=404, headers={"content-type": "text/html"})
        return _resp(status=404, headers={"content-type": "text/html"})

    monkeypatch.setattr(cs, "_requests", lambda: _fake_requests(get=fake_get))
    rc = cs.cmd_discover(_discover_args("https://ctf.example.com", use_json=True))
    assert rc == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    # Should have found TFCC via api subdomain
    assert data["platform"] == "TFCC"
    assert "api." in data["base_url"]
    # Should preserve the frontend URL
    assert data["frontend_url"] == "https://ctf.example.com"
    # auth_blockers should detect recaptcha on the FRONTEND login page,
    # not miss it because base was reassigned to the API host
    assert "auth_blockers" in data
    assert "recaptcha" in data["auth_blockers"]


# ---- hint choke-point: the ONLY sanctioned hint spend, FAIL-CLOSED ----------
# Regression for the venatus.me bug: 5 paid hints auto-bought because the spend
# was a raw agent POST and the guard failed open on a wargame's no-hints[] shape.

def _hint_args(**kw):
    d = dict(level="10", state="", cost=None, approve=False, url="",
             method="POST", body="", headers="", jar="")
    d.update(kw)
    return type("A", (), d)()


def test_parse_hint_cost_from_state_costs_string():
    st = {"api": {"hint": "POST /api/purchase-hint {level} (costs 1pt)"}}
    assert cs._parse_hint_cost_from_state(st) == 1


def test_parse_hint_cost_from_state_free():
    st = {"api": {"hint": "GET /hint/{id} (free)"}}
    assert cs._parse_hint_cost_from_state(st) == 0


def test_parse_hint_cost_from_state_unknown():
    st = {"api": {"hint": "POST /api/purchase-hint {level}"}}
    assert cs._parse_hint_cost_from_state(st) is None


def test_hint_approved_sources():
    assert cs._hint_approved("10", {}, True) is True
    assert cs._hint_approved("10", {"approved_hints": [10]}, False) is True
    assert cs._hint_approved("10", {"approved_hints": ["33:10"]}, False) is True
    assert cs._hint_approved("10", {}, False) is False


def test_hint_wargame_shape_blocks_and_writes_pending(tmp_path, monkeypatch):
    """The exact venatus shape: api.hint says 'costs 1pt', no approval. Must
    block (exit 3), write a hint_approval pending_decision, and make NO network
    call (we assert by making requests import explode if reached)."""
    st = tmp_path / "state.json"
    st.write_text(json.dumps({
        "api": {"hint": "POST /api/purchase-hint {username,sessionToken,level} (costs 1pt)"},
    }), encoding="utf-8")

    def _boom():
        raise AssertionError("cmd_hint must not touch the network when blocked")
    monkeypatch.setattr(cs, "_requests", _boom)

    rc = cs.cmd_hint(_hint_args(level="10", state=str(st), url="https://x/api/purchase-hint"))
    assert rc == 3
    data = json.loads(st.read_text(encoding="utf-8"))
    assert data.get("pending_decision", {}).get("type") == "hint_approval"
    assert "10" in data["pending_decision"]["question"]


def test_hint_unknown_cost_fails_closed(tmp_path, monkeypatch):
    """No hints[] array, no cost doc string, no --cost -> UNKNOWN -> treated as
    PAID -> blocked. Cost-unknown must never mean free."""
    st = tmp_path / "state.json"
    st.write_text(json.dumps({"api": {"hint": "POST /api/purchase-hint {level}"}}),
                  encoding="utf-8")
    monkeypatch.setattr(cs, "_requests",
                        lambda: (_ for _ in ()).throw(AssertionError("no net")))
    rc = cs.cmd_hint(_hint_args(level="10", state=str(st)))
    assert rc == 3


def test_hint_free_does_not_block(tmp_path):
    """A genuinely free hint (--cost 0) is allowed; with no --url it returns the
    operational 'give me the url' code (2), NOT the blocked code (3)."""
    st = tmp_path / "state.json"
    st.write_text(json.dumps({"api": {"hint": "GET /hint/{id} (free)"}}), encoding="utf-8")
    rc = cs.cmd_hint(_hint_args(level="10", state=str(st), cost=0, url=""))
    assert rc == 2  # free & approved-to-fetch, but no url provided -> op error, not blocked
