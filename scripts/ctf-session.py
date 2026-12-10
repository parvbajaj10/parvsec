#!/usr/bin/env python3
"""ctf-session.py - keep a CTF platform session alive and discover its API.

The recurring way an autonomous CTF run dies is not the puzzles - it is losing the
login: a short access token expires, or the platform silently rotates the whole
session and the run keeps sending a dead token until it eats a `SESSION_REVOKED`.
This is the reusable, tested session authority so every run does it the same safe
way instead of improvising a throwaway client each time.

It handles the three auth models real CTF platforms use:

  * JWT-Bearer  (codelivly, rCTF)  - the access cookie is a JWT with an `exp` claim.
      `token` decodes exp, returns it while comfortably valid, and refreshes it
      PROACTIVELY (within --min-ttl of exp) and SAFELY (only persisting a genuine
      2xx rotation whose rotated cookies are non-empty - a failed refresh never
      wipes the jar). An opaque access cookie with a refresh endpoint (rotating
      refresh tokens, no readable exp) rides this same path: no exp => refresh to
      be safe, and the LATEST rotated refresh token is always persisted and reused.
  * session-cookie  (CTFd)         - there is NO access-token JWT and NO refresh
      endpoint; the `session` cookie simply persists. Here `token` is a no-op that
      only CONFIRMS the named cookie is present (it never tries to refresh), and
      `check` is the real health primitive. Selected with `--auth-model session-cookie`
      or auto-detected when the token cookie is not a JWT and no --refresh-url is given.

The jar is a "name=value; ..." Cookie header line (chmod 600, never committed).

Exit codes are uniform across `token` and `check`:
    0 = OK (valid token / authed)
    3 = CTF_SESSION_DEAD (refresh rejected, or the me/auth check says not-logged-in;
        operator must re-export a fresh jar)
    2 = operational error (transient network/timeout, or a needed --refresh-url is missing)

Subcommands:
    token    --jar JAR [--refresh-url URL] [--auth-model auto|jwt-bearer|session-cookie]
             [--token-cookie token] [--csrf-cookie csrf-token] [--min-ttl 120] [--origin https://host]
             -> prints a valid access token (refreshing if within --min-ttl of exp);
                in session-cookie mode just confirms the cookie is present.
    check    --jar JAR --auth-url URL [--token-cookie token]
             -> prints authed user + token time-to-expiry; the health primitive.
    discover --base https://host [--jar JAR] [--json]
             -> fingerprints CTFd / rCTF / custom and prints the list + submit routes.
    ingest   --jar JAR [--cookies "..."] [--base URL] [--upgrade-token]
             -> imports raw browser cookies, strips bot-detection cookies (cf_clearance etc.),
                writes a clean jar. With --upgrade-token and --base, attempts to mint a
                CTFd API token from the session (preferred over session auth).
    upgrade  --jar JAR --base URL [--expiration-days 30]
             -> mints a CTFd API token from an existing session jar; prints the token.
    browser-fetch --url URL --state-dir DIR [--method GET] [--body JSON] [--headers JSON]
             -> makes an HTTP request via headless Chromium (bypasses Cloudflare).
                Used when discover reports browser_transport_required=true.
                Requires: pip install playwright && playwright install chromium
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import time
from pathlib import Path

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
      "(KHTML, like Gecko) Version/26.0.1 Safari/605.1.15")

# Bot-detection cookies that must NEVER be persisted in or sent from jar files.
# Reuse of these triggers WAF bans and bot-detection escalation.
_COOKIE_DENYLIST_EARLY = frozenset({
    "cf_clearance", "__cf_bm", "_cfuvid",
    "__ddg1_", "__ddg2_", "datadome",
    "incap_ses_", "visid_incap_",
    "_px3", "_pxvid", "reese84",
    "ak_bmsc", "bm_sz",
})


def read_jar(path: str) -> dict:
    """Parse a cookie jar into {name: value}. Tolerant by design: a missing file,
    an empty file, blank/garbage lines, and either "; " or newline separators all
    yield a best-effort dict rather than a crash (a jar we cannot parse must degrade
    to "no cookies", never take the whole run down with a traceback)."""
    try:
        raw = Path(path).read_text(encoding="utf-8").strip()
    except (FileNotFoundError, IsADirectoryError, OSError):
        return {}
    out: dict[str, str] = {}
    for part in re.split(r"[;\n\r]+", raw):
        part = part.strip()
        if "=" in part:
            n, v = part.split("=", 1)
            n = n.strip()
            if n:
                out[n] = v.strip()
    return out


def write_jar(path: str, jar: dict) -> None:
    """Persist the jar atomically: write a sibling temp file, chmod it 600, then
    os.replace() it into place. A crash mid-write can never leave a truncated jar
    (which would silently kill the session), and there is no 0644 window.
    Bot-detection cookies (cf_clearance, etc.) are silently stripped before write."""
    p = Path(path)
    # Strip bot-detection cookies -- they are browser-specific and reuse triggers WAF bans
    clean = {k: v for k, v in jar.items()
             if k not in _COOKIE_DENYLIST_EARLY
             and not any(k.startswith(pfx) for pfx in ("__cf", "_cf", "incap_ses_", "visid_incap_", "__ddg"))}
    data = "; ".join(f"{n}={v}" for n, v in clean.items())
    tmp = p.with_name(f"{p.name}.tmp.{os.getpid()}")
    try:
        tmp.write_text(data, encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, p)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def jwt_exp(tok: str) -> float | None:
    """Return the `exp` (epoch seconds) from a JWT access token, or None if the token
    is not a JWT, is malformed, or carries no `exp` claim."""
    try:
        payload = tok.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
        return float(data.get("exp")) if data.get("exp") else None
    except Exception:
        return None


def _requests():
    try:
        import requests
        return requests
    except ImportError:
        sys.exit("ctf-session: `requests` required (pip install requests)")


def do_refresh(refresh_url: str, jar: dict, csrf_cookie: str, origin: str):
    """POST the refresh route. Return (ok, new_jar, reason).

    SAFE: only reports success on a genuine 2xx whose rotated cookies are all
    non-empty; otherwise the jar is returned UNCHANGED (a failed refresh that clears
    cookies must NOT wipe the working jar). reason is one of:
      "ok"           - refreshed (new_jar may be merged, or the same jar if no rotation)
      "network"      - request never completed (transient: connect/timeout error)
      "http"         - refresh endpoint answered non-2xx (session rejected)
      "empty_cookies"- 2xx but rotated cookies had empty values (do NOT persist)
    A rotating platform sends fresh refresh/access cookies on every call; the merge
    `{**jar, **rotated}` always keeps the LATEST of each, so the next call uses them."""
    requests = _requests()
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if csrf_cookie and jar.get(csrf_cookie):
        headers["x-csrf-token"] = jar[csrf_cookie]
    if origin:
        headers["Origin"] = origin
        headers["Referer"] = origin + "/"
    try:
        r = requests.post(refresh_url, cookies=jar, headers=headers, timeout=25)
    except Exception as exc:
        print(f"ctf-session: refresh request failed: {exc}", file=sys.stderr)
        return False, jar, "network"
    if not (200 <= r.status_code < 300):
        print(f"ctf-session: refresh returned {r.status_code} (session likely dead)", file=sys.stderr)
        return False, jar, "http"
    rotated = r.cookies.get_dict()
    # the exact failure that wiped the jar last time: empty rotated values
    if rotated and any(v == "" for v in rotated.values()):
        print("ctf-session: refresh returned empty cookie values; NOT persisting", file=sys.stderr)
        return False, jar, "empty_cookies"
    if not rotated:
        # 2xx but no new cookies - the old jar is still valid, nothing to rotate
        return True, jar, "ok"
    merged = {**jar, **rotated}  # rotated wins => latest access AND refresh token kept
    return True, merged, "ok"


def resolve_auth_model(auth_model: str, tok: str, refresh_url: str) -> str:
    """Decide which auth model applies. Explicit --auth-model wins; otherwise auto:
      - a JWT-shaped token (a readable `exp`) => reason about expiry (jwt-bearer);
      - no JWT and no --refresh-url         => the cookie just persists (session-cookie);
      - no JWT but a --refresh-url given    => opaque rotating session (jwt-bearer path,
                                               which with no exp refreshes to be safe)."""
    if auth_model and auth_model != "auto":
        return auth_model
    if jwt_exp(tok) is not None:
        return "jwt-bearer"
    if not refresh_url:
        return "session-cookie"
    return "jwt-bearer"


def cmd_token(a) -> int:
    jar = read_jar(a.jar)
    tok = jar.get(a.token_cookie, "")
    model = resolve_auth_model(a.auth_model, tok, a.refresh_url)

    if model == "session-cookie":
        # CTFd-style: no JWT, no refresh endpoint. The session cookie simply persists;
        # `token` NEVER refreshes - it only confirms the named cookie is present and
        # non-empty. `check` is the real health primitive for this model.
        if tok:
            print(tok)
            return 0
        print(f"ctf-session: session cookie '{a.token_cookie}' missing/empty in jar; re-export",
              file=sys.stderr)
        print("CTF_SESSION_DEAD", file=sys.stderr)
        return 3

    # jwt-bearer (JWT with exp, OR an opaque access cookie backed by a refresh route)
    exp = jwt_exp(tok)
    now = time.time()
    if tok and exp and (exp - now) > a.min_ttl:
        print(tok)  # still comfortably valid
        return 0
    # Refresh-lock: if a browser session currently owns rotation of this session
    # family (it holds the lock), ctf-session must NOT also refresh. Two refreshers
    # spending the same rotating refreshToken trips anti-abuse reuse-detection and
    # revokes the WHOLE family (observed live on codelivly). While the lock is held
    # we ride the current token if it has any positive TTL, and refuse to refresh
    # if it does not - the operator/agent waits for the browser to release instead.
    if getattr(a, "refresh_lock", "") and Path(a.refresh_lock).exists():
        if tok and exp and (exp - now) > 0:
            print(tok)
            return 0
        print(f"ctf-session: refresh locked by browser ({a.refresh_lock}); not refreshing "
              f"to avoid refreshToken reuse-revoke. Wait for the browser to release, then retry.",
              file=sys.stderr)
        return 2
    # expired, within the refresh window, OR no readable exp (refresh to be safe)
    if not a.refresh_url:
        print("ctf-session: token needs refresh but no --refresh-url given "
              "(pass one, or use --auth-model session-cookie for a plain-cookie platform)",
              file=sys.stderr)
        return 2
    ok, new, reason = do_refresh(a.refresh_url, jar, a.csrf_cookie, a.origin)
    if not ok:
        if reason == "network":
            # transient: the endpoint was never reached; retry rather than re-export
            print("ctf-session: refresh could not reach the server (transient); retry", file=sys.stderr)
            return 2
        print("CTF_SESSION_DEAD", file=sys.stderr)
        return 3  # operator must re-export a fresh session
    if new is not jar:
        write_jar(a.jar, new)
    newtok = new.get(a.token_cookie, tok)
    if not newtok:
        print("CTF_SESSION_DEAD", file=sys.stderr)
        return 3
    print(newtok)
    return 0


def cmd_check(a) -> int:
    requests = _requests()
    jar = read_jar(a.jar)
    tok = jar.get(a.token_cookie, "")
    exp = jwt_exp(tok)
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    try:
        r = requests.get(a.auth_url, cookies=jar, headers=headers, timeout=25)
    except Exception as exc:
        print(f"ctf-session: auth check failed: {exc}", file=sys.stderr)
        return 2  # transport error - could not reach the platform
    ttl = int(exp - time.time()) if exp else None
    authed = 200 <= r.status_code < 300
    # body_head is a raw slice - never parsed as JSON, so an HTML/error body cannot crash us
    body = getattr(r, "text", "") or ""
    hdrs = dict(r.headers) if hasattr(r, "headers") else {}
    error_class = classify_api_error(r.status_code, hdrs, body)
    print(json.dumps({
        "http": r.status_code,
        "authed": authed,
        "token_ttl_seconds": ttl,
        "body_head": body[:160],
        "error_class": error_class,
    }))
    if authed:
        return 0
    if error_class == "cloudflare_waf":
        print("ctf-session: Cloudflare WAF challenge detected on auth check; "
              "cf_clearance may have expired", file=sys.stderr)
    elif error_class == "not_started":
        print("ctf-session: CTF event has not started yet", file=sys.stderr)
    return 3  # reachable-but-not-authed => session dead (re-export)


# ---- Response classification (used by orchestrator on every API call) -----
def classify_api_error(status_code: int, headers: dict, body: str) -> str:
    """Classify an API error response into an actionable category.

    Returns one of:
      "ok"                 - not an error (2xx)
      "cloudflare_waf"     - Cloudflare JS challenge intercepting (cf_clearance expired)
      "not_started"        - CTF event has not started yet (retry after start time)
      "event_ended"        - CTF event has ended
      "rate_limited"       - submission rate limit hit (back off and retry)
      "auth_expired"       - session/token expired (re-authenticate)
      "not_found"          - challenge/endpoint does not exist
      "server_error"       - 5xx from origin
      "unknown"            - unclassified error

    The orchestrator should call this on every non-2xx API response to decide
    the correct recovery action instead of guessing from status codes alone.
    """
    if 200 <= status_code < 300:
        return "ok"

    # Cloudflare WAF challenge (highest priority -- nothing reaches the origin)
    cf_mitigated = headers.get("cf-mitigated", headers.get("Cf-Mitigated", ""))
    if cf_mitigated == "challenge":
        return "cloudflare_waf"
    if "Just a moment" in body[:500] and headers.get("server", "").lower() == "cloudflare":
        return "cloudflare_waf"

    body_lower = body.lower()

    # Pre-event / post-event detection -- checked BEFORE auth_expired because
    # rCTF returns 401 (not 403) for badNotStarted/badNotEnded, and a blanket
    # "401 -> auth_expired" would shadow the not-started signal. Body content
    # is the stronger signal when it carries an explicit event-state message.
    if status_code in (401, 403):
        for signal in ("not started", "hasn't started", "has not started",
                       "ctf has not begun", "competition has not started",
                       "event has not started", "not yet started",
                       "badnotstarted"):
            if signal in body_lower:
                return "not_started"
        for signal in ("has ended", "event ended", "ctf ended", "competition ended",
                       "event is over", "ctf is over",
                       "badnotended"):
            if signal in body_lower:
                return "event_ended"

    # Rate limiting
    if status_code == 429:
        return "rate_limited"
    if status_code == 403 and "ratelimited" in body_lower:
        return "rate_limited"

    # Auth expired -- only after not-started/ended checks have had their shot
    if status_code == 401:
        return "auth_expired"
    if status_code == 403:
        for signal in ("authentication_required", "token expired", "session expired",
                       "not authenticated", "login required", "unauthorized"):
            if signal in body_lower:
                return "auth_expired"

    # Not found
    if status_code == 404:
        return "not_found"

    # Server error
    if status_code >= 500:
        return "server_error"

    return "unknown"


# ---- API discovery -------------------------------------------------------
# Pre-baked contracts for the two open-source platforms most CTFs run on, verified
# against the CTFd/rCTF source. No live discovery needed - fingerprint by the probe
# route, then use these routes directly.
DISCOVERY = {
    "CTFd": {
        "probe": "/api/v1/challenges",
        "list": "GET /api/v1/challenges  -> {success, data:[{id,name,value,category,solved_by_me}]}",
        "detail": "GET /api/v1/challenges/<id>  -> {data:{description, connection_info, files:[...], hints:[...]}}",
        "submit": "POST /api/v1/challenges/attempt  body {\"challenge_id\":<id>,\"submission\":\"<flag>\"}  "
                  "header `CSRF-Token: <nonce>` (session auth only)  -> {data:{status: correct|incorrect|partial|already_solved|ratelimited|paused|authentication_required, message}}. partial=flag RIGHT, more flags needed (keep going); ratelimited=403|429, back off, NOT a consumed attempt; authentication_required=403, session/token dead -> re-auth.",
        "auth": "PREFERRED: an API token - header `Authorization: Token ctfd_<64hex>` PLUS "
                "`Content-Type: application/json` (the token is SILENTLY IGNORED without the json content-type); "
                "this also bypasses CSRF (no nonce needed). Mint from a session: POST /api/v1/tokens "
                "{\"expiration\":\"YYYY-MM-DD\"} -> data.value. FALLBACK: session cookie `session` + header "
                "CSRF-Token=<nonce>, where nonce = window.init.csrfNonce on any AUTHED page (STABLE per session, "
                "re-scrape only on a 403-CSRF). Login: POST /login form fields name + password + nonce.",
        "extras": "me: GET /api/v1/users/me (or /api/v1/teams/me in team mode); "
                  "FILES: detail.files[] are relative paths under /files/ often carrying a signed "
                  "?token=<jwt> - download as BASE+path KEEPING the full query string; the /files/ route "
                  "is authorized by that per-file ?token= (or the `session` cookie), NOT the "
                  "Authorization: Token header, so token-only runs must preserve ?token=; assert non-zero bytes; "
                  "hints: GET /api/v1/hints/<id> for content; UNLOCK (spends points) POST /api/v1/unlocks {\"target\":<hint_id>,\"type\":\"hints\"} (NOT /api/v1/hints/<id>); scoreboard GET /api/v1/scoreboard. window.init.userMode = users|teams.",
        "note": "type:\"hidden\" list entries are prereq-LOCKED (skip, re-list after each solve). On a private CTF an UNAUTH probe 302-redirects to /login (not JSON) - treat that as a CTFd-positive fingerprint. Outside the event window every challenge route 403s (timing, not a broken contract).",
    },
    "rCTF": {
        "probe": "/api/v1/challs",
        "list": "GET /api/v1/challs  (Authorization: Bearer <token>)  -> {data:[{id,name,points,category,...}]}",
        "detail": "(the /challs payload carries description/files/connection for each)",
        "submit": "POST /api/v1/challs/<id>/submit  body {\"flag\":\"<flag>\"}  (Bearer)  "
                  "-> {kind: goodFlag|badFlag|badChallenge|badAlreadySolved|badToken}",
        "auth": "POST /api/v1/auth/login  {\"teamToken\":\"<token>\"}  -> {data:{authToken}}; "
                "then send `Authorization: Bearer <authToken>` on everything.",
        "extras": "me: GET /api/v1/users/me (Bearer); scoreboard GET /api/v1/leaderboard/now.",
    },
    "TFCC": {
        "probe": "/challenge",
        "list": "GET /challenge  (Authorization: Bearer <jwt>)  -> array of challenge objects with "
                "id, name, category, difficulty, points, description, files, connection_info",
        "detail": "(detail is in the list payload; GET /challenge/single?id=<id> for one)",
        "submit": "POST /challenge/submit  body {\"challenge_id\":<id>,\"flag\":\"<flag>\"}  (Bearer)  "
                  "-> verdict TBD (discover by submitting a wrong flag)",
        "auth": "POST /auth/login  {\"username\":\"...\",\"password\":\"...\",\"recaptcha_token\":\"...\"}  "
                "-> JWT access token (RS256, ~10min TTL). Refresh: POST /auth/refresh.",
        "extras": "team: GET /team; leaderboard: GET /leaderboard; verify: POST /auth/verify; "
                  "challenge manager: separate host for isolated instances. Angular SPA frontend.",
        "note": "Custom platform used by The Few Chosen CTF (thefewchosen.com). JWT has username, "
                "uuid, role, exp, iat fields. Short-lived tokens require regular refresh.",
    },
}


# ---- Browser-based Cloudflare bypass (last-resort fallback) ----------------
def _resolve_browser_engine(out):
    """Resolve the best available browser engine for CF bypass.

    Priority: patchright (patched Chromium, passes Turnstile) > playwright.
    Returns (sync_playwright_callable, engine_name) or (None, None).
    """
    try:
        from patchright.sync_api import sync_playwright
        print("ctf-session: using patchright (patched Chromium)", file=out)
        return sync_playwright, "patchright"
    except ImportError:
        pass
    try:
        from playwright.sync_api import sync_playwright
        print("ctf-session: using playwright (standard Chromium)", file=out)
        return sync_playwright, "playwright"
    except ImportError:
        pass
    return None, None


def _browser_bypass_cf(base_url: str, jar: dict, out) -> dict | None:
    """Last-resort fallback: launch a browser to bypass Cloudflare managed
    challenge or Turnstile. Returns enriched discover data or None on failure.

    This only fires when curl-based discovery is completely blocked by CF
    and the api subdomain fallback also failed.

    Engine priority: patchright > playwright. Both optional.
    Mode priority: headless first (fast, works for simple CF challenges),
    then headed (required for Turnstile, which detects headless).
    """
    sync_playwright, engine = _resolve_browser_engine(out)
    if sync_playwright is None:
        print("ctf-session: no browser engine installed. Cannot bypass "
              "Cloudflare automatically.", file=out)
        print("  Install: pip install patchright && patchright install "
              "chromium", file=out)
        print("  (or: pip install playwright && playwright install "
              "chromium)", file=out)
        print("  Falling back to manual cookie export instructions.",
              file=out)
        return None

    print(f"ctf-session: attempting browser-based Cloudflare bypass for {base_url}...", file=out)

    result: dict = {
        "html": "",
        "cookies": {},
        "local_storage": {},
        "browser_auth_used": True,
        "minted_token": None,
        "browser_transport_required": False,
        "platform": None,
        "api_probes": {},
    }

    def _launch_and_wait(p, base_url, jar, headless, out):
        """Launch browser, navigate, wait for CF. Returns (browser, context,
        page) on success, (None, None, None) on CF timeout."""
        mode_label = "headless" if headless else "headed"
        launch_kw: dict = dict(headless=headless)
        if headless:
            launch_kw["args"] = [
                "--disable-blink-features=AutomationControlled",
                "--no-sandbox",
                "--disable-dev-shm-usage",
            ]
        try:
            browser = p.chromium.launch(**launch_kw)
        except Exception:
            # Bundled chromium may not support headed; try headless
            if not headless:
                return None, None, None
            raise

        context = browser.new_context(
            viewport={"width": 1920, "height": 1080},
            locale="en-US",
        )
        # Pre-load jar cookies
        if jar:
            from urllib.parse import urlparse as _urlparse_b
            parsed_b = _urlparse_b(base_url)
            domain = parsed_b.hostname or ""
            for name, value in jar.items():
                try:
                    context.add_cookies([{
                        "name": name, "value": value,
                        "domain": domain, "path": "/",
                    }])
                except Exception:
                    pass

        page = context.new_page()
        try:
            page.goto(base_url, wait_until="domcontentloaded",
                      timeout=30000)
        except Exception as exc:
            print(f"ctf-session: {mode_label} navigation failed: "
                  f"{exc}", file=out)
            browser.close()
            return None, None, None

        # Poll for CF challenge resolution
        max_wait = 15 if headless else 30
        waited = 0
        while waited < max_wait:
            title = page.title()
            if "just a moment" not in title.lower():
                break
            page.wait_for_timeout(1000)
            waited += 1

        if waited >= max_wait:
            browser.close()
            return None, None, None

        return browser, context, page

    try:
        with sync_playwright() as p:
            # Pass 1: headless (fast, works for simple CF JS challenges)
            print("ctf-session: trying headless...", file=out)
            browser, context, page = _launch_and_wait(
                p, base_url, jar, headless=True, out=out)

            if browser is None:
                # Pass 2: headed (required for CF Turnstile, which
                # detects headless browsers via rendering + CDP signals)
                print("ctf-session: headless blocked by CF. Trying "
                      "headed mode (needed for Turnstile)...", file=out)
                browser, context, page = _launch_and_wait(
                    p, base_url, jar, headless=False, out=out)

            if browser is None:
                print("ctf-session: browser could not resolve CF "
                      "challenge in either mode.", file=out)
                return None

            print(f"ctf-session: Cloudflare challenge resolved "
                  f"(title: {page.title()[:60]})", file=out)

            # Extract page HTML
            result["html"] = page.content()

            # Extract cookies from browser context
            for cookie in context.cookies():
                result["cookies"][cookie["name"]] = cookie["value"]

            # Extract localStorage
            try:
                result["local_storage"] = page.evaluate("""() => {
                    const items = {};
                    for (let i = 0; i < localStorage.length; i++) {
                        const key = localStorage.key(i);
                        items[key] = localStorage.getItem(key);
                    }
                    return items;
                }""")
            except Exception:
                pass

            # Platform fingerprinting from HTML
            html = result["html"]

            # CTFd detection: window.init.csrfNonce is the strongest signal
            csrf_match = re.search(
                r"""['"]csrfNonce['"]\s*:\s*['"]([a-f0-9]{64})['"]""", html)
            if csrf_match:
                result["platform"] = "CTFd"
                result["csrf_nonce"] = csrf_match.group(1)
                print("ctf-session: browser fingerprint -> CTFd "
                      "(csrfNonce found)", file=out)

                # Mint a CTFd API token from within the browser context
                # (the browser has cf_clearance, so fetch() to the origin works)
                nonce = csrf_match.group(1)
                from datetime import datetime, timedelta
                exp_date = (datetime.utcnow()
                            + timedelta(days=30)).strftime("%Y-%m-%d")
                try:
                    token_result = page.evaluate(
                        """async () => {
                        try {
                            const r = await fetch('/api/v1/tokens', {
                                method: 'POST',
                                headers: {
                                    'Content-Type': 'application/json',
                                    'CSRF-Token': '"""
                        + nonce
                        + """'
                                },
                                body: JSON.stringify({expiration: '"""
                        + exp_date
                        + """'})
                            });
                            const data = await r.json();
                            return {status: r.status, data: data};
                        } catch(e) {
                            return {error: e.message};
                        }
                    }"""
                    )
                    if (token_result
                            and token_result.get("status") == 200
                            and not token_result.get("error")):
                        token_val = (token_result.get("data", {})
                                     .get("data", {}).get("value"))
                        if token_val:
                            result["minted_token"] = token_val
                            print("ctf-session: minted CTFd API token "
                                  "via browser!", file=out)
                except Exception as exc:
                    print(f"ctf-session: token mint via browser failed: "
                          f"{exc}", file=out)

            # rCTF detection from HTML/JS
            if not result["platform"]:
                if "rctf" in html.lower() or "/api/v1/challs" in html:
                    result["platform"] = "rCTF"
                    print("ctf-session: browser fingerprint -> rCTF", file=out)

            # Fallback: custom
            if not result["platform"]:
                result["platform"] = "custom"
                print("ctf-session: browser fingerprint -> custom "
                      "platform", file=out)

            # Probe API endpoints from inside the browser context
            for ep in ("/api/v1/challenges", "/api/v1/challs",
                       "/challenge", "/challenges", "/api/challenges"):
                try:
                    probe = page.evaluate(
                        """async () => {
                        try {
                            const r = await fetch('"""
                        + ep
                        + """', {
                                headers: {'Accept': 'application/json'}
                            });
                            const ct = r.headers.get('content-type') || '';
                            let body = '';
                            try { body = await r.text(); } catch {}
                            return {
                                status: r.status,
                                content_type: ct,
                                body_preview: body.substring(0, 300),
                                is_json: ct.includes('json')
                            };
                        } catch(e) {
                            return {error: e.message};
                        }
                    }"""
                    )
                    if probe and not probe.get("error"):
                        result["api_probes"][ep] = probe
                except Exception:
                    pass

            # Save browser state for browser-fetch reuse
            result["browser_state"] = {
                "cookies": context.cookies(),
                "local_storage": result["local_storage"],
            }

            browser.close()

    except Exception as exc:
        print(f"ctf-session: browser bypass failed: {exc}", file=out)
        return None

    # Test if minted token works with plain curl (outside browser)
    if result.get("minted_token"):
        requests = _requests()
        try:
            r = requests.get(
                base_url + "/api/v1/challenges",
                headers={
                    "User-Agent": UA,
                    "Authorization": f"Token {result['minted_token']}",
                    "Content-Type": "application/json",
                },
                timeout=15,
            )
            ct = r.headers.get("content-type", "")
            if r.status_code in (200, 401, 403) and "json" in ct:
                result["browser_transport_required"] = False
                print("ctf-session: minted token works with curl! "
                      "No browser transport needed.", file=out)
            else:
                cf_mit = r.headers.get("cf-mitigated", "")
                if (cf_mit == "challenge"
                        or "Just a moment" in r.text[:500]):
                    result["browser_transport_required"] = True
                    print("ctf-session: curl still CF-blocked even with "
                          "API token. Browser transport required.", file=out)
                else:
                    result["browser_transport_required"] = False
        except Exception:
            result["browser_transport_required"] = True
    elif result.get("cookies"):
        # No token minted; browser cookies are JA3-bound, won't work in curl
        result["browser_transport_required"] = True

    return result


def detect_auth_blockers(base_url: str, jar: dict, requests_mod) -> list[str]:
    """Probe the login page for OAuth, CAPTCHA, or SSO elements that block
    programmatic authentication. Returns a list of blocker names (may be empty).

    This is best-effort discovery: we fetch the login page and look for known
    patterns. A miss here doesn't guarantee programmatic auth works; a hit
    means the orchestrator should surface guidance rather than retrying.
    """
    blockers: list[str] = []
    try:
        r = requests_mod.get(base_url + "/login", headers={"User-Agent": UA},
                             cookies=jar, timeout=15, allow_redirects=True)
        if r.status_code != 200:
            # Also check /auth/login for custom platforms
            r = requests_mod.get(base_url + "/auth/login", headers={"User-Agent": UA},
                                 cookies=jar, timeout=15, allow_redirects=True)
        if r.status_code != 200:
            return blockers
        body = r.text.lower()
        final_url = getattr(r, "url", base_url).lower()

        # reCAPTCHA (v2 or v3)
        if "recaptcha" in body or "grecaptcha" in body or "g-recaptcha" in body:
            blockers.append("recaptcha")
        # hCaptcha
        if "hcaptcha" in body or "h-captcha" in body:
            blockers.append("hcaptcha")
        # Cloudflare Turnstile
        if "cf-turnstile" in body or "turnstile" in body:
            blockers.append("cloudflare_turnstile")
        # Generic CAPTCHA
        if "captcha" in body and not any(b in blockers for b in
                                          ("recaptcha", "hcaptcha", "cloudflare_turnstile")):
            blockers.append("captcha_generic")

        # OAuth / SSO providers
        if "accounts.google.com" in body or "oauth2/authorize" in body:
            blockers.append("oauth_google")
        if "github.com/login/oauth" in body:
            blockers.append("oauth_github")
        if "discord.com/api/oauth2" in body or "discord.com/oauth2" in body:
            blockers.append("oauth_discord")
        if "login.microsoftonline.com" in body:
            blockers.append("oauth_microsoft")

        # SSO redirects (final URL is an external IdP)
        if final_url and not final_url.startswith(base_url.lower()):
            if any(idp in final_url for idp in
                   ("okta.com", "auth0.com", "keycloak", "sso.",
                    "login.microsoftonline", "accounts.google")):
                blockers.append("sso_redirect")

    except Exception:
        pass  # detection is best-effort
    return blockers


def cmd_discover(a) -> int:
    requests = _requests()
    jar = read_jar(a.jar) if a.jar else {}
    base = a.base.rstrip("/")
    original_base = base  # preserved for auth_blockers when api subdomain fallback reassigns base
    found = None
    # When --json is set, human text goes to stderr so stdout is clean JSON
    out = sys.stderr if getattr(a, "json", False) else sys.stdout

    # Build auth headers for each platform type:
    # rCTF uses Bearer; CTFd uses Token; try both.
    tok = jar.get("token") or jar.get("accessToken")
    ctfd_token = os.environ.get("PARVSEC_CTF_TOKEN", "")

    for name, spec in DISCOVERY.items():
        headers = {"User-Agent": UA, "Accept": "application/json"}
        if name == "CTFd" and ctfd_token:
            # CTFd API token uses "Token <t>", NOT "Bearer <t>"
            # Also REQUIRES Content-Type: application/json (silently ignored without it)
            headers["Authorization"] = f"Token {ctfd_token}"
            headers["Content-Type"] = "application/json"
        elif tok:
            headers["Authorization"] = f"Bearer {tok}"
        try:
            r = requests.get(base + spec["probe"], cookies=jar, headers=headers,
                             timeout=20, allow_redirects=False)
        except Exception:
            continue
        ct = r.headers.get("content-type", "")

        # CTFd-specific: private instances 302-redirect /api/v1/challenges to /login
        # (HTML, not JSON). That IS a CTFd-positive fingerprint.
        if name == "CTFd" and r.status_code in (301, 302):
            loc = r.headers.get("location", "")
            if "/login" in loc:
                found = name
                print(f"ctf-session: fingerprint -> {name} (private instance, "
                      f"{base}{spec['probe']} -> 302 {loc})", file=out)
                print("  NOTE: challenges behind auth. Use session or API token.", file=out)
                for k, v in spec.items():
                    if k != "probe":
                        print(f"  {k}: {v}", file=out)
                break

        if r.status_code in (200, 401, 403) and "json" in ct:
            found = name
            print(f"ctf-session: fingerprint -> {name} ({base}{spec['probe']} = {r.status_code})", file=out)
            for k, v in spec.items():
                if k != "probe":
                    print(f"  {k}: {v}", file=out)
            break

    # Cloudflare WAF detection: if the platform probe got a CF challenge page,
    # no programmatic discovery will work. Detect and surface actionable guidance.
    cf_blocked = False
    if not found:
        # Quick check: probe the root and see if Cloudflare is intercepting
        try:
            r_root = requests.get(base + "/", cookies=jar,
                                  headers={"User-Agent": UA}, timeout=15)
            cf_mitigated = r_root.headers.get("cf-mitigated", "")
            if cf_mitigated == "challenge" or "Just a moment" in r_root.text[:500]:
                cf_blocked = True
                # Even behind CF, we can infer CTFd from URL patterns containing "ctfd"
                # (not just "ctf." -- that's too broad, and server:cloudflare alone
                # means nothing about the platform type)
                is_likely_ctfd = "ctfd" in base.lower()
                print(f"ctf-session: Cloudflare WAF challenge detected at {base}", file=out)
                print("  Cloudflare is blocking non-browser requests. No programmatic", file=out)
                print("  discovery will work without a valid cf_clearance cookie.", file=out)
                print("", file=out)
                if is_likely_ctfd:
                    found = "CTFd"
                    print("  LIKELY PLATFORM: CTFd (inferred from URL pattern)", file=out)
                print("  SOLUTION A (preferred): export ALL cookies and use ingest --upgrade-token:", file=out)
                print("  1. Open the CTF in your browser (already logged in, CF passed)", file=out)
                print("  2. Copy your Cookie header from DevTools Network tab", file=out)
                print("  3. Run: python3 ctf-session.py ingest --jar cookies.txt \\", file=out)
                print("       --cookies '<cookie string>' --base <url> --upgrade-token", file=out)
                print("  This uses cf_clearance ONCE to mint an API token, then discards it.", file=out)
                print("", file=out)
                print("  SOLUTION B: mint a token from the browser console:", file=out)
                print("     fetch('/api/v1/tokens', {", file=out)
                print("       method: 'POST',", file=out)
                print("       headers: {'Content-Type':'application/json',", file=out)
                print("                 'CSRF-Token': window.init.csrfNonce},", file=out)
                print("       body: JSON.stringify({expiration:'2026-12-31'})", file=out)
                print("     }).then(r=>r.json()).then(d=>console.log(d.data.value))", file=out)
                print("  Then: export PARVSEC_CTF_TOKEN=<printed token>", file=out)
                print("", file=out)
                print("  NOTE: CF blocks even API-token-authed requests. You need a fresh", file=out)
                print("  cf_clearance for EVERY API call. Solution A handles this; Solution B", file=out)
                print("  alone is NOT enough for CF-protected platforms.", file=out)
        except Exception:
            pass

    # When the primary URL misses all known adapters AND it looks like a frontend
    # (no api. prefix), try api.{host} as a fallback before custom probing.
    # Many CTF platforms split frontend (SPA) and API into separate subdomains.
    # Also try when CF blocks the primary -- the api subdomain might NOT be behind CF.
    if not found:
        from urllib.parse import urlparse
        parsed = urlparse(base)
        host = parsed.hostname or ""
        if not host.startswith("api."):
            api_base = f"{parsed.scheme}://api.{host}"
            if parsed.port:
                api_base += f":{parsed.port}"
            print(f"ctf-session: primary URL missed known adapters. Trying api subdomain: {api_base}", file=out)
            for name, spec in DISCOVERY.items():
                headers_api = {"User-Agent": UA, "Accept": "application/json"}
                if tok:
                    headers_api["Authorization"] = f"Bearer {tok}"
                try:
                    r_api = requests.get(api_base + spec["probe"], cookies=jar,
                                         headers=headers_api, timeout=15, allow_redirects=False)
                    ct_api = r_api.headers.get("content-type", "")
                    if r_api.status_code in (200, 401, 403) and "json" in ct_api:
                        found = name
                        base = api_base  # switch to the API base for all subsequent calls
                        if cf_blocked:
                            cf_blocked = False  # API subdomain is reachable without CF
                            print(f"ctf-session: api subdomain bypasses Cloudflare! Switching to {api_base}", file=out)
                        print(f"ctf-session: fingerprint -> {name} (via api subdomain: "
                              f"{api_base}{spec['probe']} = {r_api.status_code})", file=out)
                        for k, v in spec.items():
                            if k != "probe":
                                print(f"  {k}: {v}", file=out)
                        break
                except Exception:
                    continue

    # Browser fallback: when CF blocks everything and api subdomain also failed,
    # try headless Chromium to solve the CF challenge from inside a real browser.
    browser_result = None
    if cf_blocked and not found:
        browser_result = _browser_bypass_cf(original_base, jar, out)
        if browser_result:
            cf_blocked = False
            browser_platform = browser_result.get("platform")
            if browser_platform and browser_platform in DISCOVERY:
                found = browser_platform
                print(f"ctf-session: browser identified platform as {found}", file=out)
                spec = DISCOVERY[found]
                for k, v in spec.items():
                    if k != "probe":
                        print(f"  {k}: {v}", file=out)
            elif browser_platform:
                # custom or unrecognized platform, but we're past CF now
                print(f"ctf-session: browser got past CF but platform is "
                      f"{browser_platform} (not a stock adapter)", file=out)
            # Save browser state for browser-fetch if needed
            if browser_result.get("browser_state"):
                state_dir = os.environ.get("PARVSEC_CTF_STATE_DIR", "")
                if state_dir:
                    state_file = Path(state_dir) / "browser-state.json"
                    try:
                        state_file.parent.mkdir(parents=True, exist_ok=True)
                        state_file.write_text(json.dumps(
                            browser_result["browser_state"]))
                        try:
                            os.chmod(state_file, 0o600)
                        except OSError:
                            pass
                        print(f"ctf-session: browser state saved to "
                              f"{state_file}", file=out)
                    except Exception:
                        pass

    custom_hits = []
    if not found and not cf_blocked:
        # Auto-discover custom platform by probing common endpoints.
        # SPA catch-all detection: fetch root page first and compare probe
        # response bodies against it. If a probe returns the exact same body
        # as root (common with Angular/React/Vue SPAs that serve index.html
        # for all routes), it's a catch-all, not a real endpoint.
        root_body = None
        try:
            r_root = requests.get(base + "/", headers={"User-Agent": UA},
                                   cookies=jar, timeout=10)
            if r_root.status_code == 200:
                root_body = r_root.text
        except Exception:
            pass

        print("ctf-session: not a stock CTFd/rCTF. Probing custom platform...", file=out)
        spa_caught = 0
        for ep in ("/challenge", "/challenges", "/auth/login", "/auth/refresh",
                    "/challenge/submit", "/team", "/leaderboard", "/flag/submit",
                    "/api/challenges", "/api/challenge", "/graphql"):
            try:
                r = requests.get(base + ep, headers={"User-Agent": UA, "Accept": "application/json"},
                                 cookies=jar, timeout=10, allow_redirects=False)
                if r.status_code not in (404,):
                    # SPA catch-all filter: if the response body is identical to
                    # the root page (within first 2000 chars), it's the SPA shell
                    # serving index.html for every route, not a real endpoint.
                    if (root_body and r.status_code == 200
                            and r.text[:2000] == root_body[:2000]
                            and "json" not in r.headers.get("content-type", "")):
                        spa_caught += 1
                        continue
                    custom_hits.append(f"  {r.status_code}  {ep}")
            except Exception:
                pass
        if spa_caught > 0:
            print(f"ctf-session: filtered {spa_caught} SPA catch-all route(s) "
                  f"(identical to root page)", file=out)
        if custom_hits:
            print(f"ctf-session: CUSTOM platform at {base}. Active endpoints found:", file=out)
            for h in custom_hits:
                print(h, file=out)
            print("  Next steps:", file=out)
            print("  1. Read the SPA bundle for route templates (look for fetch/post/get calls).", file=out)
            print("  2. Use the 404/405/JSON oracle: 405 or JSON envelope = route EXISTS.", file=out)
            print("  3. Map list / detail / submit / auth-refresh routes.", file=out)
            print("  4. Submit a wrong flag to one cheap challenge to confirm the verdict format.", file=out)
            print("  5. Record the contract in state.json so a resume skips re-discovery.", file=out)
        else:
            print(f"ctf-session: no active endpoints found at {base}.", file=out)
            print("  The platform may require browser auth or may not be running yet.", file=out)

    # Emit machine-readable JSON when --json is set (consumed by orchestrator bootstrap)
    if getattr(a, "json", False):
        result = {
            "platform": found or "custom",
            "base_url": base,
            "known_adapter": found is not None,
            "cloudflare_waf": cf_blocked,
        }
        # When the api subdomain fallback fired, base != original_base.
        # Include the frontend URL so the orchestrator knows where the
        # human-facing login page lives (for cookie export guidance, etc.)
        if original_base != base:
            result["frontend_url"] = original_base
        if found and found in DISCOVERY:
            spec = DISCOVERY[found]
            result["api_contract"] = {k: v for k, v in spec.items() if k != "probe"}
        if custom_hits:
            result["custom_endpoints"] = [h.strip() for h in custom_hits]

        # CTFd enrichment: scrape ctf_name, user_mode, flag_format from the root page
        if found == "CTFd":
            try:
                headers_e = {"User-Agent": UA, "Accept": "text/html"}
                if ctfd_token:
                    headers_e["Authorization"] = f"Token {ctfd_token}"
                    headers_e["Content-Type"] = "application/json"
                r_html = requests.get(base + "/", cookies=jar, headers=headers_e,
                                      timeout=15, allow_redirects=True)
                if r_html.status_code == 200:
                    html = r_html.text
                    # CTF name from <title> or window.init.ctfName
                    m = re.search(r'<title>([^<]+)</title>', html)
                    if m:
                        result["ctf_name"] = m.group(1).strip()
                    # userMode from window.init
                    m = re.search(r"""['"]userMode['"]\s*:\s*['"](\w+)['"]""", html)
                    if m:
                        result["user_mode"] = m.group(1)  # "users" or "teams"
                    # csrfNonce (useful for session auth)
                    m = re.search(r"""['"]csrfNonce['"]\s*:\s*['"]([a-f0-9]{64})['"]""", html)
                    if m:
                        result["csrf_nonce"] = m.group(1)
            except Exception:
                pass  # enrichment is best-effort

        # Auth-blocker detection: OAuth, CAPTCHA, SSO that block programmatic login.
        # Skip for platforms with token-only auth (rCTF uses teamToken POST, no
        # login page needed). SPA bundles often contain recaptcha/hcaptcha JS for
        # their registration page, which triggers false positives on token-auth flows.
        #
        # When the api subdomain fallback fired, `base` was reassigned to the API
        # host. But auth_blockers live on the FRONTEND login page (the original URL),
        # not the API host's /login (which typically 404s). Use original_base here.
        _TOKEN_AUTH_PLATFORMS = {"rCTF"}  # auth is POST with a token, no browser login
        if found not in _TOKEN_AUTH_PLATFORMS:
            blocker_base = original_base if original_base != base else base
            auth_blockers = detect_auth_blockers(blocker_base, jar, requests)
            if auth_blockers:
                result["auth_blockers"] = auth_blockers

        # Browser fallback results (when browser got past CF)
        if browser_result:
            result["browser_auth_used"] = True
            if browser_result.get("minted_token"):
                result["browser_minted_token"] = browser_result["minted_token"]
            result["browser_transport_required"] = browser_result.get(
                "browser_transport_required", False)
            if browser_result.get("api_probes"):
                result["browser_api_probes"] = browser_result["api_probes"]
            # CTFd enrichment from browser HTML (curl couldn't reach it)
            if found == "CTFd" and browser_result.get("html"):
                html = browser_result["html"]
                m = re.search(r'<title>([^<]+)</title>', html)
                if m:
                    result["ctf_name"] = m.group(1).strip()
                m = re.search(
                    r"""['"]userMode['"]\s*:\s*['"](\w+)['"]""", html)
                if m:
                    result["user_mode"] = m.group(1)
                if browser_result.get("csrf_nonce"):
                    result["csrf_nonce"] = browser_result["csrf_nonce"]

        print(json.dumps(result))

    return 0


# ---- Cookie hygiene -------------------------------------------------------
# Bot-detection cookies must NEVER be stored in or sent from the jar.
# They are browser-specific, expire fast, and reuse can trigger WAF bans.
# This is the same set as _COOKIE_DENYLIST_EARLY (defined near the top for
# write_jar), aliased here for the public filter_cookies API.
COOKIE_DENYLIST = _COOKIE_DENYLIST_EARLY


def filter_cookies(jar: dict, *, keep_cf_clearance: bool = False) -> dict:
    """Strip bot-detection and tracking cookies from a jar dict.
    Returns a new dict containing only auth-relevant cookies.

    keep_cf_clearance: when True, preserves cf_clearance for one-time use
    (e.g. to reach a CF-protected API long enough to mint an API token).
    The stored jar still strips it -- this flag only affects the returned dict.
    """
    skip = COOKIE_DENYLIST
    if keep_cf_clearance:
        skip = skip - {"cf_clearance"}
    return {k: v for k, v in jar.items()
            if k not in skip
            and not any(k.startswith(prefix) for prefix in
                        ("__cf", "_cf", "incap_ses_", "visid_incap_", "__ddg"))
            or (keep_cf_clearance and k == "cf_clearance")}


# ---- CSRF nonce extraction (CTFd-specific) --------------------------------
def extract_csrf_nonce(base_url: str, jar: dict) -> str | None:
    """Scrape window.init.csrfNonce from any authed CTFd page.
    Returns the nonce string, or None if extraction failed.
    The nonce is STABLE per session - scrape once, re-scrape only on 403.
    Caller is responsible for cookie hygiene -- this function sends whatever
    cookies it receives (so pass pre-filtered dicts)."""
    requests = _requests()
    try:
        r = requests.get(base_url + "/challenges", cookies=jar,
                         headers={"User-Agent": UA}, timeout=20)
        if r.status_code != 200:
            return None
        # CTFd embeds: 'csrfNonce': '<hex64>'  in window.init = {...}
        m = re.search(r"""['"]csrfNonce['"]\s*:\s*['"]([a-f0-9]{64})['"]""", r.text)
        if m:
            return m.group(1)
        # Fallback: look for <meta name="csrf-token"> (some CTFd themes)
        m = re.search(r'<meta\s+name=["\']csrf-token["\']\s+content=["\']([^"\']+)["\']', r.text)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


# ---- Session-to-token upgrade (CTFd) --------------------------------------
def mint_ctfd_token(base_url: str, jar: dict, csrf_nonce: str,
                    expiration_days: int = 30) -> str | None:
    """Mint a CTFd API token from a session cookie. Returns the token string
    (e.g. 'ctfd_<64hex>') or None on failure.

    An API token is better than a session for automation:
    - No CSRF nonce needed (token auth bypasses CSRF)
    - Longer-lived (user-set expiration vs. session idle timeout)
    - No cookie management (just an Authorization header)

    Caller is responsible for cookie hygiene -- this function sends whatever
    cookies it receives. For CF-protected platforms, pass cookies with
    cf_clearance preserved (one-time use for the minting request).
    """
    requests = _requests()
    clean = jar  # Caller pre-filters; we send as-is
    from datetime import datetime, timedelta
    exp_date = (datetime.utcnow() + timedelta(days=expiration_days)).strftime("%Y-%m-%d")
    try:
        r = requests.post(
            base_url + "/api/v1/tokens",
            json={"expiration": exp_date},
            cookies=clean,
            headers={
                "User-Agent": UA,
                "Content-Type": "application/json",
                "CSRF-Token": csrf_nonce,
            },
            timeout=20,
        )
        if r.status_code == 200:
            data = r.json()
            token_val = data.get("data", {}).get("value")
            if token_val:
                return token_val
    except Exception:
        pass
    return None


# ---- ingest: import cookies from browser capture --------------------------
def cmd_ingest(a) -> int:
    """Import a raw cookie string from browser capture into a clean jar file.
    Strips bot-detection cookies, writes chmod 600."""
    raw = a.cookies
    if not raw:
        # Try reading from stdin
        if not sys.stdin.isatty():
            raw = sys.stdin.read().strip()
    if not raw:
        print("ctf-session: no cookies provided (pass --cookies or pipe to stdin)",
              file=sys.stderr)
        return 1

    # Parse the raw cookie string
    jar: dict[str, str] = {}
    for part in re.split(r"[;\n\r]+", raw):
        part = part.strip()
        if "=" in part:
            n, v = part.split("=", 1)
            n = n.strip()
            if n:
                jar[n] = v.strip()

    # Apply cookie hygiene
    clean = filter_cookies(jar)
    removed = set(jar.keys()) - set(clean.keys())

    if removed:
        print(f"ctf-session: stripped {len(removed)} bot-detection cookie(s): "
              f"{', '.join(sorted(removed))}", file=sys.stderr)

    if not clean:
        print("ctf-session: no auth-relevant cookies remain after filtering",
              file=sys.stderr)
        return 1

    write_jar(a.jar, clean)
    print(f"ctf-session: wrote {len(clean)} cookie(s) to {a.jar}", file=sys.stderr)

    # If this looks like CTFd and --upgrade-token is set, try to mint an API token
    if a.upgrade_token and clean.get("session"):
        base = a.base.rstrip("/") if a.base else ""
        if base:
            print("ctf-session: attempting session-to-token upgrade...", file=sys.stderr)
            # Use ALL original cookies (including cf_clearance) for the upgrade request
            # only. cf_clearance is needed to reach CF-protected CTFd APIs.
            # It is NOT stored in the jar -- only used transiently here.
            upgrade_cookies = filter_cookies(jar, keep_cf_clearance=True)
            nonce = extract_csrf_nonce(base, upgrade_cookies)
            if nonce:
                token = mint_ctfd_token(base, upgrade_cookies, nonce)
                if token:
                    print(f"ctf-session: minted API token (expires in 30 days)",
                          file=sys.stderr)
                    print(token)  # stdout: the token for capture
                    return 0
                else:
                    print("ctf-session: token mint failed (POST /api/v1/tokens rejected); "
                          "using session auth", file=sys.stderr)
            else:
                print("ctf-session: could not extract CSRF nonce (Cloudflare may be "
                      "blocking); using session auth", file=sys.stderr)

    # Print the session cookie name for capture
    for name in ("session", "token", "accessToken"):
        if name in clean:
            print(clean[name])
            return 0
    # Fallback: print first cookie value
    print(next(iter(clean.values())))
    return 0


# ---- upgrade: upgrade a session to an API token --------------------------
def cmd_upgrade(a) -> int:
    """Given an existing CTFd session jar, mint an API token and print it.
    The jar is NOT modified - the caller decides whether to switch auth models."""
    jar = read_jar(a.jar)
    clean = filter_cookies(jar)
    if not clean.get("session"):
        print("ctf-session: no 'session' cookie in jar; upgrade only works with CTFd sessions",
              file=sys.stderr)
        return 1

    base = a.base.rstrip("/")
    nonce = extract_csrf_nonce(base, clean)
    if not nonce:
        print("ctf-session: could not extract CSRF nonce from CTFd", file=sys.stderr)
        return 1

    token = mint_ctfd_token(base, clean, nonce, expiration_days=a.expiration_days)
    if not token:
        print("ctf-session: POST /api/v1/tokens failed; session may lack token-minting permission",
              file=sys.stderr)
        return 1

    print(f"ctf-session: minted API token (expires in {a.expiration_days} days)", file=sys.stderr)
    print(token)  # stdout for capture
    return 0


def cmd_browser_fetch(a) -> int:
    """Make an HTTP request via headless Chromium browser context.

    Used when the target platform requires browser transport (Cloudflare blocks
    all curl requests, even with a valid API token). Restores browser state
    from --state-dir, navigates to the origin to pass any CF challenge, then
    makes the actual request via page.evaluate(fetch()). Returns the response
    as JSON on stdout.

    This is intentionally slow (~3-5s per call due to browser startup). For
    high-throughput needs, a persistent browser server (Layer 3) would replace
    this, but per-request launch is correct and simple for CTF workloads
    (typically <100 API calls per run).
    """
    sync_pw, eng = _resolve_browser_engine(sys.stderr)
    if sync_pw is None:
        print("ctf-session: browser engine required for browser-fetch. "
              "Install: pip install patchright && patchright install chromium",
              file=sys.stderr)
        return 1

    state_dir = Path(a.state_dir)
    state_file = state_dir / "browser-state.json"
    state: dict = {}
    if state_file.exists():
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
        except Exception:
            pass

    method = a.method.upper()
    body = a.body if getattr(a, "body", None) else None
    extra_headers: dict = {}
    if getattr(a, "headers", None):
        try:
            extra_headers = json.loads(a.headers)
        except Exception:
            print(f"ctf-session: --headers is not valid JSON: {a.headers}",
                  file=sys.stderr)
            return 1

    # Headed mode is needed for Turnstile-protected platforms. The
    # state-dir flag --headed (or absence of cf_clearance in state)
    # determines which mode to try. Default: headed for safety.
    use_headed = not getattr(a, "headless", False)

    try:
        with sync_pw() as p:
            try:
                browser = p.chromium.launch(headless=not use_headed)
            except Exception:
                browser = p.chromium.launch(headless=True)

            context = browser.new_context(
                viewport={"width": 1920, "height": 1080},
            )

            # Restore cookies from saved state
            if state.get("cookies"):
                try:
                    context.add_cookies(state["cookies"])
                except Exception:
                    pass

            page = context.new_page()

            # Navigate to the origin to pass CF challenge
            from urllib.parse import urlparse as _urlparse_bf
            parsed = _urlparse_bf(a.url)
            origin = f"{parsed.scheme}://{parsed.netloc}"

            try:
                page.goto(origin, wait_until="domcontentloaded",
                          timeout=30000)
            except Exception as exc:
                print(f"ctf-session: browser-fetch navigation failed: "
                      f"{exc}", file=sys.stderr)
                browser.close()
                return 2

            # Wait for CF if needed
            max_wait = 30 if use_headed else 15
            waited = 0
            while waited < max_wait:
                title = page.title()
                if "just a moment" not in title.lower():
                    break
                page.wait_for_timeout(1000)
                waited += 1

            # Restore localStorage
            if state.get("local_storage"):
                for key, value in state["local_storage"].items():
                    try:
                        page.evaluate(
                            f"localStorage.setItem({json.dumps(key)}, "
                            f"{json.dumps(value)})")
                    except Exception:
                        pass

            # Build fetch options
            merged_headers = {"Accept": "application/json"}
            merged_headers.update(extra_headers)
            headers_js = json.dumps(merged_headers)

            fetch_parts = [f"method: {json.dumps(method)}",
                           f"headers: {headers_js}"]
            if body:
                fetch_parts.append(f"body: {json.dumps(body)}")

            fetch_opts = ", ".join(fetch_parts)
            url_js = json.dumps(a.url)

            response = page.evaluate(
                f"""async () => {{
                try {{
                    const r = await fetch({url_js}, {{{fetch_opts}}});
                    const headers = {{}};
                    r.headers.forEach((v, k) => {{ headers[k] = v; }});
                    let body = '';
                    try {{ body = await r.text(); }} catch {{}}
                    return {{status: r.status, headers: headers, body: body}};
                }} catch(e) {{
                    return {{error: e.message}};
                }}
            }}"""
            )

            # Save updated cookies back to state
            updated_state = {
                "cookies": context.cookies(),
                "local_storage": state.get("local_storage", {}),
            }
            try:
                state_dir.mkdir(parents=True, exist_ok=True)
                state_file.write_text(json.dumps(updated_state),
                                      encoding="utf-8")
                try:
                    os.chmod(state_file, 0o600)
                except OSError:
                    pass
            except Exception:
                pass

            browser.close()

            if response and response.get("error"):
                print(f"ctf-session: browser-fetch error: "
                      f"{response['error']}", file=sys.stderr)
                return 2

            print(json.dumps(response))
            return 0

    except Exception as exc:
        print(f"ctf-session: browser-fetch failed: {exc}", file=sys.stderr)
        return 2


# ---- hint: the ONLY sanctioned way to spend points on a hint --------------
def _parse_hint_cost_from_state(state: dict) -> int | None:
    """Best-effort: read the hint cost from a state.json `api.hint` doc string.
    e.g. "POST /api/purchase-hint {level} (costs 1pt)" -> 1. Returns None if the
    doc string carries no explicit cost (cost then UNKNOWN => treated as paid)."""
    api = state.get("api") if isinstance(state, dict) else None
    doc = ""
    if isinstance(api, dict):
        doc = str(api.get("hint", "") or "")
    m = re.search(r"costs?\s+(\d+)\s*(?:pt|point)", doc, re.IGNORECASE)
    if m:
        return int(m.group(1))
    m = re.search(r"\bfree\b", doc, re.IGNORECASE)
    if m:
        return 0
    return None


def _hint_approved(level: str, state: dict, approve_flag: bool) -> bool:
    """A hint level is approved iff: --approve on this call, OR the level id is in
    state['approved_hints'], OR it is in PARVSEC_CTF_APPROVED_HINTS."""
    if approve_flag:
        return True
    ids: set[str] = set()
    for v in (state.get("approved_hints", []) or []):
        s = str(v)
        ids.add(s.split(":")[-1] if ":" in s else s)
    env = os.environ.get("PARVSEC_CTF_APPROVED_HINTS", "")
    ids |= {s.strip() for s in env.split(",") if s.strip()}
    return str(level) in ids


def cmd_hint(a) -> int:
    """Buy a hint - FAIL-CLOSED. This is the ONLY sanctioned hint-spend path;
    raw `POST /purchase-hint` / `POST /api/v1/unlocks` from an agent is forbidden.

    Decision (before ANY spending HTTP call):
      cost = --cost if given, else parsed from state.api.hint, else UNKNOWN.
      cost == 0            -> FREE, proceed to POST.
      cost > 0 or UNKNOWN  -> PAID (unknown is treated as paid, fail-closed).
                              proceed ONLY if the level is human-approved; else
                              write pending_decision to state, print BLOCKED, exit 3,
                              and make NO HTTP call.
    Exit codes: 0 = hint fetched (free or approved) | 3 = BLOCKED (paid, unapproved)
                | 2 = operational error (bad args / network)."""
    state: dict = {}
    if a.state and Path(a.state).exists():
        try:
            state = json.loads(Path(a.state).read_text(encoding="utf-8"))
        except Exception:
            state = {}

    cost = a.cost if a.cost is not None else _parse_hint_cost_from_state(state)
    level = str(a.level)

    if cost == 0:
        pass  # free - fall through to POST
    else:
        # PAID or UNKNOWN(=paid). Require approval.
        if not _hint_approved(level, state, a.approve):
            cost_label = "UNKNOWN (treated as PAID)" if cost is None else f"PAID (cost {cost})"
            print(f"BLOCKED: hint for level {level} is {cost_label} with no operator "
                  f"approval. No purchase was made. PARK and ask the operator, or "
                  f"re-run with --approve / add {level} to state.approved_hints.",
                  file=sys.stderr)
            # Write pending_decision so the dashboard + operator see the ask.
            if a.state:
                try:
                    state["pending_decision"] = {
                        "type": "hint_approval",
                        "question": f"Unlock paid hint for level {level}"
                                    + (f" (cost {cost})" if cost else " (cost unknown)")
                                    + "?",
                        "options": ["approve", "skip"],
                        "challenge": level,
                        "asked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    }
                    Path(a.state).write_text(json.dumps(state, indent=2), encoding="utf-8")
                except Exception as exc:
                    print(f"ctf-session: (could not write pending_decision: {exc})", file=sys.stderr)
            return 3

    # Approved or free: perform the actual hint request the caller specified.
    if not a.url:
        print("ctf-session: hint approved but no --url given to fetch it; "
              "pass the hint endpoint URL to complete the purchase.", file=sys.stderr)
        return 2
    requests = _requests()
    jar = read_jar(a.jar) if a.jar else {}
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if a.headers:
        try:
            headers.update(json.loads(a.headers))
        except Exception:
            print(f"ctf-session: --headers not valid JSON: {a.headers}", file=sys.stderr)
            return 2
    body = json.loads(a.body) if a.body else None
    try:
        r = requests.request(a.method.upper(), a.url, cookies=jar, headers=headers,
                             json=body, timeout=25)
    except Exception as exc:
        print(f"ctf-session: hint request failed: {exc}", file=sys.stderr)
        return 2
    # Record the approved spend durably (accounting the old flow got wrong).
    if a.state and cost:
        try:
            hu = state.setdefault("hints_used", [])
            if a.level not in hu and str(a.level) not in [str(x) for x in hu]:
                hu.append(a.level)
            state.pop("pending_decision", None)
            Path(a.state).write_text(json.dumps(state, indent=2), encoding="utf-8")
        except Exception:
            pass
    print(getattr(r, "text", "") or "")
    return 0 if 200 <= r.status_code < 300 else 2


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="ctf-session.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pt = sub.add_parser("token")
    pt.add_argument("--jar", required=True)
    pt.add_argument("--refresh-url", default="")
    pt.add_argument("--auth-model", choices=["auto", "jwt-bearer", "session-cookie"],
                    default="auto")
    pt.add_argument("--token-cookie", default="token")
    pt.add_argument("--csrf-cookie", default="csrf-token")
    pt.add_argument("--min-ttl", type=int, default=120)
    pt.add_argument("--origin", default="")
    pt.add_argument("--refresh-lock", default="",
                    help="if this lock file exists, a browser owns session rotation - "
                         "do NOT refresh here (avoids refreshToken reuse-revoke); ride the "
                         "current token if valid, else exit 2 and wait for release.")
    pt.set_defaults(func=cmd_token)

    pc = sub.add_parser("check")
    pc.add_argument("--jar", required=True)
    pc.add_argument("--auth-url", required=True)
    pc.add_argument("--token-cookie", default="token")
    pc.add_argument("--json", action="store_true",
                    help="accepted for CLI uniformity (check always outputs JSON)")
    pc.set_defaults(func=cmd_check)

    pd = sub.add_parser("discover")
    pd.add_argument("--base", required=True)
    pd.add_argument("--jar", default="")
    pd.add_argument("--json", action="store_true",
                    help="emit machine-readable JSON instead of human text")
    pd.set_defaults(func=cmd_discover)

    pi = sub.add_parser("ingest",
                        help="import raw browser cookies into a clean jar file")
    pi.add_argument("--jar", required=True, help="output jar file path")
    pi.add_argument("--cookies", default="",
                    help="raw cookie string (Cookie header value); or pipe to stdin")
    pi.add_argument("--base", default="",
                    help="platform base URL (needed for --upgrade-token)")
    pi.add_argument("--upgrade-token", action="store_true",
                    help="attempt to mint a CTFd API token from the session")
    pi.set_defaults(func=cmd_ingest)

    pu = sub.add_parser("upgrade",
                        help="mint a CTFd API token from an existing session jar")
    pu.add_argument("--jar", required=True, help="existing session jar file")
    pu.add_argument("--base", required=True, help="CTFd base URL")
    pu.add_argument("--expiration-days", type=int, default=30,
                    help="token expiration in days (default: 30)")
    pu.set_defaults(func=cmd_upgrade)

    ph = sub.add_parser("hint",
                        help="FAIL-CLOSED hint purchase - the ONLY sanctioned "
                             "hint-spend path. Paid/unknown-cost hints require "
                             "operator approval or they are blocked (exit 3).")
    ph.add_argument("--level", required=True, help="level/challenge id the hint is for")
    ph.add_argument("--state", default="", help="state.json (reads api.hint cost + "
                    "approved_hints; writes pending_decision on block)")
    ph.add_argument("--cost", type=int, default=None,
                    help="explicit hint cost. 0=free. Omit => parse from state, "
                    "else UNKNOWN => treated as PAID (fail-closed).")
    ph.add_argument("--approve", action="store_true",
                    help="operator approval for THIS paid hint on this call")
    ph.add_argument("--url", default="", help="hint endpoint URL (called only if approved/free)")
    ph.add_argument("--method", default="POST")
    ph.add_argument("--body", default="", help="request body as JSON")
    ph.add_argument("--headers", default="", help="extra headers as JSON")
    ph.add_argument("--jar", default="", help="cookie jar for the request")
    ph.set_defaults(func=cmd_hint)

    pb = sub.add_parser("browser-fetch",
                        help="make an HTTP request via headless browser "
                             "(for CF-protected platforms)")
    pb.add_argument("--url", required=True,
                    help="full URL to fetch (including path)")
    pb.add_argument("--method", default="GET",
                    help="HTTP method (default: GET)")
    pb.add_argument("--state-dir", required=True,
                    help="directory for persistent browser state "
                         "(cookies, localStorage)")
    pb.add_argument("--body", default="",
                    help="request body (JSON string)")
    pb.add_argument("--headers", default="",
                    help="extra headers as JSON object")
    pb.set_defaults(func=cmd_browser_fetch)

    a = ap.parse_args(argv[1:])
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
