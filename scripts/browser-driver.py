#!/usr/bin/env python3
"""browser-driver.py - a headless browser the CTF and blackbox lanes can drive.

Some targets only yield to a real browser: client-side-rendered SPAs, DOM-XSS,
postMessage flows, and web CTF challenges whose logic (or flag) lives in JS the
server never emits. The reviewer/solver subagents cannot hold browser tools, but
they can call this script through their existing `python3` permission, so it is
their hands on a page: render it after JS runs, click/fill/submit a sequence, and
read back the resulting DOM/text (where a flag or a rendered response lives).

Uses Playwright driving the system Chrome (channel="chrome"), headless. Optional
cookie jar for authenticated CTF platforms. Read-mostly by default; `run` performs
only the interaction steps you pass.

Subcommands:
    render URL [--cookie-jar JAR] [--wait-selector SEL] [--wait-ms N] [--html] [--grep RE]
    run    URL --steps STEPS.json [--cookie-jar JAR] [--grep RE]
    shot   URL --out PNG [--cookie-jar JAR]
    domxss URL [--payloads JSON] [--param q] [--cookie-jar JAR] [--timeout N]

STEPS.json is a list of single-key ops, executed in order:
    [{"fill": ["#user", "admin"]}, {"click": "button[type=submit]"},
     {"waitfor": ".result"}, {"wait": 500}, {"press": "Enter"},
     {"type": "cmd\n"},  # types text (e.g. into an xterm.js terminal)
     {"goto": "https://.../next"}, {"eval": "document.title"},
     {"upload": ["#file-input", "/path/to/file"]},
     {"select": ["#dropdown", "value"]},
     {"check": "#checkbox"}, {"uncheck": "#checkbox"},
     {"screenshot": "/tmp/mid-flow.png"},
     {"assert_url": "contains-string"},
     {"assert_text": ["selector", "expected-text"]},
     {"hover": "selector"}, {"scroll": 500},
     {"network_on": "/tmp/capture.json"}, {"network_off": true}]
`run` prints the final page text (and any `eval` results), so a solver can grep a
flag out of what the interaction produced.

`--dump-cookies FILE` writes the browser context's cookies (as a Cookie header)
AFTER the steps run, MINUS Cloudflare cookies (cf_clearance/__cf_bm/...), which
are never persisted. Critical for authenticated CTF platforms whose frontend
silently rotates the session on page load: dump then reload your direct-API jar so
both clients share the SAME rotated session, instead of the browser rotating the
token out from under your `requests` calls (which triggers a session-wide revoke).

`--hold-refresh-lock FILE` creates a lock for the browser session's lifetime. Give
the SAME path to `ctf-session.py token --refresh-lock FILE` and it will NOT refresh
while the browser holds it - the browser owns session rotation during that window,
so the two never both spend the rotating refreshToken (which trips reuse-detection
and revokes the whole family). Release is automatic on exit.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
      "(KHTML, like Gecko) Version/26.0.1 Safari/605.1.15")


def _domain(url: str) -> str:
    m = re.match(r"https?://([^/:]+)", url)
    host = m.group(1) if m else ""
    # cookie domain: strip leading label so a session cookie set on the apex applies
    parts = host.split(".")
    return "." + ".".join(parts[-2:]) if len(parts) >= 2 else host


def _cookies(jar: str, url: str):
    raw = Path(jar).read_text(encoding="utf-8").strip()
    dom = _domain(url)
    out = []
    if "\t" in raw:  # Netscape
        for line in raw.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            f = line.split("\t")
            if len(f) >= 7:
                out.append({"name": f[5], "value": f[6], "domain": f[0] or dom, "path": f[3] or "/"})
    else:
        for part in raw.split("; "):
            if "=" in part:
                n, v = part.split("=", 1)
                out.append({"name": n, "value": v, "domain": dom, "path": "/"})
    return out


# Cloudflare bot-management cookies must NEVER be persisted into the jar: reusing
# cf_clearance from a headless dump is exactly the bot-detection-bypass the rules
# forbid, and it contaminates a jar that direct-API clients then replay. The
# browser re-acquires these on every page load, so we strip them on the way OUT.
_CF_STRIP = {"cf_clearance", "__cf_bm", "cf_ob_info", "__cf_ob_info", "__cflb", "cf_use_ob"}


def _is_cf_cookie(name: str) -> bool:
    return name in _CF_STRIP or name.startswith("cf_chl") or name.startswith("__cf")


def _dump_cookies(ctx, path):
    """Write the browser context's current cookies to `path` as a Cookie header,
    so a direct-API client can pick up any tokens the page rotated - MINUS the
    Cloudflare cookies (cf_clearance etc.), which we never persist."""
    try:
        kept, dropped = [], []
        for c in ctx.cookies():
            if _is_cf_cookie(c["name"]):
                dropped.append(c["name"])
            else:
                kept.append(f"{c['name']}={c['value']}")
        Path(path).write_text("; ".join(kept), encoding="utf-8")
        msg = f"browser-driver: dumped {len(kept)} cookies -> {path}"
        if dropped:
            msg += f" (stripped Cloudflare: {','.join(sorted(set(dropped)))})"
        print(msg)
    except Exception as exc:
        print(f"browser-driver: cookie dump failed: {exc}", file=sys.stderr)


def _launch(p, cookie_jar, url):
    browser = p.chromium.launch(channel="chrome", headless=True)
    # accept_downloads=False so a server that answers a PAGE request with an
    # attachment/octet-stream body (a 403 error served as a file) surfaces as a
    # clear navigation error instead of silently starting a download.
    ctx = browser.new_context(user_agent=UA, accept_downloads=False)
    if cookie_jar:
        try:
            ctx.add_cookies(_cookies(cookie_jar, url))
        except Exception as exc:
            print(f"browser-driver: cookie load failed: {exc}", file=sys.stderr)
    return browser, ctx


def _goto(page, url, timeout):
    """Navigate, turning Playwright's 'Download is starting' abort into a clear
    diagnostic. A server that answers a page request with an attachment /
    octet-stream body (common when a 403/error is served as a file) makes
    Playwright abort navigation with that error - it is almost always an auth or
    instance-ownership failure, not a real download."""
    try:
        page.goto(url, wait_until="networkidle", timeout=timeout)
    except Exception as exc:
        if "Download is starting" in str(exc):
            print(f"browser-driver: {url} returned an attachment/download disposition "
                  f"(a 403/error body served as octet-stream - likely not authorized, or "
                  f"the instance-ownership check failed after session rotation), not a "
                  f"renderable page.", file=sys.stderr)
        raise


def _finish(page, grep):
    text = page.inner_text("body")
    print(f"URL: {page.url}")
    print(f"TITLE: {page.title()}")
    if grep:
        hits = re.findall(grep, text)
        print(f"GREP {grep!r}: {len(hits)} hit(s)")
        for h in hits[:20]:
            print("  MATCH:", h)
    return text


def cmd_render(a) -> int:
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser, ctx = _launch(p, a.cookie_jar, a.url)
        page = ctx.new_page()
        _goto(page, a.url, a.timeout)
        if a.wait_selector:
            try:
                page.wait_for_selector(a.wait_selector, timeout=15000)
            except Exception:
                pass
        if a.wait_ms:
            page.wait_for_timeout(a.wait_ms)
        text = _finish(page, a.grep)
        if a.html:
            print("=== HTML ===")
            print(page.content()[:20000])
        elif not a.grep:
            print("=== BODY TEXT ===")
            print(text[:8000])
        if a.dump_cookies:
            _dump_cookies(ctx, a.dump_cookies)
        browser.close()
    return 0


def cmd_run(a) -> int:
    from playwright.sync_api import sync_playwright
    steps = json.loads(Path(a.steps).read_text(encoding="utf-8"))
    with sync_playwright() as p:
        browser, ctx = _launch(p, a.cookie_jar, a.url)
        page = ctx.new_page()
        _goto(page, a.url, a.timeout)
        # network capture state (populated by network_on, flushed by network_off)
        _net_capture_file = None
        _net_captured = []

        def _on_net_request(req):
            _net_captured.append({"url": req.url, "method": req.method,
                                  "request_headers": dict(req.headers)})

        def _on_net_response(resp):
            # match response back to the last request entry with the same url
            for entry in reversed(_net_captured):
                if entry["url"] == resp.url and "status" not in entry:
                    entry["status"] = resp.status
                    entry["response_headers"] = dict(resp.headers)
                    try:
                        body = resp.body().decode("utf-8", errors="replace")
                    except Exception:
                        body = ""
                    entry["body_excerpt"] = body[:2000]
                    break

        for step in steps:
            (op, val), = step.items()
            try:
                if op == "click": page.click(val, timeout=10000)
                elif op == "fill": page.fill(val[0], val[1], timeout=10000)
                elif op == "press": page.keyboard.press(val)
                elif op == "type": page.keyboard.type(val, delay=20)
                elif op == "waitfor": page.wait_for_selector(val, timeout=15000)
                elif op == "wait": page.wait_for_timeout(int(val))
                elif op == "goto": page.goto(val, wait_until="networkidle", timeout=a.timeout)
                elif op == "eval": print(f"EVAL {val!r} ->", page.evaluate(val))
                elif op == "upload": page.locator(val[0]).set_input_files(val[1])
                elif op == "select": page.locator(val[0]).select_option(val[1])
                elif op == "check": page.locator(val).check()
                elif op == "uncheck": page.locator(val).uncheck()
                elif op == "screenshot": page.screenshot(path=val, full_page=True); print(f"browser-driver: mid-flow screenshot -> {val}")
                elif op == "assert_url":
                    cur = page.url
                    ok = val in cur
                    print(f"ASSERT_URL {'PASS' if ok else 'FAIL'}: {val!r} {'found' if ok else 'not found'} in {cur}")
                elif op == "assert_text":
                    el_text = page.locator(val[0]).inner_text(timeout=10000)
                    ok = val[1] in el_text
                    print(f"ASSERT_TEXT {'PASS' if ok else 'FAIL'}: {val[1]!r} {'found' if ok else 'not found'} in {val[0]}")
                elif op == "hover": page.hover(val, timeout=10000)
                elif op == "scroll": page.evaluate(f"window.scrollBy(0, {int(val)})")
                elif op == "network_on":
                    # Remove any prior listeners to prevent duplicates
                    if _net_capture_file is not None:
                        try:
                            page.remove_listener("request", _on_net_request)
                            page.remove_listener("response", _on_net_response)
                        except Exception:
                            pass
                    _net_capture_file = val
                    _net_captured.clear()
                    page.on("request", _on_net_request)
                    page.on("response", _on_net_response)
                    print(f"browser-driver: network capture started -> {val}")
                elif op == "network_off":
                    try:
                        page.remove_listener("request", _on_net_request)
                        page.remove_listener("response", _on_net_response)
                    except Exception:
                        pass
                    if _net_capture_file:
                        Path(_net_capture_file).write_text(
                            json.dumps(_net_captured, indent=2), encoding="utf-8")
                        print(f"browser-driver: network capture stopped, {len(_net_captured)} requests -> {_net_capture_file}")
                    _net_capture_file = None
                else: print(f"browser-driver: unknown step {op!r}", file=sys.stderr)
            except Exception as exc:
                print(f"browser-driver: step {op}={val!r} failed: {exc}", file=sys.stderr)
        text = _finish(page, a.grep)
        if not a.grep:
            print("=== BODY TEXT (after steps) ===")
            print(text[:8000])
        if a.dump_cookies:
            _dump_cookies(ctx, a.dump_cookies)
        browser.close()
    return 0


def cmd_shot(a) -> int:
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser, ctx = _launch(p, a.cookie_jar, a.url)
        page = ctx.new_page()
        _goto(page, a.url, a.timeout)
        page.wait_for_timeout(1500)
        page.screenshot(path=a.out, full_page=True)
        print(f"browser-driver: screenshot -> {a.out}")
        browser.close()
    return 0


DEFAULT_PAYLOADS = [
    '<img src=x onerror=alert(1)>',
    '"><img src=x onerror=alert(1)>',
    "javascript:alert(1)",
    '<svg onload=alert(1)>',
    '"><svg/onload=alert(1)>',
]


def cmd_domxss(a) -> int:
    from playwright.sync_api import sync_playwright
    payloads = json.loads(a.payloads) if a.payloads else DEFAULT_PAYLOADS
    triggered = []

    with sync_playwright() as p:
        browser, ctx = _launch(p, a.cookie_jar, a.url)
        page = ctx.new_page()

        for payload in payloads:
            # build the target URL for this payload
            if a.param:
                # append or replace the query param
                parsed = urllib.parse.urlparse(a.url)
                qs = urllib.parse.parse_qs(parsed.query)
                qs[a.param] = [payload]
                new_query = urllib.parse.urlencode(qs, doseq=True)
                target = urllib.parse.urlunparse(parsed._replace(query=new_query))
            else:
                target = a.url.replace("PROBE", urllib.parse.quote(payload, safe=""))

            dialog_fired = False

            def on_dialog(dialog):
                nonlocal dialog_fired
                dialog_fired = True
                dialog.dismiss()

            page.on("dialog", on_dialog)
            try:
                page.goto(target, wait_until="domcontentloaded", timeout=a.timeout)
                # give JS a moment to fire any deferred alert
                page.wait_for_timeout(a.per_payload_timeout)
            except Exception:
                pass
            finally:
                try:
                    page.remove_listener("dialog", on_dialog)
                except Exception:
                    pass

            if dialog_fired:
                triggered.append(payload)

        browser.close()

    result = {
        "vulnerable": len(triggered) > 0,
        "triggered_payloads": triggered,
        "total_tested": len(payloads),
    }
    print(json.dumps(result, indent=2))
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="browser-driver.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("render", "run", "shot"):
        sp = sub.add_parser(name)
        sp.add_argument("url")
        sp.add_argument("--cookie-jar", default="")
        sp.add_argument("--grep", default="")
        sp.add_argument("--timeout", type=int, default=45000)
        sp.add_argument("--hold-refresh-lock", default="",
                        help="create this lock file for the duration of the browser "
                             "session so a concurrent ctf-session.py (given the same "
                             "--refresh-lock) will NOT refresh - the browser owns session "
                             "rotation while it runs, preventing refreshToken reuse-revoke.")
    # render-only opts
    r = sub.choices["render"]
    r.add_argument("--wait-selector", default=""); r.add_argument("--wait-ms", type=int, default=0)
    r.add_argument("--html", action="store_true")
    r.add_argument("--dump-cookies", default=""); r.set_defaults(func=cmd_render)
    # run opts
    ru = sub.choices["run"]; ru.add_argument("--steps", required=True)
    ru.add_argument("--dump-cookies", default=""); ru.set_defaults(func=cmd_run)
    # shot opts
    sh = sub.choices["shot"]; sh.add_argument("--out", required=True); sh.set_defaults(func=cmd_shot)
    # domxss opts
    dx = sub.add_parser("domxss")
    dx.add_argument("url")
    dx.add_argument("--payloads", default="",
                    help="JSON array of XSS payloads (default: built-in list)")
    dx.add_argument("--param", default="",
                    help="query param to inject into (otherwise replaces PROBE in URL)")
    dx.add_argument("--cookie-jar", default="")
    dx.add_argument("--timeout", type=int, default=10000)
    dx.add_argument("--per-payload-timeout", type=int, default=3000,
                    help="ms to wait for a dialog after each payload (default 3000)")
    dx.set_defaults(func=cmd_domxss)

    a = ap.parse_args(argv[1:])
    lock = getattr(a, "hold_refresh_lock", "")
    if lock:
        Path(lock).write_text(str(os.getpid()), encoding="utf-8")
        print(f"browser-driver: holding refresh-lock {lock} (ctf-session will not refresh)")
    try:
        return a.func(a)
    finally:
        if lock:
            try:
                Path(lock).unlink()
                print(f"browser-driver: released refresh-lock {lock}")
            except FileNotFoundError:
                pass


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
