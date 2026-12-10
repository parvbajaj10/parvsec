#!/usr/bin/env python3
"""recon-gen.py - recon target generators for the CTF and blackbox lanes.

Three pure generators/miners the agent can execute at scale (base Claude can only
suggest; parvsec actually fires the requests):

  * internal-hosts : candidate internal hostnames/URLs for SSRF allowlist guessing,
      derived from a challenge/target THEME + standard SRE naming conventions. This
      is the Chimera-stage-4 gap made systematic: the winning URL was
      `http://chimera-core.internal/`, which is `{theme}-core.internal` - guessable
      from the theme before spending a paid hint.
  * js-endpoints   : mine a JS bundle's TEXT for routes, absolute URLs, internal
      hostnames, and service-name tokens the server never emits in HTML.
  * source-paths   : a candidate source-disclosure / debug wordlist (app.py,
      server.js, .git/config, .env, backups, debug consoles) to probe.

All three are PURE (text in -> lines out), so they are fully unit-tested and the
agent pipes their output into curl / api/fetch / browser-driver itself.

Subcommands:
  internal-hosts --theme T [--roles a,b] [--tlds x,y] [--schemes http,gopher]
  js-endpoints   (--file F | --text STR | -)     # '-' reads stdin
  source-paths   [--lang py|js|any]
Exit: 0 ok, 2 usage error.
"""
from __future__ import annotations
import argparse, re, sys
from pathlib import Path

_DEF_ROLES = ["core", "api", "admin", "vault", "gateway", "svc", "service",
              "internal", "backend", "db", "cache", "auth", "metadata", "app"]
_DEF_TLDS = ["internal", "local", "svc", "svc.cluster.local", "cluster.local", "corp"]
# always-worth-trying SSRF metadata/loopback targets, theme-independent
_METADATA = [
    "http://169.254.169.254/latest/meta-data/",
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://100.100.100.200/latest/meta-data/",   # alibaba
    "http://localhost/", "http://127.0.0.1/", "http://[::1]/", "http://0.0.0.0/",
]


def _theme_tokens(theme: str) -> list[str]:
    toks = [t for t in re.split(r"[^a-z0-9]+", theme.lower()) if len(t) >= 2]
    # also the whole squashed theme (e.g. "project chimera" -> "projectchimera")
    squashed = re.sub(r"[^a-z0-9]+", "", theme.lower())
    if squashed and squashed not in toks:
        toks.append(squashed)
    return toks or [re.sub(r"[^a-z0-9]+", "", theme.lower()) or "app"]


def internal_hosts(theme: str, roles=None, tlds=None, schemes=None) -> list[str]:
    roles = roles or _DEF_ROLES
    tlds = tlds or _DEF_TLDS
    schemes = schemes or ["http"]
    toks = _theme_tokens(theme)
    hosts = []
    for tld in tlds:
        for tok in toks:
            hosts.append(f"{tok}.{tld}")                 # chimera.internal
            for role in roles:
                hosts.append(f"{tok}-{role}.{tld}")      # chimera-core.internal
                hosts.append(f"{role}-{tok}.{tld}")      # core-chimera.internal
        for role in roles:
            hosts.append(f"{role}.{tld}")                # core.internal
    out = []
    seen = set()
    for scheme in schemes:
        for h in hosts:
            for url in ([f"http://{h}/"] if scheme == "http" else
                        [f"gopher://{h}:6379/_"] if scheme == "gopher" else
                        [f"{scheme}://{h}/"]):
                if url not in seen:
                    seen.add(url); out.append(url)
    if "http" in schemes:
        for m in _METADATA:
            if m not in seen:
                seen.add(m); out.append(m)
    return out


_ENDPOINT = re.compile(r"""["'`](/(?:api|v\d|graphql|internal|admin|actuator)[/A-Za-z0-9_\-.{}$]*)["'`]""")
_ABS_URL = re.compile(r"https?://[A-Za-z0-9._\-]+(?::\d+)?[/A-Za-z0-9._\-]*")
_INT_HOST = re.compile(r"\b[A-Za-z0-9][A-Za-z0-9.\-]*\.(?:internal|local|svc|corp)\b")
_SVC_TOKEN = re.compile(r"""["'`]([a-z][a-z0-9]{2,}[-_](?:core|api|service|svc|gateway|internal|backend|host))["'`]""")


def js_endpoints(text: str) -> list[str]:
    found = []
    for rx in (_ENDPOINT, _SVC_TOKEN):
        found += [m.group(1) for m in rx.finditer(text)]
    found += [m.group(0) for m in _ABS_URL.finditer(text)]
    found += [m.group(0) for m in _INT_HOST.finditer(text)]
    out, seen = [], set()
    for f in found:
        if f not in seen:
            seen.add(f); out.append(f)
    return out


_WEB_PATHS = [
    "admin", "login", "api", "api/v1", "api/v2", "graphql", "actuator", "actuator/env",
    "swagger.json", "swagger-ui", "openapi.json", "api-docs", "robots.txt", "sitemap.xml",
    "backup", "backup.zip", "config", "config.json", "uploads", "files", "download",
    "debug", "console", "status", "health", "metrics", "internal", "dashboard", "static",
    ".git/config", ".env", ".well-known/security.txt", "server-status", "phpinfo.php",
]
_PARAMS = [
    "id", "user", "username", "uid", "account", "file", "path", "page", "url", "uri",
    "redirect", "next", "return", "callback", "cmd", "exec", "q", "query", "search",
    "token", "key", "api_key", "debug", "admin", "role", "format", "template", "include",
    "lang", "dir", "action", "type", "data", "input", "host", "port", "server",
]


def web_paths(_stack: str = "any") -> list[str]:
    out, seen = [], set()
    for p in _WEB_PATHS:
        if p not in seen:
            seen.add(p); out.append(p)
    return out


def param_names() -> list[str]:
    out, seen = [], set()
    for p in _PARAMS:
        if p not in seen:
            seen.add(p); out.append(p)
    return out


def api_versions(base: str = "/api") -> list[str]:
    """Permute version segments on an API base so a v1 gate is retried on v2/v3/beta
    (a classic 'the old version skipped the authz check' finding)."""
    base = "/" + base.strip("/")
    segs = ["v1", "v2", "v3", "v4", "v0", "beta", "alpha", "internal", "latest", "test"]
    out, seen = [], set()
    for v in segs:
        for form in (f"{base}/{v}", f"/{v}{base}", f"{base}/{v}/"):
            if form not in seen:
                seen.add(form); out.append(form)
    return out


def source_paths(lang: str = "any") -> list[str]:
    common = [".git/config", ".git/HEAD", ".env", ".env.local", "config.json",
              "debug", "console", "actuator/env", "actuator/heapdump", "source",
              "backup.zip", "backup.tar.gz", "app.py.bak", "index.js.bak", "~", ".DS_Store"]
    py = ["app.py", "main.py", "wsgi.py", "settings.py", "requirements.txt", "__pycache__/"]
    js = ["server.js", "index.js", "app.js", "package.json", "static/js/app.js", "webpack.config.js"]
    paths = list(common)
    if lang in ("py", "any"):
        paths = py + paths
    if lang in ("js", "any"):
        paths = js + paths
    out, seen = [], set()
    for p in paths:
        if p not in seen:
            seen.add(p); out.append(p)
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="recon-gen.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ih = sub.add_parser("internal-hosts")
    ih.add_argument("--theme", required=True)
    ih.add_argument("--roles", default=""); ih.add_argument("--tlds", default="")
    ih.add_argument("--schemes", default="http")
    je = sub.add_parser("js-endpoints")
    je.add_argument("--file", default=""); je.add_argument("--text", default="")
    sp = sub.add_parser("source-paths")
    sp.add_argument("--lang", choices=["py", "js", "any"], default="any")
    sub.add_parser("web-paths")
    sub.add_parser("params")
    av = sub.add_parser("api-versions"); av.add_argument("--base", default="/api")
    a = ap.parse_args(argv[1:])

    if a.cmd == "web-paths":
        for p in web_paths():
            print(p)
        return 0
    if a.cmd == "params":
        for p in param_names():
            print(p)
        return 0
    if a.cmd == "api-versions":
        for p in api_versions(a.base):
            print(p)
        return 0

    if a.cmd == "internal-hosts":
        roles = [r.strip() for r in a.roles.split(",") if r.strip()] or None
        tlds = [t.strip() for t in a.tlds.split(",") if t.strip()] or None
        schemes = [s.strip() for s in a.schemes.split(",") if s.strip()]
        for u in internal_hosts(a.theme, roles, tlds, schemes):
            print(u)
        return 0
    if a.cmd == "js-endpoints":
        if a.text == "-" or (not a.file and not a.text):
            text = sys.stdin.read()
        elif a.file:
            text = Path(a.file).read_text(encoding="utf-8", errors="replace")
        else:
            text = a.text
        for e in js_endpoints(text):
            print(e)
        return 0
    for p in source_paths(a.lang):
        print(p)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
