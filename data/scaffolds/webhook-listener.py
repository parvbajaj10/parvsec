#!/usr/bin/env python3
"""Generic HTTP webhook listener for CTF OOB callbacks.

Usage:
    python3 webhook-listener.py [--port PORT] [--response TEXT] [--timeout SECS]

Accepts any HTTP method on any path. Logs everything. Exits after --timeout
seconds (default: 300 = 5 min) or Ctrl+C.

Use cases:
- SSRF confirmation (did the server reach out?)
- Blind XXE/SSRF data exfil (data in URL path or body)
- DNS rebinding callback
- Webhook delivery testing
"""

import argparse
import json
import signal
import sys
import threading
from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler

collected = []


class Listener(BaseHTTPRequestHandler):
    def _handle(self):
        ts = datetime.now(timezone.utc).isoformat()
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode(errors="replace") if length else ""

        entry = {
            "n": len(collected) + 1,
            "timestamp": ts,
            "method": self.command,
            "path": self.path,
            "headers": dict(self.headers),
            "body": body[:4096],
            "client": f"{self.client_address[0]}:{self.client_address[1]}",
        }
        collected.append(entry)
        print(f"[#{entry['n']}] {ts} {self.command} {self.path} from {entry['client']}")
        if body:
            print(f"  body[:{min(len(body),200)}]: {body[:200]}")
        sys.stdout.flush()

        resp = (self.server.response_text or "OK").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(resp)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.end_headers()
        self.wfile.write(resp)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _handle

    def log_message(self, fmt, *args):
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9999)
    ap.add_argument("--response", default="OK", help="Response body text")
    ap.add_argument("--timeout", type=int, default=300, help="Auto-exit after N seconds")
    a = ap.parse_args()

    server = HTTPServer(("0.0.0.0", a.port), Listener)
    server.response_text = a.response

    def shutdown():
        print(f"\n[timeout] {a.timeout}s elapsed. Collected {len(collected)} callbacks.")
        server.shutdown()

    timer = threading.Timer(a.timeout, shutdown)
    timer.daemon = True
    timer.start()

    print(f"[listener] http://0.0.0.0:{a.port} (timeout={a.timeout}s)")
    print(f"[listener] Waiting for callbacks...")
    sys.stdout.flush()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass

    print(f"\n[listener] Total callbacks: {len(collected)}")
    if collected:
        print(json.dumps(collected, indent=2))
    return 0 if collected else 1


if __name__ == "__main__":
    raise SystemExit(main())
