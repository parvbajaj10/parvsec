#!/usr/bin/env python3
"""
Tiny local server that exposes the CTF run's state.json to the dashboard.

Usage:
    python3 ctf-dashboard.py /path/to/ctf-workdir/example-ctf-2026
    python3 ctf-dashboard.py /path/to/ctf-workdir/example-ctf-2026 --port 8099

Opens the dashboard in the default browser automatically.
Serves state.json at GET /api/state (with CORS for file:// origins).
Serves the dashboard HTML at GET /.
Serves static event log at GET /api/events (parsed from state.json activity).
Serves rapid-fire timer at GET /api/rapid-fire-timer.
"""

import argparse
import http.server
import json
import os
import sys
import threading
import time
import webbrowser
from pathlib import Path

DASHBOARD_HTML = Path(__file__).parent.parent / "tools" / "dashboard" / "index.html"


class DashboardHandler(http.server.BaseHTTPRequestHandler):
    """Serves state.json and the dashboard HTML."""

    ctf_dir: str = ""
    event_log: list = []
    _log_lock = threading.Lock()
    _lan_token: str = ""  # empty = no auth required (localhost mode)
    _current_state: dict = {}  # latest parsed state for live endpoints
    _state_lock = threading.Lock()

    def log_message(self, format, *args):
        # Suppress default request logging noise
        pass

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Cache-Control", "no-cache, no-store")

    def _check_auth(self) -> bool:
        """In LAN mode, require ?t=<token> on every request. Localhost skips."""
        if not self._lan_token:
            return True
        # Allow localhost without token
        client = self.client_address[0]
        if client in ("127.0.0.1", "::1"):
            return True
        from urllib.parse import urlparse, parse_qs
        qs = parse_qs(urlparse(self.path).query)
        return qs.get("t", [None])[0] == self._lan_token

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self):
        if not self._check_auth():
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"Access denied. Add ?t=<token> from the terminal output.")
            return

        # Strip query string for route matching
        from urllib.parse import urlparse
        route = urlparse(self.path).path

        if route == "/api/state":
            self._serve_state()
        elif route == "/api/events":
            self._serve_events()
        elif route == "/api/rapid-fire-timer":
            self._serve_rapid_fire_timer()
        elif route == "/" or route == "/index.html":
            self._serve_dashboard()
        else:
            self.send_error(404)

    def _serve_state(self):
        state_path = os.path.join(self.ctf_dir, "state.json")
        if not os.path.exists(state_path):
            self.send_response(404)
            self._cors()
            self.end_headers()
            self.wfile.write(b'{"error": "state.json not found"}')
            return
        try:
            with open(state_path, "r") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self._cors()
            self.end_headers()
            self.wfile.write(data.encode())
        except Exception as e:
            self.send_response(500)
            self._cors()
            self.end_headers()
            self.wfile.write(json.dumps({"error": str(e)}).encode())

    def _serve_events(self):
        with self._log_lock:
            data = json.dumps(self.event_log[-100:])  # last 100 events
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self._cors()
        self.end_headers()
        self.wfile.write(data.encode())

    def _serve_rapid_fire_timer(self):
        with self._state_lock:
            state = self._current_state

        rapid_fire = state.get("rapid_fire") if state else None
        if not rapid_fire or not rapid_fire.get("active"):
            payload = {"active": False}
        else:
            started_at = rapid_fire.get("started_at", "")
            time_budget = rapid_fire.get("time_budget_minutes", 0)
            # Compute time remaining
            try:
                import datetime
                # Python < 3.11 doesn't accept "Z" suffix in fromisoformat
                if started_at.endswith("Z"):
                    started_at = started_at[:-1] + "+00:00"
                start_dt = datetime.datetime.fromisoformat(started_at)
                now_dt = datetime.datetime.now(datetime.timezone.utc)
                # If started_at is naive, treat as UTC
                if start_dt.tzinfo is None:
                    start_dt = start_dt.replace(tzinfo=datetime.timezone.utc)
                elapsed = (now_dt - start_dt).total_seconds()
                remaining = max(0, time_budget * 60 - elapsed)
            except (ValueError, TypeError):
                remaining = 0

            payload = {
                "active": True,
                "time_remaining_seconds": round(remaining),
                "time_budget_minutes": time_budget,
                "solved": rapid_fire.get("solved", 0),
                "parked": rapid_fire.get("parked", 0),
                "challenge_count": rapid_fire.get("challenge_count", 0),
                "per_challenge_steps": rapid_fire.get("steps_per_minute", 0),
                "adaptive_spm": rapid_fire.get("adaptive_spm"),
            }

        data = json.dumps(payload)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self._cors()
        self.end_headers()
        self.wfile.write(data.encode())

    def _serve_dashboard(self):
        if not DASHBOARD_HTML.exists():
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Dashboard HTML not found at tools/dashboard/index.html")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self._cors()
        self.end_headers()
        self.wfile.write(DASHBOARD_HTML.read_bytes())


def watch_state(ctf_dir: str, handler_class):
    """Watch state.json for changes and build the event log by diffing."""
    state_path = os.path.join(ctf_dir, "state.json")
    prev_challenges = {}
    prev_mtime = 0
    prev_pending = None
    prev_solvers = {}      # keyed by solver id
    prev_rapid_fire_active = False

    while True:
        time.sleep(2)
        try:
            mtime = os.path.getmtime(state_path)
            if mtime == prev_mtime:
                continue
            prev_mtime = mtime

            with open(state_path, "r") as f:
                state = json.load(f)

            now = time.strftime("%H:%M:%S")

            # Shared status map for all normalization paths
            status_map = {
                "analyzing": "in-progress", "solving": "in-progress",
                "recon-done": "unsolved", "failed": "unsolvable",
                "solved": "solved", "parked": "parked",
                "unsolved": "unsolved", "in-progress": "in-progress",
                "unsolvable": "unsolvable", "withdrawn": "withdrawn",
                "analyzed-hard": "parked", "analyzed-medium": "unsolved",
                "analyzed": "unsolved", "queued": "unsolved",
                "skipped": "unsolvable", "done": "solved",
                "flagged": "solved", "timeout": "parked",
                "working": "in-progress", "active": "in-progress",
                "solved_pending_submit": "parked", "in_progress": "in-progress",
            }

            def norm_status(raw: str) -> str:
                s = (raw or "unsolved").lower()
                if s.startswith("blocked"):
                    return "parked"
                if s.startswith("analyzed"):
                    return status_map.get(s, "parked")
                return status_map.get(s, s)

            # Wargame normalization: levels object -> challenges array
            # Wargames (venatus, natas, etc.) store progress as
            # levels:{1:{...},2:{...}} instead of challenges:[].
            raw_challs = state.get("challenges", [])
            if not raw_challs and "levels" in state and isinstance(state["levels"], dict):
                levels = state["levels"]
                total_known = state.get("levels_total_known") or state.get("total_levels") or state.get("levels_total") or len(levels)
                synth = []
                existing_nums = set()
                for num_str, lv in levels.items():
                    num = int(num_str)
                    existing_nums.add(num)
                    synth.append({
                        "id": num,
                        "name": lv.get("title", f"Level {num}"),
                        "category": "wargame",
                        "value": 1,
                        "status": lv.get("status", "unsolved"),
                        "flag": lv.get("answer"),
                        "notes": [lv["technique"]] if lv.get("technique") else [],
                        "parked_reason": lv.get("progress"),
                    })
                # Synthesize unseen levels up to total_known
                for i in range(1, total_known + 1):
                    if i not in existing_nums:
                        synth.append({
                            "id": i,
                            "name": f"Level {i}",
                            "category": "wargame",
                            "value": 1,
                            "status": "unsolved",
                        })
                synth.sort(key=lambda c: c["id"])
                raw_challs = synth

            # Normalize: challenges may be an object keyed by name or an array
            if isinstance(raw_challs, dict):
                chall_list = []
                for name, c in raw_challs.items():
                    norm = dict(c)
                    norm["name"] = name
                    norm["status"] = norm_status(norm.get("status", "unsolved"))
                    # Normalize field names
                    if "cat" in norm and "category" not in norm:
                        norm["category"] = norm["cat"]
                    if "pts" in norm and "value" not in norm:
                        norm["value"] = norm["pts"]
                    # Default new optional fields
                    norm.setdefault("solved_by", None)
                    norm.setdefault("locked_by", None)
                    norm.setdefault("locked_at", None)
                    chall_list.append(norm)
                raw_challs = chall_list
            elif isinstance(raw_challs, list):
                # Even canonical arrays need status normalization as failsafe
                for c in raw_challs:
                    c["status"] = norm_status(c.get("status", "unsolved"))
                    # Default new optional fields
                    c.setdefault("solved_by", None)
                    c.setdefault("locked_by", None)
                    c.setdefault("locked_at", None)

            # Also merge flags_obtained into challenge statuses
            # Keys may be "cmd3 (Grotesque)" or just "cmd3" - strip suffix
            flags_obtained = state.get("flags_obtained", {})
            if isinstance(flags_obtained, dict):
                flags_by_name = {}
                for k, v in flags_obtained.items():
                    clean = k.split(" (")[0].strip()
                    flags_by_name[clean] = v
                for c in raw_challs:
                    name = c.get("name", "")
                    if name in flags_by_name and c.get("status") != "solved":
                        c["status"] = "solved"
                        c["flag"] = flags_by_name[name]

            # Normalize top-level optional fields
            if "solvers" not in state or state["solvers"] is None:
                state["solvers"] = []
            if "solve_check" not in state or state["solve_check"] is None:
                state["solve_check"] = {"enabled": False}
            if "rapid_fire" not in state or state["rapid_fire"] is None:
                state["rapid_fire"] = {"active": False}

            # Write normalized challenges back so _current_state is consistent
            state["challenges"] = raw_challs
            challenges = {c["name"]: c for c in raw_challs}

            # Store current state for live API endpoints
            with handler_class._state_lock:
                handler_class._current_state = state

            # Bootstrap: on the FIRST load, reconstruct events from
            # state.json so the dashboard shows the full history even
            # when started mid-run or after a restart.
            if not prev_challenges:
                # Sort by a rough timeline: solved first (they happened),
                # then in-progress, then parked, then unsolved
                status_order = {"solved": 0, "parked": 1, "in-progress": 2,
                                "unsolvable": 3, "withdrawn": 4, "unsolved": 5}
                ordered = sorted(raw_challs,
                                 key=lambda c: status_order.get(c.get("status", "unsolved"), 5))
                with handler_class._log_lock:
                    handler_class.event_log.append({
                        "time": now,
                        "type": "info",
                        "text": f"Dashboard connected: {len(raw_challs)} challenges loaded"
                    })
                    for c in ordered:
                        cname = c.get("name", "?")
                        st = c.get("status", "unsolved")
                        if st == "solved":
                            handler_class.event_log.append({
                                "time": "(pre-connect)",
                                "type": "flag",
                                "challenge": cname,
                                "text": c.get("flag", "")
                            })
                        elif st == "parked":
                            handler_class.event_log.append({
                                "time": "(pre-connect)",
                                "type": "park",
                                "challenge": cname,
                                "text": c.get("parked_reason", "")
                            })
                        elif st == "in-progress":
                            handler_class.event_log.append({
                                "time": "(pre-connect)",
                                "type": "start",
                                "challenge": cname,
                                "text": f"{c.get('category', '')} {c.get('value', '')}pts"
                            })
                prev_challenges = challenges
                continue

            # Detect new challenges (wave)
            new_names = set(challenges.keys()) - set(prev_challenges.keys())
            if new_names:
                with handler_class._log_lock:
                    handler_class.event_log.append({
                        "time": now,
                        "type": "wave",
                        "text": f"+{len(new_names)} challenges: {', '.join(sorted(new_names)[:5])}"
                    })

            # Detect status changes and new field changes
            for name, c in challenges.items():
                prev = prev_challenges.get(name)
                if prev is None:
                    continue

                # External solve detection
                prev_solved_by = prev.get("solved_by")
                curr_solved_by = c.get("solved_by")
                if curr_solved_by != prev_solved_by and curr_solved_by in ("external", "teammate"):
                    with handler_class._log_lock:
                        handler_class.event_log.append({
                            "time": now,
                            "type": "external_solve",
                            "challenge": name,
                            "text": f"Solved by {curr_solved_by}",
                        })

                # Lock events: locked_by changed (another solver picks it up)
                prev_locked = prev.get("locked_by")
                curr_locked = c.get("locked_by")
                if curr_locked and curr_locked != prev_locked:
                    with handler_class._log_lock:
                        handler_class.event_log.append({
                            "time": now,
                            "type": "info",
                            "challenge": name,
                            "text": f"{curr_locked} started {name}",
                        })

                # Status change detection (existing logic)
                if prev["status"] != c["status"]:
                    event = {"time": now, "challenge": name}
                    if c["status"] == "solved":
                        event["type"] = "flag"
                        event["text"] = c.get("flag", "")
                    elif c["status"] == "parked":
                        event["type"] = "park"
                        event["text"] = c.get("parked_reason", "")
                    elif c["status"] == "in-progress":
                        event["type"] = "start"
                        event["text"] = f"{c.get('category', '')} {c.get('value', '')}pts"
                    else:
                        event["type"] = "info"
                        event["text"] = c["status"]

                    with handler_class._log_lock:
                        handler_class.event_log.append(event)

            # Detect solver changes (multi-solver coordination)
            curr_solvers = {s.get("id", ""): s for s in state.get("solvers", []) if isinstance(s, dict)}
            if prev_solvers:  # skip initial load
                # New solvers
                for sid, s in curr_solvers.items():
                    if sid not in prev_solvers:
                        with handler_class._log_lock:
                            handler_class.event_log.append({
                                "time": now,
                                "type": "solver",
                                "text": f"{s.get('name', sid)} joined",
                            })
                    elif sid in prev_solvers:
                        prev_status = prev_solvers[sid].get("status")
                        curr_status = s.get("status")
                        if prev_status != curr_status and curr_status == "disconnected":
                            with handler_class._log_lock:
                                handler_class.event_log.append({
                                    "time": now,
                                    "type": "solver",
                                    "text": f"{s.get('name', sid)} disconnected",
                                })
                        elif prev_status != curr_status and curr_status == "idle":
                            with handler_class._log_lock:
                                handler_class.event_log.append({
                                    "time": now,
                                    "type": "solver",
                                    "text": f"{s.get('name', sid)} idle",
                                })
                # Removed solvers
                for sid in prev_solvers:
                    if sid not in curr_solvers:
                        with handler_class._log_lock:
                            handler_class.event_log.append({
                                "time": now,
                                "type": "solver",
                                "text": f"{prev_solvers[sid].get('name', sid)} disconnected",
                            })
            prev_solvers = curr_solvers

            # Detect rapid-fire state changes
            curr_rf = state.get("rapid_fire", {})
            curr_rf_active = curr_rf.get("active", False)
            if curr_rf_active and not prev_rapid_fire_active:
                rf_time = curr_rf.get("time_budget_minutes", "?")
                rf_count = curr_rf.get("challenge_count", "?")
                with handler_class._log_lock:
                    handler_class.event_log.append({
                        "time": now,
                        "type": "rapid_fire",
                        "text": f"RAPID FIRE started: {rf_time}min, {rf_count} challs",
                    })
            elif not curr_rf_active and prev_rapid_fire_active:
                if curr_rf.get("ended_at"):
                    rf_solved = curr_rf.get("solved", 0)
                    rf_count = curr_rf.get("challenge_count", "?")
                    with handler_class._log_lock:
                        handler_class.event_log.append({
                            "time": now,
                            "type": "rapid_fire",
                            "text": f"RAPID FIRE ended: {rf_solved}/{rf_count} solved",
                        })
            prev_rapid_fire_active = curr_rf_active

            # Detect pending_decision changes
            curr_pending = state.get("pending_decision")
            if curr_pending and not prev_pending:
                q = curr_pending.get("question", "Waiting for input")
                dtype = (curr_pending.get("type", "decision")).replace("_", " ")
                with handler_class._log_lock:
                    handler_class.event_log.append({
                        "time": now,
                        "type": "decision",
                        "text": f"[{dtype}] {q}"
                    })
            elif prev_pending and not curr_pending:
                with handler_class._log_lock:
                    handler_class.event_log.append({
                        "time": now,
                        "type": "info",
                        "text": "Decision resolved, resuming"
                    })
            prev_pending = curr_pending

            prev_challenges = challenges

            # Trim event log to prevent unbounded memory growth
            # Keep a generous limit so the full run history is visible
            with handler_class._log_lock:
                if len(handler_class.event_log) > 2000:
                    handler_class.event_log[:] = handler_class.event_log[-1500:]

        except (json.JSONDecodeError, FileNotFoundError, KeyError):
            continue


def main():
    parser = argparse.ArgumentParser(description="parvsec CTF dashboard server")
    parser.add_argument("ctf_dir", help="Path to CTF working directory (contains state.json)")
    parser.add_argument("--port", type=int, default=8099, help="Port (default: 8099)")
    parser.add_argument("--no-open", action="store_true", help="Don't open browser")
    parser.add_argument("--lan", action="store_true", help="Bind 0.0.0.0 so phones on the same Wi-Fi can connect")
    args = parser.parse_args()

    ctf_dir = os.path.abspath(args.ctf_dir)
    if not os.path.isdir(ctf_dir):
        print(f"Error: {ctf_dir} is not a directory", file=sys.stderr)
        sys.exit(1)

    DashboardHandler.ctf_dir = ctf_dir

    # Start state watcher in background
    watcher = threading.Thread(target=watch_state, args=(ctf_dir, DashboardHandler), daemon=True)
    watcher.start()

    bind = "0.0.0.0" if args.lan else "127.0.0.1"

    # Generate a random access token for LAN mode
    lan_token = ""
    if args.lan:
        import secrets
        import socket
        lan_token = secrets.token_urlsafe(12)  # short enough to type/scan
        DashboardHandler._lan_token = lan_token

    server = http.server.HTTPServer((bind, args.port), DashboardHandler)

    local_ip = ""
    if args.lan:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
        except Exception:
            local_ip = "<your-mac-ip>"

    url = f"http://127.0.0.1:{args.port}"

    print(f"parvsec dashboard", flush=True)
    print(f"  state:     {ctf_dir}/state.json", flush=True)
    print(f"  dashboard: {url}", flush=True)
    if args.lan and local_ip:
        phone_url = f"http://{local_ip}:{args.port}?t={lan_token}"
        print(f"  phone:     {phone_url}", flush=True)
        print(f"  token:     {lan_token}", flush=True)
        # Write phone URL to a file for easy retrieval
        url_file = os.path.join(ctf_dir, ".dashboard-url")
        with open(url_file, "w") as uf:
            uf.write(phone_url + "\n")
        print(f"  url-file:  {url_file}", flush=True)
        # Generate a QR code in the terminal if possible
        try:
            import subprocess
            subprocess.run(
                ["python3", "-c",
                 f"import qrcode;qrcode.make('{phone_url}').save('/dev/null')"],
                capture_output=True, timeout=2
            )
            # qrcode is available, print a text QR
            print()
            subprocess.run(
                ["python3", "-c",
                 f"import qrcode;q=qrcode.QRCode(border=1);"
                 f"q.add_data('{phone_url}');q.make();"
                 f"q.print_ascii(invert=True)"],
                timeout=5
            )
        except Exception:
            pass  # no qrcode module, no problem
    print(f"  api:       {url}/api/state")
    print(f"  events:    {url}/api/events")
    print(f"  rapid-fire:{url}/api/rapid-fire-timer")
    print()

    if not args.no_open:
        webbrowser.open(url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
        server.server_close()


if __name__ == "__main__":
    main()
