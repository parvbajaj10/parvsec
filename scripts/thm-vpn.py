#!/usr/bin/env python3
"""thm-vpn.py - manage the TryHackMe (or any OpenVPN) tunnel for boot2root runs.

HTB/THM target machines are only reachable over the platform VPN. This connects,
reports the assigned tunnel IP (so the box's IP becomes routable), and tears down.

openvpn needs root to create the tun/utun interface, so this runs `sudo openvpn`.
Grant passwordless sudo for the openvpn binary exactly once:
    echo "$(whoami) ALL=(root) NOPASSWD: $(which openvpn)" | sudo tee /etc/sudoers.d/parvsec-openvpn
    sudo chmod 440 /etc/sudoers.d/parvsec-openvpn

Design notes (learned the hard way):
  * openvpn runs as root, so --log would be root-owned + unreadable. Instead we run
    NON-daemon under a new session and redirect its output to a USER-owned log we
    open, so the agent can read progress/errors.
  * Connection is detected from `ifconfig` (a new tun/utun with a 10.x inet) - always
    user-readable, unlike the root log.
  * Disconnect uses openvpn's --management TCP socket ("signal SIGTERM") so no root
    `kill` (and thus no extra sudo rule) is needed.

Subcommands:
  connect    [--config ~/.parvsec/vpn/thm.ovpn] [--timeout 60]
  status
  disconnect
Exit: 0 ok/connected, 1 not-connected/failed, 2 usage/config error.
"""
from __future__ import annotations
import argparse, os, re, socket, subprocess, sys, time
from pathlib import Path

VPN_DIR = Path(os.environ.get("PARVSEC_VPN_DIR", str(Path.home() / ".parvsec" / "vpn")))
DEF_CONFIG = VPN_DIR / "thm.ovpn"
LOG = VPN_DIR / "openvpn.out"        # USER-owned (we open it), readable
MGMT_HOST, MGMT_PORT = "127.0.0.1", 7505
_DONE = "Initialization Sequence Completed"


def parse_ifconfig_tun(text: str) -> str | None:
    """Return the 10.x IPv4 assigned to a tun/utun interface, or None. Handles
    macOS `ifconfig` ('utun5: ...\\n\\tinet 10.x') and Linux `ip addr`
    ('3: tun0: ...\\n inet 10.x/24'). User-readable, unlike the root openvpn log."""
    cur = None
    for line in text.splitlines():
        m = re.match(r"^([A-Za-z][A-Za-z0-9]+):", line) or re.match(r"^\d+:\s+([A-Za-z0-9@]+):", line)
        if m:
            cur = m.group(1).split("@")[0]
        if cur and (cur.startswith("utun") or cur.startswith("tun") or cur.startswith("tap")):
            # any private IPv4 on a tunnel iface (THM's tun IP is 192.168.x and it
            # ROUTES the 10.x box range; HTB assigns 10.x directly - accept both).
            im = re.search(r"inet\s+(?:addr:)?((?:10|192\.168|172)\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
            if im:
                return im.group(1)
    return None


# kept for tests + as a secondary signal
def parse_openvpn_log(text: str) -> tuple[bool, str | None]:
    connected = _DONE in text
    ip = None
    for m in re.finditer(r"ifconfig\s+(10\.\d{1,3}\.\d{1,3}\.\d{1,3})", text):
        ip = m.group(1)
    return connected, ip


def _tunnel_ip() -> str | None:
    for cmd in (["ifconfig"], ["ip", "-4", "addr"]):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
            ip = parse_ifconfig_tun(out)
            if ip:
                return ip
        except (OSError, subprocess.TimeoutExpired):
            continue
    return None


def _openvpn_running() -> bool:
    return subprocess.run(["pgrep", "-f", "openvpn --config"], capture_output=True).returncode == 0


def _openvpn_bin() -> str:
    for p in ("/opt/homebrew/sbin/openvpn", "/usr/local/sbin/openvpn", "/usr/sbin/openvpn"):
        if Path(p).exists():
            return p
    from shutil import which
    return which("openvpn") or "openvpn"


def _log_tail(n: int = 8) -> str:
    try:
        return "\n".join(LOG.read_text(encoding="utf-8", errors="replace").splitlines()[-n:])
    except OSError:
        return "(no readable log)"


def _log_says_connected() -> bool:
    try:
        return _DONE in LOG.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def cmd_status(_a) -> int:
    running = _openvpn_running()
    ip = _tunnel_ip()
    # connected = openvpn up AND (init-completed in the readable log OR a tun IP present)
    if running and (_log_says_connected() or ip):
        print(f"thm-vpn: CONNECTED  tunnel_ip={ip or 'up (routed)'}")
        return 0
    print(f"thm-vpn: not connected (tun_ip={ip}, openvpn_running={running}, init_done={_log_says_connected()})")
    return 1


def cmd_connect(a) -> int:
    cfg = Path(a.config).expanduser()
    if not cfg.exists():
        print(f"thm-vpn: config not found: {cfg}", file=sys.stderr)
        return 2
    if _tunnel_ip() and _openvpn_running():
        print(f"thm-vpn: CONNECTED  tunnel_ip={_tunnel_ip()}")
        return 0
    if _openvpn_running():
        print("thm-vpn: an openvpn without a 10.x tunnel is already running (stuck). "
              "Clear it once with `sudo pkill openvpn`, then retry.", file=sys.stderr)
        return 1
    VPN_DIR.mkdir(parents=True, exist_ok=True)
    logf = open(LOG, "w", encoding="utf-8")   # user-owned -> readable
    cmd = ["sudo", "-n", _openvpn_bin(), "--config", str(cfg), "--verb", "3",
           "--management", MGMT_HOST, str(MGMT_PORT)]
    # non-daemon + new session so it survives this script exiting, output -> our log
    proc = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
    deadline = time.time() + a.timeout
    while time.time() < deadline:
        time.sleep(2)
        txt = LOG.read_text(encoding="utf-8", errors="replace") if LOG.exists() else ""
        if "a password is required" in txt or "sudo: a terminal" in txt:
            print("thm-vpn: sudo needs a password - grant passwordless sudo for openvpn "
                  "(see this script's header), then retry.", file=sys.stderr)
            return 1
        if _DONE in txt:   # init completed = connected (tun IP may be 192.168.x or routed)
            print(f"thm-vpn: CONNECTED  tunnel_ip={_tunnel_ip() or 'up (routed)'}")
            return 0
        if proc.poll() is not None and not _tunnel_ip():
            print(f"thm-vpn: openvpn exited before connecting (rc={proc.returncode}). log tail:\n{_log_tail()}",
                  file=sys.stderr)
            return 1
    print(f"thm-vpn: connect timed out. log tail:\n{_log_tail()}", file=sys.stderr)
    return 1


def cmd_disconnect(_a) -> int:
    try:
        s = socket.create_connection((MGMT_HOST, MGMT_PORT), timeout=5)
        s.sendall(b"signal SIGTERM\n")
        time.sleep(1)
        s.close()
        print("thm-vpn: disconnected (management SIGTERM)")
        return 0
    except OSError:
        if _openvpn_running():
            print("thm-vpn: no management socket on a running openvpn; clear it with "
                  "`sudo pkill openvpn`", file=sys.stderr)
            return 1
        print("thm-vpn: already disconnected")
        return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="thm-vpn.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("connect")
    c.add_argument("--config", default=str(DEF_CONFIG)); c.add_argument("--timeout", type=int, default=60)
    c.set_defaults(func=cmd_connect)
    sub.add_parser("status").set_defaults(func=cmd_status)
    sub.add_parser("disconnect").set_defaults(func=cmd_disconnect)
    a = ap.parse_args(argv[1:])
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
