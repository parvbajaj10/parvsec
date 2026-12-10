"""Tests for scripts/thm-vpn.py - the pure OpenVPN log parsing (connected + IP)."""
from __future__ import annotations
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("thmvpn", ROOT / "scripts" / "thm-vpn.py")
vpn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vpn)

CONNECTED_LOG = """\
OpenVPN 2.6 starting
TCP/UDP: Preserving recently used remote address
PUSH: Received control message: 'PUSH_REPLY,route 10.10.0.0 255.255.0.0,ifconfig 10.11.22.33 255.255.255.0'
OPTIONS IMPORT: --ifconfig/up options modified
Initialization Sequence Completed
"""

PENDING_LOG = """\
OpenVPN 2.6 starting
TCP/UDP: Preserving recently used remote address
Attempting to establish TCP connection
"""


def test_parse_connected_extracts_ip():
    connected, ip = vpn.parse_openvpn_log(CONNECTED_LOG)
    assert connected is True
    assert ip == "10.11.22.33"


def test_parse_pending_not_connected():
    connected, ip = vpn.parse_openvpn_log(PENDING_LOG)
    assert connected is False
    assert ip is None


def test_parse_takes_latest_ifconfig():
    log = CONNECTED_LOG + "\nifconfig 10.99.88.77 255.255.255.0\n"
    _, ip = vpn.parse_openvpn_log(log)
    assert ip == "10.99.88.77"


def test_openvpn_bin_resolves():
    assert "openvpn" in vpn._openvpn_bin()


MAC_IFCONFIG = """\
en0: flags=8863 mtu 1500
\tinet 192.168.1.5 netmask 0xffffff00 broadcast 192.168.1.255
utun5: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
\tinet 10.11.22.33 --> 10.11.22.34 netmask 0xffffff00
"""

LINUX_IPADDR = """\
2: eth0: <BROADCAST> mtu 1500
    inet 192.168.1.5/24 brd 192.168.1.255 scope global eth0
3: tun0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1500
    inet 10.9.8.7/24 scope global tun0
"""


def test_parse_ifconfig_tun_macos():
    assert vpn.parse_ifconfig_tun(MAC_IFCONFIG) == "10.11.22.33"


def test_parse_ifconfig_tun_linux():
    assert vpn.parse_ifconfig_tun(LINUX_IPADDR) == "10.9.8.7"


def test_parse_ifconfig_tun_none_when_no_tunnel():
    assert vpn.parse_ifconfig_tun("en0: flags\n\tinet 192.168.1.5 netmask 0xffffff00") is None
