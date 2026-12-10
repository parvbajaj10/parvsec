"""Gate: parvsec's capability playbooks exist, cover the right GENERAL concepts, and
are wired into the solver. General upgrades, not challenge-specific hacks."""
from __future__ import annotations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
SOLVER = (ROOT / "agents" / "ctf-solver.md").read_text(encoding="utf-8")

PLAYBOOKS = {
    "ctf-recon-playbook.md": ["escalation ladder", "enumerat", "when"],
    "boot2root-playbook.md": ["foothold", "priv", "nmap", "root.txt"],
    "privesc-playbook.md": ["sudo", "suid", "seimpersonate", "kerberoast", "gtfobins"],
    "reverse-engineering-playbook.md": ["angr", "strings", "symbolic", "gdb", "static",
                                        "anti-analysis", "qiling", "frida", "custom vm",
                                        "side-channel"],
    "mobile-ctf-playbook.md": ["apktool", "jadx", "frida", "manifest", "drozer", "webview"],
    "ai-jailbreak-playbook.md": ["classifier", "composition", "payload-split", "output-side",
                                 "budget", "fingerprint"],
    "cloud-exploitation-playbook.md": ["imds", "sts get-caller-identity", "privesc",
                                       "passrole", "pacu", "loot"],
    "blockchain-ctf-playbook.md": ["issolved", "reentrancy", "delegatecall", "cast", "forge",
                                   "slither"],
    "stego-misc-playbook.md": ["zsteg", "steghide", "spectrogram", "binwalk", "exiftool",
                               "stego-toolkit", "pyjail", "bash jail", "dtmf", "deepsound",
                               "esolang", "rf/sdr", "dns"],
    "ml-security-playbook.md": ["deserialization", "__reduce__", "adversarial", "poisoning",
                                "fickling", "modelscan", "inversion"],
    "pwn-playbook.md": ["checksec", "ret2libc", "rop", "canary", "one_gadget", "pwntools",
                        "format string", "heap", "fsop", "kernel", "srop", "tcache",
                        "seccomp"],
    "forensics-playbook.md": ["pcap", "tshark", "volatility", "sleuthkit", "protocol hierarchy",
                              "memory", "carv", "ntlmv2", "usn journal", "evtx", "docker",
                              "covert channel"],
    "crypto-playbook.md": ["rsa", "aes", "ecc", "mt19937", "wiener", "padding oracle",
                           "coppersmith", "lattice", "lll", "berlekamp", "xor",
                           "length extension", "prng"],
    "web-ctf-playbook.md": ["sqli", "ssti", "ssrf", "xss", "lfi", "command injection",
                            "jwt", "deserialization", "prototype pollution",
                            "race condition", "xxe", "graphql"],
    "blackbox-hunting-playbook.md": [
        "ssrf", "idor", "bypass", "chain", "crown jewel", "race condition",
        "graphql", "oauth", "mfa bypass", "saml", "smuggling",
        "deserialization", "cache poisoning", "lfi", "github actions",
        "7-question gate", "prior-art-query", "recon-gen",
    ],
}


def test_all_playbooks_exist_and_cover_concepts():
    for name, concepts in PLAYBOOKS.items():
        p = DATA / name
        assert p.is_file(), f"missing playbook: {name}"
        text = p.read_text(encoding="utf-8").lower()
        for c in concepts:
            assert c in text, f"{name} missing general concept: {c}"


BLACKBOX_WEB = (ROOT / "agents" / "blackbox-web-reviewer.md").read_text(encoding="utf-8")
BLACKBOX_API = (ROOT / "agents" / "blackbox-api-reviewer.md").read_text(encoding="utf-8")

# playbooks wired into blackbox agents instead of (or in addition to) the solver
BLACKBOX_PLAYBOOKS = {"blackbox-hunting-playbook.md"}


def test_playbooks_are_wired_into_the_solver():
    for name in PLAYBOOKS:
        if name in BLACKBOX_PLAYBOOKS:
            # blackbox playbooks must be in both blackbox agents AND the solver
            assert name in BLACKBOX_WEB, f"blackbox-web-reviewer does not reference {name}"
            assert name in BLACKBOX_API, f"blackbox-api-reviewer does not reference {name}"
            assert name in SOLVER, f"ctf-solver does not reference {name}"
        else:
            assert name in SOLVER, f"ctf-solver does not reference {name}"


def test_playbooks_not_overfit_to_one_event():
    # no committed playbook should hard-code a specific event's challenge/bot names
    forbidden = ["shopbot", "codelivly", "gencys", "clv{"]
    for name in PLAYBOOKS:
        text = (DATA / name).read_text(encoding="utf-8").lower()
        leaked = [w for w in forbidden if w in text]
        assert not leaked, f"{name} hard-codes event-specific names: {leaked}"
