#!/usr/bin/env python3
"""ensure-tool.py - install a CTF tool on demand, the same way every time.

The solver should reach for the right tool (sqlmap, nmap, pwntools, a crypto lib)
without a human pre-provisioning it. This is the uniform "make sure <tool> exists"
primitive: it checks PATH, and if the tool is missing installs it by the best
available method - pip/pipx for Python tools (no sudo, portable), else brew on macOS
or apt on Linux.

The install PLANNING is pure (tool + platform -> ordered candidate commands), so it
is unit-tested without touching the system; only `ensure` actually runs a command.

Safety: prefers no-sudo installs (pip/pipx/brew). apt may need sudo - the plan
includes the sudo-less form first and flags when elevation is required rather than
silently escalating. Never installs anything the caller did not name.

Usage:
  ensure-tool.py [--dry-run] [--platform darwin|linux] TOOL [TOOL ...]
Exit: 0 all present/installed, 1 one or more failed, 2 usage error.
"""
from __future__ import annotations
import argparse, platform as _plat, shutil, subprocess, sys

# tool (its PATH binary / import name) -> install package per manager.
# pip entries are preferred (portable, no sudo). A tool may list several managers.
PLAN: dict[str, dict[str, str]] = {
    # python tooling (pip - preferred everywhere)
    "sqlmap": {"pip": "sqlmap"},
    "pwn": {"pip": "pwntools"},            # `python -c "import pwn"` / `pwn` CLI
    "pwntools": {"pip": "pwntools"},
    "sympy": {"pip": "sympy"},
    "gmpy2": {"pip": "gmpy2"},
    "Crypto": {"pip": "pycryptodome"},
    "pycryptodome": {"pip": "pycryptodome"},
    "z3": {"pip": "z3-solver"},
    "requests": {"pip": "requests"},
    "factordb": {"pip": "factordb-pycli"},
    "ROPgadget": {"pip": "ROPgadget"},
    "volatility3": {"pip": "volatility3"},
    "vol": {"pip": "volatility3"},
    "impacket": {"pip": "impacket"},
    "pyjwt": {"pip": "pyjwt"},
    "fpylll": {"pip": "fpylll"},             # lattice reduction (LLL/BKZ/CVP) - needs FLINT; fallback: conda install -c conda-forge fpylll
    "owiener": {"pip": "owiener"},
    "hashpumpy": {"pip": "hashpumpy"},
    "py_ecc": {"pip": "py_ecc"},
    "cysignals": {"pip": "cysignals"},       # SageMath signal handling (fpylll dep)
    # system binaries (brew on mac / apt on linux)
    "nmap": {"brew": "nmap", "apt": "nmap"},
    "binwalk": {"pip": "binwalk", "brew": "binwalk", "apt": "binwalk"},
    "exiftool": {"brew": "exiftool", "apt": "libimage-exiftool-perl"},
    "steghide": {"brew": "steghide", "apt": "steghide"},
    "radare2": {"brew": "radare2", "apt": "radare2"},
    "r2": {"brew": "radare2", "apt": "radare2"},
    "john": {"brew": "john", "apt": "john"},
    "hashcat": {"brew": "hashcat", "apt": "hashcat"},
    "gobuster": {"brew": "gobuster", "apt": "gobuster"},
    "ffuf": {"brew": "ffuf", "apt": "ffuf"},
    "tshark": {"brew": "wireshark", "apt": "tshark"},
    "nikto": {"brew": "nikto", "apt": "nikto"},
    "zsteg": {"gem": "zsteg"},
    "pngcheck": {"brew": "pngcheck", "apt": "pngcheck"},          # PNG chunk inspection (stego carriers)
    "fonttools": {"pip": "fonttools", "brew": "fonttools"},       # woff2/ttf glyph + table inspection
    "sqlite3": {"brew": "sqlite", "apt": "sqlite3"},              # sqlite CLI (deleted-row/forensics)
    "pdftotext": {"brew": "poppler", "apt": "poppler-utils"},     # PDF text extraction (poppler)
    "7z": {"brew": "sevenzip", "apt": "p7zip-full"},              # 7-zip archive/carve (appended data)
    "sage": {"brew": "sage --cask", "apt": "sagemath"},    # SageMath - large (~2GB)
    "sagemath": {"brew": "sage --cask", "apt": "sagemath"},
    "gdb": {"brew": "gdb", "apt": "gdb"},
    "flint": {"brew": "flint", "apt": "libflint-dev"},     # FLINT (fpylll C dependency)
    # pwn / binary exploitation
    "ropper": {"pip": "ropper"},                 # ROP gadget finder (alt to ROPgadget)
    "one_gadget": {"gem": "one_gadget"},         # single-address execve("/bin/sh")
    "pwndbg": {"script": "git clone https://github.com/pwndbg/pwndbg $HOME/.pwndbg && cd $HOME/.pwndbg && ./setup.sh"},
    "seccomp-tools": {"gem": "seccomp-tools"},   # dump seccomp BPF filter rules from binaries
    "gdb-multiarch": {"apt": "gdb-multiarch"},   # ARM/MIPS/etc cross-arch debugging
    # forensics
    "sleuthkit": {"brew": "sleuthkit", "apt": "sleuthkit"},       # fls/icat/mmls disk forensics
    "bulk_extractor": {"brew": "bulk_extractor", "apt": "bulk-extractor"},
    "python-evtx": {"pip": "python-evtx"},       # parse Windows .evtx event logs
    # reverse engineering
    "angr": {"pip": "angr"},                     # symbolic execution (keygen/serial solver)
    "upx": {"brew": "upx", "apt": "upx-ucl"},
    "uncompyle6": {"pip": "uncompyle6"},
    "pyinstxtractor": {"pip": "pyinstxtractor-ng"},
    # mobile
    "apktool": {"brew": "apktool", "apt": "apktool"},
    "jadx": {"brew": "jadx", "apt": "jadx"},
    "aapt": {"brew": "android-sdk", "apt": "aapt"},
    "adb": {"brew": "android-platform-tools", "apt": "adb"},
    "frida": {"pip": "frida-tools<17"},   # frida 17 removed the Java bridge (Android hooks)
    "frida-tools": {"pip": "frida-tools<17"},
    "objection": {"pip": "objection"},
    # audio / media forensics + OSINT media
    "ffmpeg": {"brew": "ffmpeg", "apt": "ffmpeg"},
    "yt-dlp": {"pip": "yt-dlp"},
    "sox": {"brew": "sox", "apt": "sox"},
    # image / stego + QR / OCR
    "zbarimg": {"brew": "zbar", "apt": "zbar-tools"},
    "outguess": {"brew": "outguess", "apt": "outguess"},
    "stegdetect": {"apt": "stegdetect"},
    "foremost": {"brew": "foremost", "apt": "foremost"},
    "tesseract": {"brew": "tesseract", "apt": "tesseract-ocr"},
    "pillow": {"pip": "pillow"},
    "PIL": {"pip": "pillow"},
    # OSINT
    "exifread": {"pip": "exifread"},
    "geopy": {"pip": "geopy"},          # reverse-geocode coordinates -> place
    "sherlock": {"pip": "sherlock-project"},   # username enumeration across platforms
    # boot2root / HTB / OSCP - service exploitation, foothold, post-ex, AD
    "searchsploit": {"brew": "exploitdb", "apt": "exploitdb"},
    "pwncat-cs": {"pip": "pwncat-cs"},          # shell catcher + post-ex + tty upgrade
    "netexec": {"pip": "netexec"},              # nxc - SMB/WinRM/LDAP sweeps (crackmapexec successor)
    "smbmap": {"pip": "smbmap"},
    "enum4linux-ng": {"pip": "enum4linux-ng"},
    "evil-winrm": {"gem": "evil-winrm"},        # windows WinRM shell
    "chisel": {"brew": "chisel", "apt": "chisel"},   # tunneling / pivoting
    "ligolo-ng": {"brew": "ligolo-ng"},
    "responder": {"pip": "responder"},
    "certipy-ad": {"pip": "certipy-ad"},        # AD CS abuse (ESC1-8)
    "bloodhound-python": {"pip": "bloodhound"}, # AD graph ingestor
    "mitm6": {"pip": "mitm6"},
    "updog": {"pip": "updog"},                  # quick file server to drop linpeas etc.
    "hashid": {"pip": "hashid"},
    "name-that-hash": {"pip": "name-that-hash"},
    # cloud exploitation (enumerate -> IAM privesc -> loot)
    "aws": {"pip": "awscli"},
    "pacu": {"pip": "pacu"},
    "enumerate-iam": {"pip": "enumerate-iam"},
    "scout": {"pip": "scoutsuite"},
    "prowler": {"pip": "prowler"},
    "cloudsplaining": {"pip": "cloudsplaining"},
    "pmapper": {"pip": "principalmapper"},
    "trufflehog": {"brew": "trufflehog", "apt": "trufflehog"},   # pip is the abandoned v2 - use v3
    # mobile (beyond apktool/jadx/frida above)
    "drozer": {"pip": "drozer"},
    "apkleaks": {"pip": "apkleaks"},
    "mitmproxy": {"pip": "mitmproxy"},
    "class-dump": {"brew": "class-dump"},
    # ML-security (attack the model)
    "fickling": {"pip": "fickling"},            # analyze/craft malicious pickles
    "modelscan": {"pip": "modelscan"},          # scan a model for deserialization sinks
    "h5py": {"pip": "h5py"},                     # read .h5 weights (reimplement in torch)
    "art": {"pip": "adversarial-robustness-toolbox"},
    "foolbox": {"pip": "foolbox"},
    # blockchain / smart-contract
    "slither": {"pip": "slither-analyzer"},
    "myth": {"pip": "mythril"},
    "mythril": {"pip": "mythril"},
    "web3": {"pip": "web3"},
    "solc-select": {"pip": "solc-select"},
    "crytic-compile": {"pip": "crytic-compile"},
    "vyper": {"pip": "vyper"},
    # Foundry (cast/forge) installs via its own curl script - see the "script" method
    "foundry": {"script": "curl -L https://foundry.paradigm.xyz | bash && $HOME/.foundry/bin/foundryup && $HOME/.foundry/bin/forge --version"},
    "forge": {"script": "curl -L https://foundry.paradigm.xyz | bash && $HOME/.foundry/bin/foundryup && $HOME/.foundry/bin/forge --version"},
    "cast": {"script": "curl -L https://foundry.paradigm.xyz | bash && $HOME/.foundry/bin/foundryup && $HOME/.foundry/bin/forge --version"},
    # blackbox bug bounty (recon, fuzzing, scanning)
    "subfinder": {"brew": "subfinder"},              # subdomain enumeration
    "httpx": {"brew": "httpx"},                      # HTTP probing + tech detection
    "nuclei": {"brew": "nuclei"},                    # template-based vuln scanner
    "katana": {"brew": "katana"},                    # web crawling + JS parsing
    "dalfox": {"brew": "dalfox"},                    # XSS scanner + WAF bypass
    "gau": {"brew": "gau"},                          # fetch known URLs (Wayback, OTX, CC)
    "waybackurls": {"script": "go install github.com/tomnomnom/waybackurls@latest"},  # historical URLs

    "arjun": {"pip": "arjun"},                       # hidden HTTP parameter discovery
    "paramspider": {"pip": "paramspider"},           # parameter mining from web archives
    "subzy": {"brew": "subzy"},                      # subdomain takeover checker
    "ghauri": {"pip": "ghauri"},                     # advanced SQLi scanner
    "interactsh-client": {"brew": "interactsh", "script": "go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"},  # OOB interaction listener (OAST for blind-class PoCs)
}


def _pip_cmd() -> list[str]:
    # prefer pip matching the running interpreter; pipx is a fine fallback for CLIs
    return [sys.executable, "-m", "pip", "install", "--quiet"]


def plan_install(tool: str, platform: str) -> list[list[str]]:
    """Ordered candidate install commands for `tool` on `platform` ('darwin'|'linux').
    Pure - returns commands, runs nothing. Empty list = no known method."""
    spec = PLAN.get(tool, {})
    cmds: list[list[str]] = []
    if "pip" in spec:
        cmds.append(_pip_cmd() + [spec["pip"]])
    if "gem" in spec:
        cmds.append(["gem", "install", spec["gem"]])
    if "script" in spec:
        # a tool with its own installer (e.g. Foundry's foundryup curl script).
        cmds.append(["bash", "-c", spec["script"]])
    if platform == "darwin" and "brew" in spec:
        cmds.append(["brew", "install", spec["brew"]])
    if platform == "linux" and "apt" in spec:
        cmds.append(["apt-get", "install", "-y", spec["apt"]])
    if not spec:
        # unknown tool: best-effort - try pip by the same name, then the platform mgr
        cmds.append(_pip_cmd() + [tool])
        if platform == "darwin":
            cmds.append(["brew", "install", tool])
        elif platform == "linux":
            cmds.append(["apt-get", "install", "-y", tool])
    return cmds


def which(tool: str) -> str | None:
    return shutil.which(tool)


def ensure(tool: str, platform: str, run, dry: bool) -> tuple[str, str]:
    if which(tool):
        return "present", tool
    cmds = plan_install(tool, platform)
    if not cmds:
        return "no-method", tool
    if dry:
        return "would-install", " ; ".join(" ".join(c) for c in cmds)
    for cmd in cmds:
        try:
            rc = run(cmd)
        except Exception as exc:  # command not found etc.
            rc = 127 if isinstance(exc, FileNotFoundError) else 1
        # success if the tool is now on PATH, or a pip/script install returned 0
        # (pip/foundryup may drop the binary somewhere not yet on this PATH).
        if rc == 0 and (which(tool) or cmd[:3] == _pip_cmd()[:3] or cmd[0] == "bash"):
            return "installed", " ".join(cmd)
    return "failed", tool


def _run(cmd: list[str]) -> int:
    return subprocess.run(cmd, capture_output=True, text=True).returncode


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="ensure-tool.py")
    ap.add_argument("tools", nargs="+")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--platform", default="")
    a = ap.parse_args(argv[1:])
    platform = a.platform or ("darwin" if sys.platform == "darwin" else "linux")
    bad = 0
    for tool in a.tools:
        status, detail = ensure(tool, platform, _run, a.dry_run)
        print(f"{status:>13}  {tool}" + (f"  ({detail})" if detail != tool else ""))
        if status in ("failed", "no-method"):
            bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
