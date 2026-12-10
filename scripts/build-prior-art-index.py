#!/usr/bin/env python3
"""build-prior-art-index.py - index a CTF-writeup corpus into a queryable,
category-separated index.csv for prior-art-query.py.

CTF writeup repos rarely tag category, so we INFER it per writeup by keyword
scoring the content (web / pwn / crypto / reverse / forensics / misc / osint).
Output columns: category,title,link,tags  (the schema prior-art-query.py reads
alongside the HackerOne data.csv schema).

Usage:
    build-prior-art-index.py --corpus <writeup-dir> [--out <index.csv>]
                             [--base-url https://github.com/<owner>/<repo>/blob/main]
Exit: 0 ok, 2 usage/corpus error.
"""
from __future__ import annotations
import argparse, csv, re, sys
from pathlib import Path

CATEGORY_KW = {
    "pwn":       ["buffer overflow", "rop ", "ret2", "libc", "shellcode", "heap",
                  "format string", "gdb", "pwntools", "canary", "got ", "plt ",
                  "use-after-free", "double free", "stack pivot", "seccomp", "one_gadget"],
    "crypto":    ["rsa", "aes", "ecb", "cbc", " xor ", "cipher", "plaintext",
                  "modulus", "coppersmith", "lattice", "lcg", "ecc", "elliptic",
                  "diffie", "padding oracle", "nonce", "factordb", " gcd", " sage", "wiener"],
    "reverse":   ["ghidra", "ida ", "disassembl", "decompil", "reverse engineer",
                  "objdump", "radare", "angr", "binary ninja", "assembly", " elf ",
                  "unpack", "obfuscat", ".exe", "wasm", "vm-based", "bytecode"],
    "forensics": ["pcap", "wireshark", "volatility", "memory dump", "steghide",
                  "zsteg", "binwalk", "exiftool", "disk image", "carve", "stego",
                  "steganograph", "registry", "usb pcap", "audacity", "spectrogram"],
    "network":   ["nmap", "netcat", "scapy", "arp spoof", "arp poison", "mitm",
                  "dns tunnel", "dns exfil", " snmp", "modbus", "network protocol",
                  "packet craft", "port scan", "smb relay", "lateral movement",
                  "network pivot", "protocol reverse", "s7comm", "bacnet", "dnp3",
                  "traffic analysis", "network service", "tcp stream", "udp packet",
                  "port knock", "tls handshake", "network capture", "netflow",
                  "wireshark filter", "tshark", "man-in-the-middle", "dns spoof"],
    "web":       ["http", "xss", "sql injection", "sqli", "ssrf", "ssti", "jwt",
                  "cookie", "csrf", "flask", "nodejs", "graphql", "cors",
                  "prototype pollution", "deserializ", "xxe", "lfi", "rfi",
                  "request smuggl", "session", "burp", "/api/", "web cache"],
    "osint":     ["osint", "geolocation", "google dork", "wayback", "shodan",
                  "reverse image", "exif gps", "social media", "username enum"],
    "cloud":     [" aws", " s3 ", "s3 bucket", " iam ", "lambda", "gcp", "azure",
                  "kubernetes", "k8s", "docker escape", "container escape",
                  "metadata endpoint", "169.254.169.254", "imds", " ecr", " eks",
                  "cloudformation", "serverless", "sts assume", "role assumption",
                  "gcp metadata", "storage bucket", "terraform state"],
    "ai-ml":     ["prompt injection", "jailbreak", " llm", "large language model",
                  "system prompt", "guardrail", "ai agent", "rag ", "model extraction",
                  "membership inference", "data poisoning", "adversarial example",
                  "safetensors", "onnx", "ai security", "llm security",
                  "gpt", "system prompt", "adversarial example", "model extraction",
                  "membership inference", "pickle model", "tensorflow", "pytorch",
                  "safetensors", "langchain", " rag ", "embedding", "model poison",
                  "ai security", "chatbot", "guardrail", "prompt leak"],
    "blockchain":["solidity", "smart contract", "ethereum", "reentrancy", " web3",
                  " evm ", "erc-20", "erc20", "erc-721", " nft", " defi ", "gas limit",
                  "delegatecall", "selfdestruct", "flash loan", "foundry", "hardhat",
                  "block.timestamp", "tx.origin"],
    "active-directory": ["kerberos", "ldap injection", "bloodhound", "ntlm",
                  "kerberoast", "active directory", "domain controller", "mimikatz",
                  " gpo", "as-rep", "asreproast", "dcsync", "silver ticket",
                  "golden ticket", "smb relay", "secretsdump", "impacket"],
    "hardware":  ["firmware", " uart", " jtag", "side channel", "glitch", " sdr",
                  " i2c", " spi", "bootloader", "fault injection", "power analysis",
                  "logic analyzer", "bus pirate", "flash dump", "rtl-sdr"],
    "mobile":    ["android", " apk", " ios ", "frida", "smali", " dex", "objection",
                  "react native", "keystore", "jadx", "mobile app", "plist",
                  "shared preferences", "root detection", "ssl pinning"],
    "misc-jail": ["pyjail", "sandbox escape", "bash jail", "esolang", "brainfuck",
                  " qr ", "audio", "rf ", "morse", "esoteric"],
}
KNOWN = set(CATEGORY_KW)

# Path-based category hints. CTF writeup repos very often lay writeups out as
# <event>/<category>/<challenge>/README.md, so a path segment that IS a category
# name is far more reliable than keyword-guessing - especially for the rare
# categories where content keywords are sparse. Exact (normalized) segment match
# only, to avoid false hits. Priority: rarer/more-specific first.
PATH_CAT = {
    "blockchain": {"blockchain", "web3", "smartcontract", "smartcontracts",
                   "solidity", "ethereum", "evm", "defi", "cryptocurrency",
                   "bitcoin", "nft"},
    "ai-ml": {"ai", "ml", "aiml", "aisecurity", "llm", "machinelearning",
              "promptinjection", "genai"},
    "active-directory": {"activedirectory", "ad", "kerberos"},
    "hardware": {"hardware", "hw", "rf", "sdr", "radio", "embedded", "iot",
                 "firmware", "sidechannel", "ics", "scada"},
    "mobile": {"mobile", "android", "ios", "apk"},
    "cloud": {"cloud", "aws", "azure", "gcp", "kubernetes", "k8s", "docker",
              "devops", "container", "serverless"},
    "network": {"network", "net", "networking", "protocol", "traffic", "mitm", "packet"},
    "osint": {"osint", "recon", "geoint", "reconnaissance"},
    "misc-jail": {"jail", "pyjail", "sandbox", "esolang", "esoteric"},
    "forensics": {"forensics", "forensic", "pcap", "stego", "steganography",
                  "networkforensics", "memoryforensics"},
    "reverse": {"reverse", "reversing", "rev", "re", "reverseengineering",
                "reverseeng"},
    "pwn": {"pwn", "pwnable", "pwnables", "binary", "binaryexploitation",
            "binexp", "exploitation", "exploit", "kernel"},
    "crypto": {"crypto", "cryptography", "cryptographie"},
    "web": {"web", "websec", "webexploitation", "webexploit", "webapp"},
}
PATH_PRIORITY = ["blockchain", "ai-ml", "active-directory", "hardware", "mobile",
                 "cloud", "osint", "misc-jail", "network", "forensics", "reverse",
                 "pwn", "crypto", "web"]


def _norm(seg: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", seg.lower())


def path_category(rel) -> str | None:
    """Highest-priority category whose name appears as a path segment, else None."""
    segs = {_norm(p) for p in rel.parts[:-1]}  # drop the filename
    for cat in PATH_PRIORITY:
        if segs & PATH_CAT[cat]:
            return cat
    return None


def tags_for(text: str, cat: str) -> list[str]:
    return [k.strip() for k in CATEGORY_KW.get(cat, []) if k in text][:5]


def categorize(text: str) -> tuple[str, list[str]]:
    t = text.lower()
    scores = {c: sum(t.count(k) for k in kws) for c, kws in CATEGORY_KW.items()}
    best = max(scores, key=scores.get)
    if scores[best] == 0:
        return "misc", []
    tags = [k.strip() for k in CATEGORY_KW[best] if k in t][:5]
    return best, tags


def title_of(md: str, fallback: str) -> str:
    m = re.search(r'^#\s+(.+)', md, re.M)
    return (m.group(1).strip() if m else fallback)[:120]


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--out", default=None)
    ap.add_argument("--base-url", default="")
    a = ap.parse_args(argv[1:])
    root = Path(a.corpus).expanduser()
    if not root.is_dir():
        print(f"corpus not a dir: {root}", file=sys.stderr); return 2
    out = Path(a.out) if a.out else root / "index.csv"

    rows = []
    for md in root.rglob("*.md"):
        rel = md.relative_to(root)
        # skip repo/event-level meta READMEs (leaf challenge writeups only)
        if md.name.lower() == "readme.md" and len(rel.parts) <= 2:
            continue
        try:
            text = md.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if len(text) < 120:
            continue
        # path layout (<event>/<category>/...) is a stronger signal than content
        # keywords for the rare categories; fall back to content categorization.
        pcat = path_category(rel)
        if pcat:
            cat = pcat
            tags = tags_for(text.lower(), pcat)
        else:
            cat, tags = categorize(text)
        # title: the challenge dir name is usually the best label
        chal = rel.parts[-2] if md.name.lower() == "readme.md" and len(rel.parts) >= 2 else md.stem
        title = title_of(text, chal)
        event = rel.parts[0] if rel.parts else ""
        link = (a.base_url.rstrip("/") + "/" + str(rel)) if a.base_url else str(rel)
        rows.append({"category": cat, "title": f"{title} [{event}]",
                     "link": link, "tags": " ".join(tags)})

    # Preserve external-URL rows (e.g. CTFtime writeups appended by
    # fetch-ctftime-writeups.py) across a rebuild: local-file rows are
    # regenerated from the tree above, but http(s) links have no local file to
    # rediscover, so carry them forward and dedup by (title, link).
    seen = {(r["title"], r["link"]) for r in rows}
    carried = 0
    if out.exists():
        with out.open(encoding="utf-8", errors="replace") as fh:
            for r in csv.DictReader(fh):
                link = (r.get("link") or "").strip()
                key = ((r.get("title") or "").strip(), link)
                if link.startswith(("http://", "https://")) and key not in seen:
                    seen.add(key)
                    rows.append({"category": r.get("category", "misc"),
                                 "title": key[0], "link": link,
                                 "tags": r.get("tags", "")})
                    carried += 1

    with out.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["category", "title", "link", "tags"])
        w.writeheader(); w.writerows(rows)
    if carried:
        print(f"carried forward {carried} external-URL rows")

    from collections import Counter
    dist = Counter(r["category"] for r in rows)
    print(f"indexed {len(rows)} writeups -> {out}")
    for c in sorted(dist, key=lambda x: -dist[x]):
        print(f"  {c:>10}: {dist[c]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
