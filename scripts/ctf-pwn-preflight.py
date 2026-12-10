#!/usr/bin/env python3
"""ctf-pwn-preflight.py - can we actually run AND debug an x86-64 ELF right now?

Most pwn/rev challenges are x86-64. On Apple Silicon (and any arm64 host) that
needs either the amd64 Docker sandbox or qemu-user. The expensive failure mode is
discovering the sandbox is missing MID-SOLVE, after burning budget writing an
exploit you cannot run. Run this preflight FIRST when a pwn/rev challenge appears;
it returns a go/no-go with the exact one-line fix, so the solver either proceeds
or returns a clean `unsolvable` + `prerequisite` instead of flailing.

Verdict:
  ready    - Docker up AND the parvsec-ctf image present: run + gdb-debug amd64 ELFs.
  degraded - qemu-user present but no sandbox: can RUN amd64, limited debugging.
  blocked  - neither: static analysis only. Fix is printed.

Usage:  ctf-pwn-preflight.py [--json] [--image parvsec-ctf:latest]
Exit:   0 ready | 1 degraded | 2 blocked
"""
from __future__ import annotations

import argparse
import json
import platform
import shutil
import subprocess
import sys


def _run(cmd: list[str], timeout: int = 8) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (subprocess.TimeoutExpired, OSError):
        return 127, ""


def probe() -> dict:
    """Gather raw capability facts. Kept separate from verdict() so the decision
    logic is pure and testable."""
    facts = {
        "host_arch": platform.machine(),
        "docker_present": bool(shutil.which("docker")),
        "docker_daemon_up": False,
        "image_present": False,
        "qemu_amd64": bool(shutil.which("qemu-x86_64") or shutil.which("qemu-x86_64-static")),
        "gdb_present": bool(shutil.which("gdb") or shutil.which("gdb-multiarch")),
    }
    return facts


def probe_docker(image: str, facts: dict) -> dict:
    """The docker probes are separate + guarded because they can be slow when the
    daemon is down. Callers on a hot path may skip these."""
    if facts["docker_present"]:
        rc, _ = _run(["docker", "info"], timeout=8)
        facts["docker_daemon_up"] = rc == 0
        if facts["docker_daemon_up"]:
            rc, out = _run(["docker", "images", "-q", image], timeout=8)
            facts["image_present"] = rc == 0 and bool(out.strip())
    return facts


def verdict(facts: dict, image: str) -> dict:
    """Pure decision from capability facts -> (verdict, fix)."""
    host_arm = facts["host_arch"] in ("arm64", "aarch64")

    if facts.get("docker_daemon_up") and facts.get("image_present"):
        return {
            "verdict": "ready",
            "can_run_amd64": True,
            "can_debug_amd64": facts["gdb_present"] or True,  # gdb ships in the image
            "fix": None,
            "note": "Run + debug x86-64 ELFs in the sandbox: "
                    f"docker run --rm -v \"$PWD:/work\" -w /work {image} "
                    "gdb -batch -ex '...' ./chall",
        }

    if facts.get("qemu_amd64"):
        return {
            "verdict": "degraded",
            "can_run_amd64": True,
            "can_debug_amd64": facts["gdb_present"],
            "fix": f"Build the sandbox for full gdb debugging: "
                   f"scripts/install-ctf-toolchain.sh --tier pwn --docker "
                   f"(builds {image}"
                   + (", pass --platform linux/amd64 on arm64)" if host_arm else ")"),
            "note": "qemu-user can RUN amd64 binaries; debugging is limited without "
                    "the sandbox. Prefer building the image before a heavy pwn solve.",
        }

    # blocked
    if facts.get("docker_present") and not facts.get("docker_daemon_up"):
        fix = "Start Docker (the daemon is not running), then: " \
              "scripts/install-ctf-toolchain.sh --tier pwn --docker"
    elif facts.get("docker_present"):
        fix = f"Build the amd64 sandbox: scripts/install-ctf-toolchain.sh " \
              f"--tier pwn --docker" + (" --platform linux/amd64" if host_arm else "")
    else:
        fix = "Install Docker (preferred) or qemu-user. Then: " \
              "scripts/install-ctf-toolchain.sh --tier pwn --docker"
    return {
        "verdict": "blocked",
        "can_run_amd64": False,
        "can_debug_amd64": False,
        "fix": fix,
        "note": "Static analysis only until fixed. For a pwn/rev challenge, return "
                "unsolvable with prerequisite='parvsec-ctf sandbox' rather than "
                "burning budget writing an exploit you cannot run.",
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="ctf-pwn-preflight.py")
    ap.add_argument("--image", default="parvsec-ctf:latest")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-docker-probe", action="store_true",
                    help="skip the (potentially slow) docker daemon/image probes")
    a = ap.parse_args(argv[1:])

    facts = probe()
    if not a.no_docker_probe:
        facts = probe_docker(a.image, facts)
    v = verdict(facts, a.image)
    result = {**v, "facts": facts, "image": a.image}

    if a.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"pwn preflight: {v['verdict'].upper()} "
              f"(host {facts['host_arch']}, docker_up={facts.get('docker_daemon_up')}, "
              f"image={facts.get('image_present')}, qemu={facts['qemu_amd64']}, "
              f"gdb={facts['gdb_present']})")
        print(f"  {v['note']}")
        if v["fix"]:
            print(f"  FIX: {v['fix']}")

    return {"ready": 0, "degraded": 1, "blocked": 2}[v["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
