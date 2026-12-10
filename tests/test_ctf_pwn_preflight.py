"""Tests for scripts/ctf-pwn-preflight.py - the verdict logic is pure + tested."""
from __future__ import annotations
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("pf", ROOT / "scripts" / "ctf-pwn-preflight.py")
pf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pf)

IMG = "parvsec-ctf:latest"


def _facts(**kw):
    base = dict(host_arch="arm64", docker_present=True, docker_daemon_up=False,
                image_present=False, qemu_amd64=False, gdb_present=False)
    base.update(kw)
    return base


def test_ready_when_docker_up_and_image_present():
    v = pf.verdict(_facts(docker_daemon_up=True, image_present=True), IMG)
    assert v["verdict"] == "ready" and v["can_run_amd64"] is True and v["fix"] is None


def test_degraded_with_qemu_only():
    v = pf.verdict(_facts(qemu_amd64=True), IMG)
    assert v["verdict"] == "degraded" and v["can_run_amd64"] is True
    assert "install-ctf-toolchain" in v["fix"]


def test_blocked_when_nothing_available():
    v = pf.verdict(_facts(docker_present=False), IMG)
    assert v["verdict"] == "blocked" and v["can_run_amd64"] is False
    assert "Docker" in v["fix"] or "qemu" in v["fix"]


def test_blocked_daemon_down_hints_start_docker():
    v = pf.verdict(_facts(docker_present=True, docker_daemon_up=False), IMG)
    assert v["verdict"] == "blocked"
    assert "Start Docker" in v["fix"]


def test_arm64_fix_mentions_platform_flag():
    # daemon up, image absent, no qemu, arm64 host -> blocked with a build fix that
    # must include the --platform linux/amd64 flag (offsets from wrong arch waste steps)
    v = pf.verdict(_facts(docker_present=True, docker_daemon_up=True,
                          image_present=False, host_arch="arm64"), IMG)
    assert v["verdict"] == "blocked"
    assert "linux/amd64" in v["fix"]


def test_probe_returns_expected_keys():
    facts = pf.probe()
    for k in ("host_arch", "docker_present", "qemu_amd64", "gdb_present"):
        assert k in facts
