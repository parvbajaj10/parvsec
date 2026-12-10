"""Tests for scripts/ensure-tool.py - on-demand tool install. Planning is pure;
`ensure` is driven with an injected runner + monkeypatched which (no real installs)."""
from __future__ import annotations
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ensuretool", ROOT / "scripts" / "ensure-tool.py")
et = importlib.util.module_from_spec(spec)
spec.loader.exec_module(et)


def test_plan_prefers_pip_for_python_tools():
    cmds = et.plan_install("sqlmap", "linux")
    assert cmds and "pip" in " ".join(cmds[0])          # pip first, no sudo


def test_plan_uses_brew_on_darwin_apt_on_linux():
    mac = et.plan_install("nmap", "darwin")
    lin = et.plan_install("nmap", "linux")
    assert any("brew" in " ".join(c) for c in mac)
    assert any("apt-get" in " ".join(c) for c in lin)
    # nmap has no pip -> darwin plan should not contain apt
    assert not any("apt-get" in " ".join(c) for c in mac)


def test_plan_script_install_for_foundry():
    cmds = et.plan_install("foundry", "darwin")
    assert cmds and cmds[0][0] == "bash" and "foundryup" in cmds[0][2]


def test_plan_cloud_and_blockchain_tools_present():
    assert any("pacu" in " ".join(c) for c in et.plan_install("pacu", "linux"))
    assert any("slither-analyzer" in " ".join(c) for c in et.plan_install("slither", "linux"))
    assert any("drozer" in " ".join(c) for c in et.plan_install("drozer", "linux"))


def test_plan_unknown_tool_best_effort():
    cmds = et.plan_install("some-obscure-tool", "linux")
    assert cmds  # tries pip-by-name then apt-by-name
    assert "some-obscure-tool" in " ".join(cmds[0])


def test_ensure_present_is_noop(monkeypatch):
    monkeypatch.setattr(et, "which", lambda t: "/usr/bin/" + t)
    status, _ = et.ensure("nmap", "linux", run=lambda c: (_ for _ in ()).throw(AssertionError("must not run")), dry=False)
    assert status == "present"


def test_ensure_dry_run_plans_without_running(monkeypatch):
    monkeypatch.setattr(et, "which", lambda t: None)
    status, detail = et.ensure("sqlmap", "linux", run=lambda c: (_ for _ in ()).throw(AssertionError("dry must not run")), dry=True)
    assert status == "would-install" and "sqlmap" in detail


def test_ensure_installs_via_first_successful_command(monkeypatch):
    calls = {"n": 0}
    present = {"v": None}
    def fake_which(t):
        return present["v"]
    def fake_run(cmd):
        calls["n"] += 1
        present["v"] = "/opt/pwn"   # after install, it's on PATH
        return 0
    monkeypatch.setattr(et, "which", fake_which)
    status, detail = et.ensure("pwntools", "linux", run=fake_run, dry=False)
    assert status == "installed" and calls["n"] == 1


def test_ensure_reports_failed_when_all_commands_fail(monkeypatch):
    monkeypatch.setattr(et, "which", lambda t: None)
    status, _ = et.ensure("nmap", "linux", run=lambda c: 1, dry=False)
    assert status == "failed"
