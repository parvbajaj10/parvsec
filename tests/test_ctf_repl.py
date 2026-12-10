"""Tests for scripts/ctf-repl.py - the persistent interactive tool session.

Proves the load-bearing property: state set in one CLI call survives into a LATER
separate CLI call (that is the whole point vs one-shot bash). Uses `python3 -i` and
`bash` as stand-in children so no gdb/pwntools is required in CI."""
from __future__ import annotations
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "ctf-repl.py"


def run(*a, timeout=30):
    return subprocess.run([sys.executable, str(SCRIPT), *a],
                          capture_output=True, text=True, timeout=timeout)


def test_state_persists_across_separate_calls():
    with tempfile.TemporaryDirectory() as d:
        try:
            r = run("start", "--id", "s", "--cmd", "bash --norc -i", "--dir", d)
            assert r.returncode == 0, r.stderr
            # set state in ONE invocation
            run("send", "--id", "s", "--input", "MARKER=alpha_beta", "--dir", d)
            # read it back in a SEPARATE invocation - proves the child is still alive
            out = run("send", "--id", "s", "--input", "echo GOT-$MARKER", "--dir", d)
            assert "GOT-alpha_beta" in out.stdout
        finally:
            run("stop", "--id", "s", "--dir", d)


def test_python_repl_keeps_globals():
    with tempfile.TemporaryDirectory() as d:
        try:
            r = run("start", "--id", "py", "--cmd", f"{sys.executable} -i -q", "--dir", d)
            assert r.returncode == 0, r.stderr
            run("send", "--id", "py", "--input", "x = 6 * 7", "--dir", d)
            out = run("send", "--id", "py", "--input", "print('ANSWER', x)", "--dir", d)
            assert "ANSWER 42" in out.stdout
        finally:
            run("stop", "--id", "py", "--dir", d)


def test_list_shows_live_then_gone():
    with tempfile.TemporaryDirectory() as d:
        run("start", "--id", "L", "--cmd", "bash --norc -i", "--dir", d)
        out = run("list", "--dir", d)
        assert "L" in out.stdout and "1 live" in out.stdout
        run("stop", "--id", "L", "--dir", d)
        time.sleep(0.3)
        out2 = run("list", "--dir", d)
        assert "0 live" in out2.stdout or "none" in out2.stdout


def test_send_to_missing_session_errors():
    with tempfile.TemporaryDirectory() as d:
        r = run("send", "--id", "nope", "--input", "x", "--dir", d)
        assert r.returncode == 2 and "no live session" in r.stderr


def test_delayed_output_not_truncated():
    # `sleep 1; echo DONE` - pure quiescence draining truncated this; prompt-aware
    # draining must wait for the prompt to return and capture DONE.
    with tempfile.TemporaryDirectory() as d:
        try:
            run("start", "--id", "slow", "--cmd", "bash --norc -i", "--dir", d)
            out = run("send", "--id", "slow", "--input", "sleep 1; echo DELAYED_DONE",
                      "--timeout", "10", "--dir", d)
            assert "DELAYED_DONE" in out.stdout
        finally:
            run("stop", "--id", "slow", "--dir", d)


def test_chunked_output_all_captured():
    with tempfile.TemporaryDirectory() as d:
        try:
            run("start", "--id", "ch", "--cmd", "bash --norc -i", "--dir", d)
            out = run("send", "--id", "ch",
                      "--input", "for i in 1 2 3; do echo LN$i; sleep 0.4; done",
                      "--timeout", "10", "--dir", d)
            assert "LN1" in out.stdout and "LN2" in out.stdout and "LN3" in out.stdout
        finally:
            run("stop", "--id", "ch", "--dir", d)


def test_send_after_child_exit_is_clean_error():
    with tempfile.TemporaryDirectory() as d:
        run("start", "--id", "die", "--cmd", "bash --norc -i", "--dir", d)
        run("send", "--id", "die", "--input", "exit", "--dir", d)
        time.sleep(0.4)
        r = run("send", "--id", "die", "--input", "echo NOPE", "--dir", d)
        assert r.returncode == 2  # clean failure, not rc 0 with an ERR string
        assert "NOPE" not in r.stdout


def test_restart_same_id_after_death():
    with tempfile.TemporaryDirectory() as d:
        run("start", "--id", "re", "--cmd", "bash --norc -i", "--dir", d)
        run("send", "--id", "re", "--input", "exit", "--dir", d)
        time.sleep(0.4)
        try:
            r = run("start", "--id", "re", "--cmd", "bash --norc -i", "--dir", d)
            assert r.returncode == 0, r.stderr  # stale socket must not block restart
            out = run("send", "--id", "re", "--input", "echo REBORN", "--dir", d)
            assert "REBORN" in out.stdout
        finally:
            run("stop", "--id", "re", "--dir", d)


def test_double_stop_is_clean():
    with tempfile.TemporaryDirectory() as d:
        run("start", "--id", "ds", "--cmd", "bash --norc -i", "--dir", d)
        r1 = run("stop", "--id", "ds", "--dir", d)
        assert r1.returncode == 0
        r2 = run("stop", "--id", "ds", "--dir", d)
        assert r2.returncode == 2  # already gone, clean


def test_double_start_refused():
    with tempfile.TemporaryDirectory() as d:
        try:
            run("start", "--id", "dup", "--cmd", "bash --norc -i", "--dir", d)
            r = run("start", "--id", "dup", "--cmd", "bash --norc -i", "--dir", d)
            assert r.returncode == 2 and "already running" in r.stderr
        finally:
            run("stop", "--id", "dup", "--dir", d)
