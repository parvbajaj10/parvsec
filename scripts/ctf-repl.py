#!/usr/bin/env python3
r"""ctf-repl.py - a persistent, stateful interactive tool session for the solver.

parvsec's solver makes one-shot bash calls: each `gdb -batch ...` / `python3 -c ...`
starts cold and loses all state. For pwn/rev that is a real handicap - EnIGMA and
D-CIPHER keep a LIVE gdb/pwntools/nc session the model steps turn by turn (set a
breakpoint, continue, inspect, send input, read output), which is how you actually
debug. This gives parvsec the same: a long-lived child process the solver drives
across separate tool calls.

How it survives between calls: `start` spawns a detached SERVER that owns the child
through a pty and listens on a per-session Unix socket. `send` / `read` / `stop`
are thin clients that connect to that socket. State (gdb context, python globals,
an open nc connection) persists in the child until you `stop` it.

Usage:
  ctf-repl.py start --id NAME --cmd "gdb ./chall"   [--dir DIR]
  ctf-repl.py send  --id NAME --input "b main"      [--timeout 5] [--dir DIR]
  ctf-repl.py send  --id NAME --input-file cmds.txt [--timeout 5]
  ctf-repl.py read  --id NAME                        [--timeout 3]
  ctf-repl.py stop  --id NAME
  ctf-repl.py list  [--dir DIR]

Typical loop for pwn:
  ctf-repl.py start --id dbg --cmd "gdb -q ./chall"
  ctf-repl.py send  --id dbg --input "b *main+42"
  ctf-repl.py send  --id dbg --input "run"
  ctf-repl.py send  --id dbg --input "x/8gx \$rsp"     # state from the previous step persists
  ctf-repl.py stop  --id dbg

Exit: 0 ok | 2 usage / session error.
Notes: newlines are appended to --input automatically (one command per send).
Output is captured until the child goes quiet (~quiescence) or --timeout elapses.
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import pty
import select
import signal
import socket
import sys
import time
from pathlib import Path


def _session_dir(base: str, sid: str) -> Path:
    root = Path(base) if base else Path(os.environ.get("TMPDIR", "/tmp")) / "parvsec-repl"
    return root / sid


def _sock_path(sdir: Path) -> Path:
    return sdir / "sock"


def _is_live(sdir: Path) -> bool:
    """A session is live iff its socket exists AND a server is actually accepting
    on it. A socket file left behind by a crashed server / self-exited child is
    STALE, not live."""
    sock_path = _sock_path(sdir)
    if not sock_path.exists():
        return False
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(1.0)
    try:
        s.connect(str(sock_path))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _clean_stale(sdir: Path) -> None:
    """Remove a stale socket/pid left by a dead server so `start --id same` works
    and `list` does not report a ghost. Callers MUST confirm the session is not
    live (via _is_live) before calling - never unlink a socket a live server owns."""
    for f in ("sock", "pid", "server_pid"):
        try:
            (sdir / f).unlink()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Server: owns the pty child, serves send/read/stop over a Unix socket.
# ---------------------------------------------------------------------------
DEAD = b"__REPL_CHILD_EXITED__"   # sentinel: the child process has gone away


def _extract_prompt(banner: bytes) -> bytes:
    """The tool's prompt is the last non-empty line of its start-up banner
    (e.g. b'bash-5.3$', b'(gdb)', b'>>>'). We wait for it to reappear to know a
    command finished. Empty when the tool has no prompt (raw nc); then we fall
    back to quiescence."""
    lines = [ln for ln in banner.replace(b"\r", b"").split(b"\n") if ln.strip()]
    if not lines:
        return b""
    return lines[-1].rstrip()


def _drain(master_fd: int, quiescence: float, timeout: float,
           prompt: bytes = b"") -> bytes:
    """Read a command's output from the pty. Correctness hinges on knowing when a
    command is DONE:

      * prompt known  -> read until the accumulated output ends with the prompt
        (that is exactly when gdb/python/bash finished and handed control back),
        capped by `timeout`. This survives a slow/delayed command like
        `sleep 1; echo DONE` and chunked output, which pure quiescence truncates.
      * prompt unknown -> read until an idle gap of `quiescence` AFTER some data
        arrived (best effort for prompt-less tools like raw nc), capped by timeout.

    Returns DEAD (a sentinel) with any partial output when the child has exited
    (pty read raises EIO / returns EOF), so send/read report a clean failure
    instead of echoing an I/O-error string as if it were command output."""
    out = bytearray()
    deadline = time.time() + timeout
    got_data = False
    prompt_tok = prompt.rstrip()
    while time.time() < deadline:
        remaining = max(0.0, deadline - time.time())
        # With no prompt we still want to bound the first-byte wait by the whole
        # remaining time; once data is flowing, poll at the quiescence cadence.
        wait = min(quiescence, remaining) if (got_data or prompt_tok) else remaining
        r, _, _ = select.select([master_fd], [], [], wait)
        if r:
            try:
                chunk = os.read(master_fd, 65536)
            except OSError:                       # EIO: child exited / pty closed
                return bytes(out) + DEAD
            if not chunk:                         # EOF: child exited
                return bytes(out) + DEAD
            out += chunk
            got_data = True
            if prompt_tok and out.rstrip().endswith(prompt_tok):
                break                             # command finished (prompt returned)
        else:
            # idle window elapsed
            if prompt_tok:
                continue                          # keep waiting (up to timeout) for the prompt
            if got_data:
                break                             # no prompt: settle once idle after data
            # no prompt, no data yet -> keep waiting until the deadline
    return bytes(out)


def _run_server(sdir: Path, cmd: list[str], quiescence: float) -> int:
    sdir.mkdir(parents=True, exist_ok=True)
    sock_path = _sock_path(sdir)
    if sock_path.exists():
        sock_path.unlink()

    pid, master_fd = pty.fork()
    if pid == 0:
        # child: become the target tool (gdb / python -i / nc / bash)
        os.execvp(cmd[0], cmd)
        os._exit(127)  # unreachable on success

    my_server_pid = os.getpid()
    (sdir / "pid").write_text(str(pid), encoding="utf-8")
    (sdir / "server_pid").write_text(str(my_server_pid), encoding="utf-8")
    (sdir / "cmd").write_text(" ".join(cmd), encoding="utf-8")

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(4)
    os.chmod(sock_path, 0o600)

    # let the child emit its banner/prompt, then remember the prompt token
    banner = _drain(master_fd, quiescence, timeout=2.0)
    banner = banner.replace(DEAD, b"")
    (sdir / "banner").write_bytes(banner)
    prompt = _extract_prompt(banner)

    def _child_dead() -> bool:
        try:
            wpid, _ = os.waitpid(pid, os.WNOHANG)
            return wpid == pid
        except ChildProcessError:
            return True
        except OSError:
            return False

    alive = True
    while alive:
        try:
            conn, _ = srv.accept()
        except OSError:
            break
        try:
            raw = b""
            while b"\n" not in raw:
                b = conn.recv(65536)
                if not b:
                    break
                raw += b
            if not raw:
                conn.close()
                continue
            req = json.loads(raw.decode("utf-8", "replace").splitlines()[0])
            op = req.get("op")
            if op in ("send", "read"):
                if _child_dead():
                    conn.sendall(DEAD)
                    alive = False            # child gone: tear the session down
                else:
                    if op == "send":
                        data = req.get("data", "")
                        if not data.endswith("\n"):
                            data += "\n"
                        try:
                            os.write(master_fd, data.encode())
                        except OSError:
                            conn.sendall(DEAD)
                            alive = False
                            conn.close()
                            continue
                    out = _drain(master_fd, quiescence,
                                 float(req.get("timeout", 5 if op == "send" else 3)),
                                 prompt)
                    conn.sendall(out)
                    if out.endswith(DEAD):
                        alive = False        # drain saw EOF/EIO: child exited
            elif op == "stop":
                conn.sendall(b"stopping")
                alive = False
            else:
                conn.sendall(b"ERR unknown op")
        except Exception as exc:  # never let one bad client kill the session
            try:
                conn.sendall(f"ERR {exc}".encode())
            except OSError:
                pass
        finally:
            conn.close()

    # teardown: kill AND reap the child so it never orphans/zombies, then remove
    # the socket + pid files so a later `start --id same` is not blocked by stale state.
    try:
        os.kill(pid, signal.SIGTERM)
        time.sleep(0.1)
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        os.waitpid(pid, 0)          # reap - no zombie
    except (ChildProcessError, OSError):
        pass
    try:
        srv.close()
    except OSError:
        pass
    # Only reclaim the socket/pid files if THIS server still owns them. A rapid
    # `stop; start` can spin up a successor that rebinds `sock` and rewrites
    # `server_pid` while we are tearing down; unlinking then would delete the
    # successor's live socket (the zero-delay-restart race). Guard against it.
    try:
        owner = (sdir / "server_pid").read_text(encoding="utf-8").strip()
    except OSError:
        owner = ""
    if owner == str(my_server_pid):
        for f in ("sock", "pid", "server_pid"):
            try:
                (sdir / f).unlink()
            except OSError:
                pass
    return 0


# ---------------------------------------------------------------------------
# Client ops
# ---------------------------------------------------------------------------
def _client(sdir: Path, req: dict, recv_timeout: float = 30.0) -> bytes | None:
    sock_path = _sock_path(sdir)
    if not sock_path.exists():
        return None
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(recv_timeout)
    try:
        s.connect(str(sock_path))
        s.sendall((json.dumps(req) + "\n").encode())
        chunks = []
        while True:
            try:
                b = s.recv(65536)
            except socket.timeout:
                break
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        s.close()


def cmd_start(a) -> int:
    sdir = _session_dir(a.dir, a.id)
    if _sock_path(sdir).exists():
        if _is_live(sdir):
            print(f"ctf-repl: session {a.id!r} already running (stop it first)", file=sys.stderr)
            return 2
        _clean_stale(sdir)   # stale socket from a dead server - clear it and proceed
    cmd = a.cmd if isinstance(a.cmd, list) else __import__("shlex").split(a.cmd)
    if not cmd:
        print("ctf-repl: --cmd is empty", file=sys.stderr)
        return 2
    # Detach: fork a daemon that runs the server; parent returns once the socket is up.
    pid = os.fork()
    if pid == 0:
        os.setsid()
        # close inherited stdio so we truly detach
        devnull = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            try:
                os.dup2(devnull, fd)
            except OSError:
                pass
        try:
            _run_server(sdir, cmd, a.quiescence)
        finally:
            os._exit(0)
    # parent: wait for the socket to appear
    for _ in range(100):
        if _sock_path(sdir).exists():
            time.sleep(0.2)  # let the banner drain
            print(f"ctf-repl: session {a.id!r} started ({' '.join(cmd)})")
            banner = (sdir / "banner")
            if banner.exists() and banner.stat().st_size:
                sys.stdout.write(banner.read_text(encoding="utf-8", errors="replace"))
            return 0
        time.sleep(0.05)
    print(f"ctf-repl: session {a.id!r} did not come up", file=sys.stderr)
    return 2


def _emit(sdir: Path, sid: str, out: bytes | None) -> int:
    """Shared response handling for send/read: surface a dead child or a server
    error as a CLEAN non-zero result, never as command output with rc 0."""
    if out is None:
        if _sock_path(sdir).exists():
            _clean_stale(sdir)  # socket present but not answering -> stale
        print(f"ctf-repl: no live session {sid!r} (start it first)", file=sys.stderr)
        return 2
    if DEAD in out:
        partial = out.replace(DEAD, b"")
        if partial.strip():
            sys.stdout.write(partial.decode("utf-8", "replace"))
        # The server tears down its OWN socket when the child dies - do NOT unlink
        # here (a concurrent restart could already own the path). If it is truly
        # stale, the next start/stop/list reclaims it after an _is_live check.
        print(f"ctf-repl: session {sid!r} ended (child process exited)", file=sys.stderr)
        return 2
    if out.startswith(b"ERR "):
        print(f"ctf-repl: {out.decode('utf-8', 'replace')}", file=sys.stderr)
        return 2
    sys.stdout.write(out.decode("utf-8", "replace"))
    return 0


def cmd_send(a) -> int:
    sdir = _session_dir(a.dir, a.id)
    data = a.input
    if a.input_file:
        data = Path(a.input_file).read_text(encoding="utf-8")
    if data is None:
        print("ctf-repl: give --input or --input-file", file=sys.stderr)
        return 2
    out = _client(sdir, {"op": "send", "data": data, "timeout": a.timeout})
    return _emit(sdir, a.id, out)


def cmd_read(a) -> int:
    sdir = _session_dir(a.dir, a.id)
    out = _client(sdir, {"op": "read", "timeout": a.timeout})
    return _emit(sdir, a.id, out)


def cmd_stop(a) -> int:
    sdir = _session_dir(a.dir, a.id)
    if not _is_live(sdir):
        # not live: clean any stale socket/pid so the id is reusable, report it
        if _sock_path(sdir).exists():
            _clean_stale(sdir)
            print(f"ctf-repl: session {a.id!r} was stale; cleaned up")
            return 0
        print(f"ctf-repl: no live session {a.id!r}", file=sys.stderr)
        return 2
    _client(sdir, {"op": "stop"})
    # the server unlinks its own socket on teardown; clean up just in case
    time.sleep(0.15)
    if _sock_path(sdir).exists():
        _clean_stale(sdir)
    print(f"ctf-repl: session {a.id!r} stopped")
    return 0


def cmd_list(a) -> int:
    root = Path(a.dir) if a.dir else Path(os.environ.get("TMPDIR", "/tmp")) / "parvsec-repl"
    if not root.exists():
        print("# no sessions")
        return 0
    live = []
    for d in root.iterdir():
        if not (d / "sock").exists():
            continue
        if _is_live(d):
            live.append(d.name)
        else:
            _clean_stale(d)  # opportunistically reap ghosts
    print(f"# {len(live)} live session(s): {', '.join(live) if live else '(none)'}")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="ctf-repl.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("start")
    ps.add_argument("--id", required=True)
    ps.add_argument("--cmd", required=True)
    ps.add_argument("--dir", default="")
    ps.add_argument("--quiescence", type=float, default=0.3)
    ps.set_defaults(func=cmd_start)

    pd = sub.add_parser("send")
    pd.add_argument("--id", required=True)
    pd.add_argument("--input", default=None)
    pd.add_argument("--input-file", default=None)
    pd.add_argument("--timeout", type=float, default=5.0)
    pd.add_argument("--dir", default="")
    pd.set_defaults(func=cmd_send)

    pr = sub.add_parser("read")
    pr.add_argument("--id", required=True)
    pr.add_argument("--timeout", type=float, default=3.0)
    pr.add_argument("--dir", default="")
    pr.set_defaults(func=cmd_read)

    pt = sub.add_parser("stop")
    pt.add_argument("--id", required=True)
    pt.add_argument("--dir", default="")
    pt.set_defaults(func=cmd_stop)

    pl = sub.add_parser("list")
    pl.add_argument("--dir", default="")
    pl.set_defaults(func=cmd_list)

    a = ap.parse_args(argv[1:])
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
