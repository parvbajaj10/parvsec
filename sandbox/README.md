# CTF sandbox

Linux container for the `ctf` lane. Build it once; `ctf-solver` uses it for
anything it must actually execute.

```bash
docker build -t parvsec-ctf:latest sandbox/
docker run --rm -it --network none -v "$PWD:/work" parvsec-ctf:latest
```

## Why it is not optional

**Safety.** `ctf-solver` is instructed never to run an untrusted challenge
binary on the host. Without a sandbox it can only analyse statically, which
caps what it can solve.

**Correctness.** pwn and much of rev target Linux glibc. Offsets, heap
behaviour, and libc gadgets differ on macOS, so an exploit built against host
libc will not transfer. `gdb` is also effectively unusable on arm64 macOS -
`lldb` covers local triage, but real heap work wants `gdb` + `pwndbg`, which
live here.

## What is inside

| Group | Contents |
|:--|:--|
| build/debug | gcc (+multilib), gdb + gdbserver + **pwndbg**, strace, ltrace, libc6-dbg |
| binary | binutils, elfutils, patchelf, radare2, upx, file, xxd |
| emulation | qemu-user (+static) - run non-x86 challenge binaries |
| python | pwntools, ROPgadget, capstone, unicorn, keystone, z3, pycryptodome, sympy, gmpy2, volatility3, oletools |
| ruby | one_gadget, seccomp-tools |
| forensics | binwalk, foremost, exiftool, steghide, tshark, sleuthkit |
| net | socat, netcat, curl, wget |

## Networking

The example run command uses `--network none` deliberately. Add networking only
for a challenge that must reach a remote service:

```bash
docker run --rm -it -v "$PWD:/work" parvsec-ctf:latest   # default bridge
```

Never grant `--network host`, and never mount anything above the challenge
working directory. `-v "$PWD:/work"` should point at one challenge's folder, not
your home directory.

## Architecture

On Apple Silicon this builds arm64 by default. For x86-64 challenges - most
of them - either build with `--platform linux/amd64` (emulated, slower but
correct) or use the bundled `qemu-user` inside an arm64 container:

```bash
docker build --platform linux/amd64 -t parvsec-ctf:amd64 sandbox/
```

Getting this wrong is a common source of confusing pwn failures: the binary
runs, but offsets and gadgets are from the wrong architecture.
