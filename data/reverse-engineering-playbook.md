# Reverse engineering playbook (CTF + crackme + malware triage)

Method: TRIAGE -> STATIC to find the check -> understand the transform -> recover
the flag by reversing it, solving symbolically, or observing dynamically. Pull prior art:
`prior-art-query.py --corpus ~/.parvsec/prior-art/ctf-writeups --category reverse --keyword "<angr|vm|xor|keygen>"`
and `--corpus ~/.parvsec/prior-art/notes`.

## 1. Setup
```bash
python3 {plugin_root}/scripts/ensure-tool.py radare2 gdb upx pwntools angr
pip install frida-tools angr qiling uncompyle6 capstone lief z3-solver
```

## 2. Triage decision tree (always first)
```bash
file bin; strings -n6 bin | less; nm bin 2>/dev/null; readelf -a bin 2>/dev/null
checksec --file=bin
```

Route by type:

| Signal | Type | Route |
|--------|------|-------|
| `ELF` 32/64-bit | Native ELF | Sec 4 Static |
| `PE32` / `PE32+` | Windows PE | Sec 4 + x64dbg |
| `Mach-O` | macOS/iOS | Sec 11 Platforms |
| `go.buildid`, `runtime.gopanic` | Go | Sec 8a Go |
| `core::panicking`, `_ZN`, `.rustc` | Rust | Sec 8b Rust |
| `.NET`, `mscorlib` | .NET assembly | Sec 8c .NET |
| PyInstaller marker, `PYZ` | Packed Python | Sec 8d Python |
| `classes.dex`, `AndroidManifest` | Android APK | Sec 8e Java/Kotlin |
| WASM magic `\x00asm` | WebAssembly | Sec 8f WASM |
| `__swift5_*` sections | Swift | Sec 8g |
| High entropy + few strings | Packed/UPX | `upx -d` or dump from memory |
| VM dispatch loop, switch table | Custom VM | Sec 7 |

## 3. Quick wins (try before deep-diving)
```bash
strings bin | grep -iE "flag\{|CTF\{|pico|key|secret|password"
rabin2 -z bin | grep -i "flag"
xxd bin | grep -i flag
ltrace ./bin              # strcmp shows BOTH operands = flag
strace -f -s 500 ./bin
echo "AAAA" | ./bin
```
**Rule**: strings/ltrace before hand-reversing; angr before manually inverting.

## 4. Static analysis: find the check, understand the transform

```bash
r2 -A ./bin; afl; axt @ str.Wrong; pdf @ main
# In Ghidra: search xrefs from "Wrong"/"Fail" strings -> branch = check function
```

**Transform patterns:**

| Pattern | Solve |
|---------|-------|
| `strcmp`/`memcmp` to hardcoded | That string IS the flag (or decode it) |
| XOR/add/sub/rol vs key or index | Reverse op on stored ciphertext |
| Per-char check or constraint | angr/Z3 (Sec 5) |
| Custom VM/bytecode interpreter | Sec 7 |
| Obfuscated strings | Find decrypt routine, replicate in Python |

**Comparison direction** (critical): (1) `transform(input) == stored` -> reverse
transform on stored. (2) `transform(stored) == flag` -> just apply transform.

**Common encryption**: single-byte XOR (try 256), known-plaintext XOR (`flag{`),
XOR with position index (`^ i`) layered with repeating key, RC4 with hardcoded key.

```python
# XOR with repeating key + position index
enc = bytes.fromhex("...")
known = b"flag{"
for klen in range(2, 33):
    key = bytearray(klen); ok = True
    for i, b in enumerate(known):
        ki = i % klen; v = (enc[i] ^ i) ^ b
        if key[ki] != 0 and key[ki] != v: ok = False; break
        key[ki] = v
    if not ok: continue
    pt = bytes((enc[i] ^ i) ^ key[i % klen] for i in range(len(enc)))
    if all(32 <= c < 127 for c in pt): print(klen, key, pt)
```

Deep dive: `{external_skills}/ctf-reverse/tools.md` (GDB, Ghidra, Radare2, Binary Ninja)

## 5. Symbolic execution with angr

**When**: flag-checkers, keygens, maze binaries, constraint-heavy checks.
**Not**: heavy crypto, floating-point, custom VMs (path explosion), heavy anti-analysis.

### Basic (stdin)
```python
import angr, claripy
proj = angr.Project("./bin", auto_load_libs=False)
simgr = proj.factory.simgr()
simgr.explore(find=0x401234, avoid=0x401256)  # addrs of "Correct"/"Wrong"
if simgr.found: print("Flag:", simgr.found[0].posix.dumps(0))
```

### With constraints (printable, known prefix)
```python
flag_len = 32
flag_chars = [claripy.BVS(f'c{i}', 8) for i in range(flag_len)]
flag = claripy.Concat(*flag_chars + [claripy.BVV(b'\n')])
state = proj.factory.entry_state(stdin=flag)
for c in flag_chars:
    state.solver.add(c >= 0x20); state.solver.add(c <= 0x7e)
for i, ch in enumerate(b"flag{"): state.solver.add(flag_chars[i] == ch)
state.solver.add(flag_chars[-1] == ord('}'))
simgr = proj.factory.simgr(state)
simgr.explore(find=0x401234, avoid=0x401256)
if simgr.found: print(simgr.found[0].solver.eval(flag, cast_to=bytes))
```

### argv input
```python
state = proj.factory.entry_state(args=["./bin", claripy.BVS("flag", 8*32)])
```

### Find by output (no addresses)
```python
simgr.explore(find=lambda s: b"Correct" in s.posix.dumps(1),
              avoid=lambda s: b"Wrong" in s.posix.dumps(1))
```

### Speed tuning
```python
simgr.use_technique(angr.exploration_techniques.DFS())  # DFS for flag checkers
@proj.hook(0x401100, length=5)
def skip_printf(state): pass  # hook expensive/irrelevant functions
```

Deep dive: `{external_skills}/ctf-reverse/tools-dynamic.md` (angr full API, hooking, CFG)

## 6. Dynamic analysis

### GDB
```bash
gdb ./bin
start                       # resolves PIE base
b *main+0xca                # PIE-relative breakpoint
b strcmp                     # break on strcmp
run
x/s $rsi                    # dump "expected" string (often the flag)
set $eax=0                  # force comparison to succeed
```
**Memory dump**: break at final comparison, enter any input of correct length,
`x/s $rsi` dumps the computed flag. Watch for decoy flags (multiple comparisons).

### Frida (hook without reversing)
```bash
frida -f ./bin --no-pause -e '
Interceptor.attach(Module.findExportByName(null, "strcmp"), {
    onEnter(args) {
        console.log("strcmp:", Memory.readUtf8String(args[0]),
                     Memory.readUtf8String(args[1]));
    }
});'
```
Also hook: `memcmp`, `strncmp`, crypto functions. Use `Interceptor.replace` to
force return values.

### Binary patching (pwntools)
```python
from pwn import *
elf = ELF('./bin', checksec=False)
elf.asm(elf.symbols.ptrace, 'ret')       # bypass ptrace
elf.asm(addr, 'xor eax, eax; ret')       # return 0
elf.asm(addr, 'mov eax, 1; ret')         # return 1
elf.save('patched')
```

### lldb (macOS)
```bash
lldb ./bin; b main; run; register read; x/s $rsi; image list
```

Deep dive: `{external_skills}/ctf-reverse/tools-dynamic.md` (Frida, GDB, lldb, x64dbg)

## 7. Custom VM analysis

**Recognize**: switch/case dispatch, opcode byte array, register variables, IP increment.

1. Identify VM structure (registers, memory, IP)
2. Reverse dispatch: map each `case` to an operation
3. Write disassembler for bytecode
4. Decompile lifted program
5. Solve algorithm (reverse by hand or Z3)

**Do NOT use angr** on VMs (path explosion). Reverse the VM, solve the lifted program.

**Black-box approach** (when static is too complex): fuzz with single-instruction
programs, observe state changes, build ISA mapping incrementally.

Deep dive: `{external_skills}/ctf-reverse/patterns.md` (Custom VM, state machine VMs, fuzzing ISA discovery)

## 8. Language-specific RE

### 8a. Go
**Detect**: large static binary (2MB+), `go.buildid`, `runtime.gopanic`.
```bash
./GoReSym -d binary > symbols.json   # recovers symbols from stripped binaries
```
String = `{ptr, len}` (16B, not null-terminated). Slice = `{ptr, len, cap}` (24B).
Channel ops: `runtime.chansend1/chanrecv1/selectgo`. Panic strings reveal source paths.
Deep dive: `{external_skills}/ctf-reverse/languages-compiled.md` (Go section)

### 8b. Rust
**Detect**: `core::panicking`, `.rustc` section, `_ZN` mangled symbols.
```bash
strings bin | grep "panicked at"    # source paths + line numbers in release builds
nm bin | rustfilt | grep main       # cargo install rustfilt
```
Option = `{0=None|1=Some, val}`. Vec = `{ptr, cap, len}`. &str = `{ptr, len}`.
Deep dive: `{external_skills}/ctf-reverse/languages-compiled.md` (Rust section)

### 8c. .NET
```bash
ilspycmd binary.exe > decompiled.cs   # near-source output
# Also: dnSpy (Windows GUI). NativeAOT -> treat as native, look for System.* strings.
```
Deep dive: `{external_skills}/ctf-reverse/tools.md` (.NET Analysis)

### 8d. Python (PyInstaller / .pyc)
```bash
python3 -m pyinstxtractor packed_binary   # extract .pyc
uncompyle6 extracted.pyc                  # Python 2.x-3.8
pycdc extracted.pyc                       # Python 3.9+
# Opcode remapping: find modified opcode.pyc, diff vs stock, patch, decompile.
# Pyarmor 8/9: python shot.py /path/to/scripts (static unpack)
```
Deep dive: `{external_skills}/ctf-reverse/languages.md` (Python, opcode remapping, Pyarmor)

### 8e. Java/Kotlin (Android APK)
```bash
jadx -d out/ app.apk
grep -ri "flag\|secret\|key" out/
# Native libs in lib/<arch>/*.so. Kotlin coroutines: invokeSuspend state machine.
```

### 8f. WASM
```bash
wasm2wat binary.wasm > readable.wat   # or use browser DevTools Sources tab
```

### 8g. Swift
```bash
swift demangle 's14MyApp0A8ClassC10checkInputSbSS_tF'
# __swift5_* sections, swift_allocObject, protocol witness tables
```

### 8h. C++ (vtable/RTTI)
```bash
nm bin | c++filt | grep main
# vtable at negative offset from object, RTTI typeinfo at vtable[-1]
```

Deep dive: `{external_skills}/ctf-reverse/languages-compiled.md` (C++, Haskell, Kotlin, Swift)

## 9. Anti-analysis bypass

### Linux
| Check | Bypass |
|-------|--------|
| `ptrace(TRACEME)` | `LD_PRELOAD` (hook.so), patch to `ret 0`, `catch syscall ptrace` in gdb |
| `/proc/self/status` TracerPid | `mount --bind /dev/null /proc/self/status` |
| `rdtsc` timing | NOP the rdtsc, Frida `clock_gettime` hook |
| `alarm(N)` | `handle SIGALRM ignore` in gdb |
| `SIGTRAP` handler | `handle SIGTRAP nostop pass` |
| Direct syscall (bypasses LD_PRELOAD) | `catch syscall 101` in gdb, set `$rax=0` |

```bash
# Universal LD_PRELOAD ptrace bypass
echo 'long ptrace(int r,...){return 0;}' | gcc -shared -fPIC -x c - -o /tmp/hook.so
LD_PRELOAD=/tmp/hook.so ./bin
```

### Windows
| Check | Bypass |
|-------|--------|
| `IsDebuggerPresent` / PEB | ScyllaHide (auto), Frida hook |
| `NtQueryInformationProcess` | ScyllaHide, hook ntdll |
| TLS callbacks (before main!) | Break on TLS in x64dbg, patch |
| Heap flags / DR register scan | ScyllaHide PEB patch, hardware BPs |
| INT3 scan / CRC self-hash | Hardware breakpoints (don't modify code) |
| `NtSetInformationThread` (hide) | Hook, ignore class 0x11 |

### Code integrity / self-hashing
CRC32/SHA256 over .text section. **Bypass**: hardware breakpoints, patch CRC
comparison, hook hash function, or emulate (Qiling, no code modification).

### Timing checks
```javascript
// Frida: freeze clock_gettime
Interceptor.attach(Module.findExportByName(null, "clock_gettime"), {
    onLeave(retval) {
        Memory.writeU64(this.context.rsi, 0);
        Memory.writeU64(this.context.rsi.add(8), 0);
    }
});
```

### Nuclear option: Qiling emulation
When too many anti-debug layers, emulate. No debugger artifacts by design.
```python
from qiling import Qiling
ql = Qiling(["./bin"], "rootfs/x8664_linux")
ql.os.set_syscall("ptrace", lambda ql, *a: 0)
ql.run()
```

Deep dive: `{external_skills}/ctf-reverse/anti-analysis.md` (full bypass taxonomy, 50+ techniques)
Deep dive: `{external_skills}/ctf-reverse/anti-analysis-ctf.md` (SIGILL, SIGFPE, instruction trace)

## 10. Side-channel attacks

**When**: per-character comparison, correct input = measurably different execution.

### Instruction counting (Intel Pin)
```python
import string
from subprocess import Popen, PIPE
key = ''
while True:
    best_count, best_char = 0, ''
    for c in string.printable:
        p = Popen(['./pin', '-t', 'inscount0.so', '--', './bin'],
                  stdout=PIPE, stdin=PIPE, stderr=PIPE)
        p.communicate((key + c + '\n').encode())
        count = int(open('inscount.out').read().split()[-1])
        if count > best_count: best_count, best_char = count, c
    key += best_char; print(f"Found: {key}")
```

### memcmp byte-by-byte (LD_PRELOAD)
Hook memcmp to `exit(matching_byte_count)`, brute-force char by char.

### Timing oracle
Measure wall-clock time per candidate; correct char triggers slow path.

Deep dive: `{external_skills}/ctf-reverse/tools-emulation.md` (Pin, LD_PRELOAD, genetic algo)

## 11. Platform-specific

### macOS (Mach-O)
```bash
otool -l bin; otool -L bin; lipo -info fat_binary
codesign --remove-signature bin; codesign -f -s - bin  # patch + re-sign
class-dump bin > classes.h   # Objective-C
# DYLD_INSERT_LIBRARIES=hook.dylib ./bin (blocked by SIP on system binaries)
```

### Firmware / IoT
```bash
binwalk -e firmware.bin   # extract filesystem
# UART/JTAG/SPI for physical extraction. Emulate with Qiling (ARM/MIPS/RISC-V).
```

### Kernel drivers
Linux .ko: `modinfo`, `objdump -d`. eBPF: `bpftool prog dump xlated`.
Windows .sys: Ghidra, find `DriverEntry` + IRP handlers.

### Game engines
Unity: Il2CppDumper (IL2CPP), Assembly-CSharp.dll (Mono). Unreal: UE4SS.
Lua games: extract .lua/.luac files.

Deep dive: `{external_skills}/ctf-reverse/platforms.md` (macOS/iOS, firmware, kernel, games, CAN bus)
Deep dive: `{external_skills}/ctf-reverse/platforms-hardware.md` (RISC-V, ARM64, LCD controllers)

## 12. Advanced patterns

| Pattern | Recognize | Solve |
|---------|-----------|-------|
| **Nanomites** | `fork()` + `ptrace(TRACEME)`, parent POKEs child | Log parent's POKE operations to reconstruct algorithm |
| **Self-modifying code** | XOR-decrypt next block using input char as key | Known opcode at block start reveals XOR key byte |
| **Mixed-mode stager** | `retf`/`retfq` (0xCB/0xCA) jumping 64->32 | Unicorn UC_MODE_32, copy GPRs + EFLAGS + XMM |
| **CFF (OLLVM)** | Giant switch in while(1), state variable | D-810 (IDA), GOOMBA (Ghidra), GDB log states |
| **MBA** | `(x\|y) & ~(x&y)` instead of `x^y` | SiMBA tool or manual simplification |
| **Signal-based execution** | `signal(SIGSEGV, handler)` + deliberate crash | `handle SIGSEGV nostop pass` in gdb |
| **Exponential recursion** | Fibonacci-like function, takes forever | Frida memoization: cache results by args |

Deep dive: `{external_skills}/ctf-reverse/patterns.md` (all pattern families)
Deep dive: `{external_skills}/ctf-reverse/patterns-runtime.md` (runtime oracle, INT3 coredump)
Deep dive: `{external_skills}/ctf-reverse/patterns-ctf.md` (competition-specific, 30+ patterns)

## 13. Emulation

### Qiling (OS-level, cross-platform, no debugger artifacts)
```python
from qiling import Qiling
ql = Qiling(["./bin"], "rootfs/x8664_linux")  # also: arm_linux, x86_windows
ql.os.set_syscall("ptrace", lambda ql, *a: 0)
ql.hook_address(lambda ql: setattr(ql.arch.regs, 'rax', 0), 0x401234)
ql.run()
```

### Unicorn (CPU-only, isolated function emulation)
```python
from unicorn import *; from unicorn.x86_const import *
mu = Uc(UC_ARCH_X86, UC_MODE_64)
mu.mem_map(0x400000, 0x10000); mu.mem_write(0x400000, code_bytes)
mu.mem_map(0x7fff0000, 0x10000); mu.reg_write(UC_X86_REG_RSP, 0x7fffffff)
mu.emu_start(start_addr, end_addr)
```

### Triton (dynamic symbolic execution)
Single-path DSE. Feed concrete trace, symbolize inputs, solve at comparison.
Better than angr for linear paths with known execution flow.

Deep dive: `{external_skills}/ctf-reverse/tools-emulation.md` (Qiling, Triton, Unicorn)

## 14. Tool quick reference
```bash
# Radare2
r2 -d ./bin; aaa; afl; pdf @ main; axt @ str.Wrong
# Ghidra headless
analyzeHeadless project/ tmp -import bin -postScript script.py
# GDB one-liner
gdb -ex 'start' -ex 'b *main+0x198' -ex 'run' ./bin
# Dogbolt (side-by-side decompiler comparison)
# Upload to dogbolt.org
```

## 15. Discipline
1. Triage before deep-diving
2. strings/ltrace before hand-reversing
3. angr before manually inverting a complex check
4. Identify ALL anti-debug checks before patching any
5. Compare decompiler outputs (dogbolt.org)
6. Automate via scripting (r2pipe, Frida, angr, Python)
7. `ctf-learn record-solve` so the next RE challenge starts ahead
