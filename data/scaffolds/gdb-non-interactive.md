# GDB Non-Interactive Patterns for CTF Binary Exploitation

The solver runs `Bash(gdb *)` which is non-interactive. Every GDB session must
use batch mode (`-batch`), a command file (`-x`), or pwntools' `gdb.debug()`
with a `gdbscript` parameter. Never launch bare `gdb ./binary` and expect to
type commands.

## 1. Batch mode one-liners

### Disassemble a function
```bash
gdb -batch -ex "disassemble main" ./chall
gdb -batch -ex "disassemble vuln" ./chall
gdb -batch -ex "disassemble win" ./chall
```

### Find all functions (symbol table)
```bash
gdb -batch -ex "info functions" ./chall
```

### Check security (if checksec unavailable)
```bash
gdb -batch -ex "checksec" ./chall    # requires pwndbg
```

### Read GOT entries
```bash
gdb -batch -ex "got" ./chall         # pwndbg
gdb -batch -ex "x/20gx &_GLOBAL_OFFSET_TABLE_" ./chall
```

### Examine memory at address
```bash
gdb -batch -ex "x/32gx 0x404000" ./chall
gdb -batch -ex "x/s 0x402004" ./chall     # string at addr
gdb -batch -ex "x/10i 0x401234" ./chall   # instructions at addr
```

### Get section addresses
```bash
gdb -batch -ex "info files" ./chall
gdb -batch -ex "maintenance info sections" ./chall
```

## 2. Core file analysis (post-crash)

Generate a crash, then analyze the core dump:

```bash
# Enable core dumps
ulimit -c unlimited
# Crash the binary
echo "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" | ./chall
# Or via pwntools (generates core automatically):
python3 -c "
from pwn import *
p = process('./chall', level='warn')
p.sendline(cyclic(500))
p.wait()
"
# Analyze the core
gdb -batch \
    -ex "bt" \
    -ex "info registers" \
    -ex "x/4gx \$rsp" \
    -ex "x/s \$rdi" \
    ./chall core
```

### Find overflow offset from core
```bash
# After crash with cyclic pattern:
gdb -batch -ex "info registers rsp" ./chall core
# Then: python3 -c "from pwn import *; print(cyclic_find(0xVALUE))"
```

### Inspect canary value
```bash
gdb -batch \
    -ex "break *main+50" \
    -ex "run <<< 'AAAA'" \
    -ex "x/gx \$rbp-0x8" \
    ./chall
```

## 3. Multi-command scripts via -x

For complex analysis, write a GDB script file then execute it:

```bash
# Write the script
cat > /tmp/gdb_analyze.gdb << 'GDBEOF'
set pagination off
set confirm off
break main
run
info registers
x/20gx $rsp
backtrace
continue
GDBEOF

gdb -batch -x /tmp/gdb_analyze.gdb ./chall
```

### Heap analysis script (requires pwndbg)
```bash
cat > /tmp/gdb_heap.gdb << 'GDBEOF'
set pagination off
break *main+200
run
heap
bins
tcachebins
fastbins
unsortedbin
vis_heap_chunks
continue
GDBEOF

gdb -batch -x /tmp/gdb_heap.gdb ./chall
```

### Trace execution with breakpoints
```bash
cat > /tmp/gdb_trace.gdb << 'GDBEOF'
set pagination off
break vuln
commands
    silent
    printf "vuln() called, RBP=%p RSP=%p\n", $rbp, $rsp
    x/4gx $rsp
    continue
end
break *vuln+50
commands
    silent
    printf "After read: buffer content:\n"
    x/16gx $rbp-0x40
    continue
end
run
GDBEOF

echo "AAAA" | gdb -batch -x /tmp/gdb_trace.gdb ./chall
```

## 4. Input redirection (feeding exploit to GDB)

### From a file
```bash
python3 -c "from pwn import *; open('/tmp/payload','wb').write(b'A'*72 + p64(0x4011f6))"
gdb -batch \
    -ex "break *vuln+80" \
    -ex "run < /tmp/payload" \
    -ex "info registers rip" \
    -ex "x/4gx \$rsp" \
    ./chall
```

### From stdin via process substitution
```bash
gdb -batch \
    -ex "run" \
    -ex "info registers" \
    ./chall < <(python3 -c "print('A'*200)")
```

## 5. Pwntools GDB integration (preferred for exploit dev)

pwntools can launch GDB attached to the process. The `gdbscript` parameter
runs GDB commands automatically. This is the best approach for exploit
development because pwntools handles I/O while GDB handles inspection.

```python
from pwn import *
context.binary = elf = ELF('./chall')
context.terminal = ['tmux', 'splitw', '-h']  # or ['screen', '-S', 'gdb']

# For local debugging (non-interactive -- script runs, output captured):
io = gdb.debug([elf.path], gdbscript='''
    break *vuln+80
    continue
''', level='warn')

# Send payload
io.sendline(b"A" * 72 + p64(0x4011f6))
print(io.recvall(timeout=3))
```

**IMPORTANT for non-interactive (agent) use:** `gdb.debug()` opens a new
terminal window by default which the agent cannot see. For headless use,
prefer one of:

### Option A: core-file approach (most reliable for agents)
```python
from pwn import *
context.binary = elf = ELF('./chall')

# Crash with cyclic, then read core
p = process(elf.path, level='warn')
p.sendline(cyclic(500))
p.wait()
core = p.corefile
offset = cyclic_find(core.read(core.sp, 4))
log.success(f"Offset: {offset}")
log.info(f"RIP: {hex(core.pc)}")
log.info(f"RSP: {hex(core.sp)}")
```

### Option B: gdb batch with explicit output capture
```python
import subprocess
# Write GDB commands
with open('/tmp/gdb.cmd', 'w') as f:
    f.write("set pagination off\n")
    f.write("break *main+100\n")
    f.write("run\n")
    f.write("info registers\n")
    f.write("x/8gx $rsp\n")
    f.write("quit\n")

result = subprocess.run(
    ['gdb', '-batch', '-x', '/tmp/gdb.cmd', './chall'],
    capture_output=True, text=True, timeout=30,
    input="AAAA\n"  # stdin for the debugged process
)
print(result.stdout)
```

## 6. Finding libc version from leaks

```bash
# Leak the last 3 nibbles of a function, look up online:
# If puts@GOT resolves to 0x7f...a30, last 3 = a30
# Check: https://libc.rip or https://libc.blukat.me
# CLI alternative:
python3 -c "
# After leaking puts address ending in 0x___a30:
import subprocess
r = subprocess.run(['python3', '-c', '''
# libc-database lookup (if installed)
# Otherwise use the leak + provided libc.so.6
from pwn import *
libc = ELF(\"./libc.so.6\", checksec=False)
print(f\"puts offset: {hex(libc.sym.puts)}\")
print(f\"system offset: {hex(libc.sym.system)}\")
print(f\"/bin/sh offset: {hex(next(libc.search(b\\\"/bin/sh\\\")))}\")
'''], capture_output=True, text=True)
print(r.stdout)
"
```

## 7. Heap chunk inspection patterns

### Examine a specific chunk
```bash
gdb -batch \
    -ex "break *main+300" \
    -ex "run" \
    -ex "x/4gx 0x{chunk_addr}" \
    ./chall
# Chunk layout: [prev_size][size|flags][fd][bk]
# size & ~0x7 = real size, bit 0 = PREV_INUSE
```

### Dump tcache entries (without pwndbg)
```bash
gdb -batch \
    -ex "break *main+400" \
    -ex "run" \
    -ex "p/x *(struct tcache_perthread_struct *)(\$rax)" \
    -ex "x/64gx (long long)mp_.sbrk_base" \
    ./chall
```

### Dump free list heads
```bash
gdb -batch \
    -ex "break free" \
    -ex "run" \
    -ex "print (void *)(\$rdi - 0x10)" \
    -ex "x/4gx \$rdi - 0x10" \
    ./chall
```

## 8. Architecture-specific notes

### x86-64 (most common)
- Registers: rdi, rsi, rdx, rcx, r8, r9 (args), rax (return), rsp (stack), rbp (frame)
- Calling convention: System V AMD64 ABI
- `info registers` shows all GPRs

### x86 (32-bit)
- Args on stack, not registers
- `info registers` shows eax, ebx, ecx, edx, esp, ebp, eip
- Offset to EIP, not RIP

### ARM (rare in CTF but growing)
```bash
gdb-multiarch -batch -ex "set architecture arm" -ex "disas main" ./chall
# Or via qemu: qemu-arm -g 1234 ./chall &
# gdb-multiarch -batch -ex "target remote :1234" -ex "info registers" ./chall
```

## 9. Anti-debug bypass

Some CTF binaries detect GDB via `ptrace(PTRACE_TRACEME)`:
```bash
# Bypass: LD_PRELOAD a stub
cat > /tmp/noptrace.c << 'EOF'
long ptrace(int req, ...) { return 0; }
EOF
gcc -shared -o /tmp/noptrace.so /tmp/noptrace.c
LD_PRELOAD=/tmp/noptrace.so gdb -batch -ex "run" ./chall

# Or in GDB:
gdb -batch \
    -ex "catch syscall ptrace" \
    -ex "commands" \
    -ex "  set \$rax = 0" \
    -ex "  continue" \
    -ex "end" \
    -ex "run" \
    ./chall
```

## 10. Quick reference: GDB format specifiers

| Format | Meaning | Example |
|--------|---------|---------|
| `x/Ngx ADDR` | N 8-byte hex words | `x/8gx $rsp` |
| `x/Nwx ADDR` | N 4-byte hex words | `x/8wx $esp` |
| `x/Ns ADDR` | String at ADDR | `x/s 0x402000` |
| `x/Ni ADDR` | N instructions | `x/20i $rip` |
| `x/Nbx ADDR` | N hex bytes | `x/32bx $rsp` |
| `p/x EXPR` | Print expression as hex | `p/x $rbp - $rsp` |
| `p/d EXPR` | Print as decimal | `p/d $rax` |

## Discipline

1. Always use `-batch` or `-x script.gdb`. Never launch interactive GDB.
2. For offset finding, prefer pwntools corefile over manual GDB. It's faster and scriptable.
3. For heap analysis, prefer pwndbg commands in batch mode.
4. Set `set pagination off` in every script. Otherwise GDB waits for input at page breaks.
5. Set `set confirm off` to avoid "Quit anyway?" prompts.
6. Timeout: always wrap GDB calls with `timeout 30 gdb ...` to avoid hangs on blocking reads.
7. On Apple Silicon: use `gdb` inside the Docker sandbox (linux/amd64). Native macOS GDB is broken for x86-64 ELFs.
