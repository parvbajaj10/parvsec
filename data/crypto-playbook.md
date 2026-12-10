# Crypto CTF Playbook

Self-sufficient for 80% of crypto CTF challenges. Each section gives the solve path or points to the exact `{external_skills}/ctf-crypto/` reference file.

## Setup

```bash
pip install pycryptodome z3-solver sympy gmpy2 hashpumpy fpylll py_ecc owiener
# SageMath: apt install sagemath | brew install --cask sage
# RsaCtfTool: git clone https://github.com/RsaCtfTool/RsaCtfTool
# hashcat: apt install hashcat | brew install hashcat
```

```bash
{plugin_root}/ensure-tool.py pycryptodome z3-solver sympy gmpy2 hashpumpy fpylll py_ecc owiener
{plugin_root}/prior-art-query.py --corpus ~/.parvsec/prior-art/ctf-writeups --category crypto --keyword "<keyword>"
```

---

## 1. Triage

| You see | Category | Section |
|---|---|---|
| `n, e, c` (large integers) | RSA | 2 |
| Ciphertext + oracle (encrypt/decrypt) | Block cipher | 3 |
| XOR'd data, keystream, repeating key | Stream/XOR | 4 |
| `random`, MT19937, LCG, seed | PRNG | 5 |
| Curve params, points (x,y), ECDSA sigs | ECC | 6 |
| Lattice, matrix, LWE, small unknowns | Lattice | 7 |
| Caesar, Vigenere, substitution | Classic | 8 |
| Hash, MAC, length extension | Hash | 9 |

```bash
python3 -c "from Crypto.Util.number import *; n=<N>; print(f'bits={n.bit_length()}')"
openssl rsa -pubin -in key.pub -text -noout
python3 -c "from pwn import xor; print(xor(bytes.fromhex('<hex>'), b'flag{'))"
```

---

## 2. RSA

**Most common crypto CTF category. Try RsaCtfTool first:** `python3 RsaCtfTool.py -n <n> -e <e> --uncipher <c>`

### Decision tree

```
(n, e, c) -->
  e small (3,5,17) + m^e < n        --> cube root
  e small + multiple (c,n) pairs     --> Hastad broadcast (CRT + eth root)
  e small + two msgs, known pad diff --> Franklin-Reiter (poly GCD in SageMath)
  e very large (close to n)          --> Wiener (d < N^0.25)
  n small (< 512 bits)               --> factordb.com / sympy.factorint
  same n, different e                --> common modulus (extended GCD)
  p close to q                       --> Fermat factorization
  p-1 smooth                         --> Pollard p-1
  n has >2 factors                   --> multi-prime: factorint, phi from all factors
  partial prime known                --> Coppersmith small_roots (SageMath)
  dp/dq leaked                       --> iterate k in 1..e, check (dp*e-1)/k+1 prime
  decryption oracle                  --> homomorphic: send c*r^e, divide result by r
  padding oracle                     --> Bleichenbacher / Manger
  CRT fault (faulty signature)       --> gcd(s^e - m, n) factors n
  multiple public keys               --> batch GCD for shared primes
```

### Top 5 attacks with code

**Cube root** (e=3, small message). When m^e < n, no modular reduction occurs.
```python
import gmpy2
m, exact = gmpy2.iroot(c, e)
if exact: print(bytes.fromhex(hex(int(m))[2:]))
# If not exact: message was padded. Try Hastad or Coppersmith.
```

**Common modulus** (same n, different e1/e2, gcd(e1,e2)=1):
```python
def common_modulus(c1, c2, e1, e2, n):
    def egcd(a, b):
        if a == 0: return b, 0, 1
        g, x, y = egcd(b % a, a)
        return g, y - (b // a) * x, x
    _, a, b = egcd(e1, e2)
    if a < 0: c1, a = pow(c1, -1, n), -a
    if b < 0: c2, b = pow(c2, -1, n), -b
    return (pow(c1, a, n) * pow(c2, b, n)) % n
```

**Wiener** (large e, small d):
```python
import owiener
d = owiener.attack(e, n)
if d: m = pow(c, d, n)
```

**Hastad broadcast** (same msg, e=3, three different n):
```python
from functools import reduce
import gmpy2
def crt(rems, mods):
    N = reduce(lambda a, b: a * b, mods)
    return sum(r * (N // m) * pow(N // m, -1, m) for r, m in zip(rems, mods)) % N
me = crt([c1, c2, c3], [n1, n2, n3])
m = int(gmpy2.iroot(me, 3)[0])
```

**Fermat factorization** (p, q close together):
```python
from math import isqrt
def fermat_factor(n):
    a = isqrt(n) + 1
    while True:
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2: return a - b, a + b
        a += 1
```

**Pollard p-1** (when p-1 is B-smooth):
```python
from math import gcd
def pollard_p1(n, B=100000):
    a = 2
    for j in range(2, B + 1):
        a = pow(a, j, n)
        d = gcd(a - 1, n)
        if 1 < d < n: return d, n // d
```

Deep dive: `rsa-attacks.md` (Coppersmith, Franklin-Reiter, Hastad+padding), `rsa-attacks-2.md` (dp/dq, CRT fault, batch GCD, homomorphic, timing)

---

## 3. Block Ciphers

**AES-ECB:** Identical blocks = identical ciphertext. Byte-at-a-time: align target at block boundary, query 256 values per byte. Cut-and-paste: splice blocks to forge fields.

**AES-CBC padding oracle:** Server leaks valid/invalid padding. ~4096 queries per 16-byte block.
```python
def padding_oracle_byte(block, prev, pos, oracle, known):
    pad_val = 16 - pos
    modified = bytearray(prev)
    for j in range(pos + 1, 16):
        modified[j] = known[j] ^ pad_val
    for guess in range(256):
        modified[pos] = guess
        if oracle(bytes(modified) + block):
            return guess ^ pad_val
```
Tools: PadBuster, `padding-oracle` Python library.

**AES-CBC bit flipping:** No MAC on ciphertext. Flip bit i in block N-1 flips bit i in decrypted block N.
```python
modified_ct = bytearray(ciphertext)
modified_ct[(target_block - 1) * 16 + byte_pos] ^= old_byte ^ new_byte
```

**AES-GCM nonce reuse:** Same nonce = CTR keystream reuse (`C1 XOR C2 = P1 XOR P2`) + GHASH auth key recovery via polynomial factoring over GF(2^128). Tool: `nonce-disrespect`.

**AES-CFB-8:** Static IV + 8-bit feedback. 16 known bytes = full state reconstruction.

**Other:** CBC-MAC forgery (`new_sig = old_sig XOR block_diff`), square attack (4-round AES, 256-plaintext lambda set), SRP bypass (send A=0), meet-in-the-middle (O(2^k) vs O(2^2k)).

Deep dive: `modern-ciphers.md`, `modern-ciphers-2.md`, `modern-ciphers-3.md`

---

## 4. Stream Ciphers / XOR

**XOR key reuse (many-time pad):** `C1 XOR C2 XOR known_P1 = unknown_P2`. No known plaintext? Crib drag common words.
```python
from pwn import xor
combined = xor(c1, c2)
for pos in range(len(combined) - 4):
    trial = xor(combined[pos:pos+4], b'the ')
    if all(32 <= b < 127 for b in trial): print(f"pos={pos}: {trial}")
```

**Multi-byte XOR:** Split by key position, frequency-analyze each column. Space (0x20) is most common byte.

**XOR key from file headers:** File is "data" but should be PNG/PDF/ZIP. XOR first bytes with magic bytes to recover repeating key.

**LFSR (Berlekamp-Massey):** XOR known plaintext with ciphertext for keystream. Feed 2L bits to Berlekamp-Massey to recover feedback polynomial.
```python
from sage.all import GF, berlekamp_massey
seq = [GF(2)(b) for b in keystream_bits]
poly = berlekamp_massey(seq)
```

**Galois LFSR tap recovery:** For right-shift LFSR, `tap_mask = (state >> 1) XOR next_state` when LSB=1. Autocorrelation sliding finds LFSR length.

**RC4 second-byte bias:** Second output byte biased toward 0x00 (1/128 vs 1/256). ~2048 samples to distinguish.

Deep dive: `stream-ciphers.md` (Berlekamp-Massey, correlation, Galois tap recovery, RC4), `classic-ciphers.md` (XOR variants)

---

## 5. PRNG

### MT19937 clone (Python `random`)

624 consecutive 32-bit outputs = full state recovery.
```python
def untemper(y):
    y ^= y >> 18
    y ^= (y << 15) & 0xefc60000
    for _ in range(7):
        y ^= (y << 7) & 0x9d2c5680
    y ^= y >> 11; y ^= y >> 22
    return y

import random
state = [untemper(o) for o in outputs_624]
cloned = random.Random()
cloned.setstate((3, tuple(state + [624]), None))
```

64-bit randrange uses 2 MT words with 1 bit lost: use z3 symbolic approach. Float outputs (random.random()): need 3360+ samples, use `not_random` library.

### LCG recovery

`x_{n+1} = (a * x_n + c) mod m`. From consecutive outputs: `m = gcd(t2*t0 - t1^2, ...)` where `t_i = s_{i+1} - s_i`, then `a = (s2-s1) * pow(s1-s0, -1, m) % m`. Truncated LCG: lattice attack (Section 7).

### Time-based seeds

Brute-force timestamp range. For C binaries using `srand(time(NULL))`, use `ctypes.CDLL('./libc.so.6')` to call C's `srand`/`rand` directly (Python's `random` is a different PRNG).

### V8 XorShift128+ (Math.random)

Collect 5-10 outputs, reverse order (LIFO cache), Z3 QF_BV solver recovers state. Tool: `d0nutptr/v8_rand_buster`.

Deep dive: `prng.md` (MT19937, LCG, ctypes, V8, chaotic PRNG), `prng-attacks.md` (MT constraint propagation, Rule 86, Java LCG MITM)

---

## 6. ECC

### Decision tree

```
Check discriminant 4a^3 + 27b^2 mod p:
  == 0 --> singular curve, DLP maps to additive/multiplicative group

Check curve order:
  order == p --> Smart's attack (anomalous, instant p-adic lift)
  order smooth --> Pohlig-Hellman + CRT

ECDSA/DSA signatures:
  same r in two sigs --> nonce reuse (recover private key)
  partial nonce bits --> HNP lattice (Section 7)

No point validation --> invalid curve / small subgroup attack
x^2 + y^2 = 1 (clock group) --> order is p+1, Pohlig-Hellman if smooth
```

### Key attacks with code

**Smart's attack** (anomalous: order == p):
```python
# SageMath
E = EllipticCurve(GF(p), [a, b])
G, Q = E(Gx, Gy), E(Qx, Qy)
secret = G.discrete_log(Q)  # Sage handles anomalous automatically
```

**ECDSA/DSA nonce reuse** (same r in two signatures):
```python
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # secp256k1
k = ((h1 - h2) * pow(s1 - s2, -1, n)) % n
d = ((s1 * k - h1) * pow(r, -1, n)) % n  # private key
```

**Pohlig-Hellman** (smooth curve/group order): Factor the order. If all factors small (~40 bits), DLP is seconds.
```python
# SageMath handles it automatically for any group:
secret = G.discrete_log(Q)          # ECC
secret = discrete_log(Mod(h,p), Mod(g,p))  # multiplicative group
```

Other: invalid curve (send points on weak curves), Ed25519 torsion (cofactor h=8 leaks scalar bits), clock group (order p+1 not p-1), fault injection (compare correct/faulty output).

Deep dive: `ecc-attacks.md` (Smart's, nonce reuse, Ed25519 torsion, singular curves), `advanced-math.md` (Pohlig-Hellman, BSGS, isogenies)

---

## 7. Lattice / LWE

**When:** Modular linear equations + hidden quantity is **small**, **sparse**, **biased**, or **partially leaked**. Signals: "high bits known", "error is small", "coefficients in {-1,0,1}", "truncated outputs".

### Tools

- **LLL:** Default first move. `M.LLL()` in SageMath.
- **BKZ(block_size=25):** When LLL almost works.
- **Babai CVP:** Reduce basis first, then find closest vector. `CVP.babai()` in fpylll.

### Common patterns

**Hidden Number Problem (HNP):** ECDSA partial nonce, Schnorr biased nonces, truncated LCG. Shape: `a_i * x + b_i = e_i (mod q)`, e_i small. Build lattice, run LLL, test candidate.

**Truncated LCG:** Write `state = observed * 2^t + hidden` (hidden is small). This is HNP.

**LWE via CVP:** Construct `[q*I | 0; A^T | I]`, Babai finds closest vector, project to ternary secret.

**Coppersmith small roots:** Polynomial with small root mod n.
```python
# SageMath
P.<x> = PolynomialRing(Zmod(n))
f = x + known_part   # polynomial where x is the unknown small part
roots = f.small_roots(X=2**200, beta=0.5)
```

**Subset sum / knapsack:** Build standard lattice basis, LLL reduce, look for row with zero final coordinate.

Deep dive: `lattice-and-lwe.md` (HNP workflow, truncated LCG, LWE embedding, Ring-LWE, failure modes), `advanced-math.md` (LLL approx GCD, Merkle-Hellman, Coppersmith code)

---

## 8. Classic Ciphers

**Caesar/ROT:** Brute 26. `chr((ord(c) - ord('A') - shift) % 26 + ord('A'))`.

**Vigenere with known plaintext** (flag format crib):
```python
key = ''.join(chr((ord(c.upper()) - ord(p.upper())) % 26 + ord('A'))
              for c, p in zip(ct, "flag{") if c.isalpha() and p.isalpha())
```
Without crib: Kasiski (repeated trigram distances, GCD = key length), then frequency analysis per position.

**Substitution:** [quipqiup.com](https://quipqiup.com/) solves automatically.

**XOR:** Single-byte: brute 256, score English frequency. Multi-byte: split by key position, frequency-analyze. OTP key reuse: `C1 XOR C2 XOR known_P = unknown_P`.

**Other:** Atbash (A<->Z, hint: "Abashed"), Polybius (digit pairs 1-5, 5x5 grid), book cipher (index into reference text), grid permutation (5!x5!=14400 keys), image Caesar (pixel shift amounts).

Deep dive: `classic-ciphers.md` (Vigenere+Kasiski, XOR variants, cascade XOR, file header recovery, Nihilist cipher)

---

## 9. Hash Attacks

**Length extension** (SHA1/MD5/SHA256, Merkle-Damgard): Extend `hash(SECRET||data)` without knowing SECRET.
```python
import hashpumpy
new_hash, new_data = hashpumpy.hashpump(original_hash, original_data, append_data, secret_len)
```
Not vulnerable: HMAC, SHA-3.

**Birthday / collision:** n-bit hash collision in ~2^(n/2). MD5 multi-collision: chain `fastcol`.

**Hash cracking:** Resolve the wordlist first, then crack:
```bash
WORDLIST=$(python3 {plugin_root}/scripts/wordlist-resolve.py passwords)  # -> rockyou.txt
hashcat -m <mode> '<hash>' "$WORDLIST"   # 0=MD5, 100=SHA1, 1400=SHA256
john --wordlist="$WORDLIST" hash.txt
```
If rockyou is not enough, try rules: `hashcat -m <mode> hash.txt "$WORDLIST" -r best64.rule`.

**CRC32:** Linear over GF(2). Append 4 bytes to force any CRC. Brute-force small payloads (<= 6 bytes) via ZIP headers.

**Other:** HMAC-CRC linearity (key from one pair), PBKDF2 pre-hash bypass (SHA1(password) for keys > 64 bytes), custom MAC XOR cancellation, compression oracle (CRIME-style: length leaks n-gram matches).

Deep dive: `modern-ciphers-2.md` (hash extension, compression oracle, MD5 fastcol), `modern-ciphers-3.md` (CRC32 brute-force, HMAC key recovery)

---

## 10. Tools

| Tool | Purpose | Install |
|---|---|---|
| RsaCtfTool | Automated RSA (30+ attacks) | GitHub clone |
| SageMath | ECC, Coppersmith, lattice, factoring | apt/brew |
| z3-solver | Constraint solving, PRNG recovery | pip |
| gmpy2 | Fast big-int, iroot | pip (needs libgmp) |
| pycryptodome | Cipher implementations | pip |
| hashcat/john | Hash cracking | apt/brew |
| hashpumpy | Hash length extension | pip |
| fpylll | Lattice reduction (LLL/BKZ/CVP) | pip |
| factordb.com | Known factorizations | Web |
| quipqiup.com | Substitution solver | Web |
| nonce-disrespect | AES-GCM nonce reuse | GitHub |
| randcrack | MT19937 prediction | pip |

---

## 11. ZKP / Exotic (rare)

Groth16 broken setup (delta==gamma): forge A=alpha, B=beta, C=-vk_x. Shamir SSS with seeded RNG: one share = univariate equation. Shamir SSS reused coefficients: subtract shares cancels randomness. Garbled circuits (free XOR): XOR three truth table entries recovers delta. Braid group DH: Alexander polynomial is multiplicative, Eve computes shared secret. Tropical semiring: residuation recovers shared secret directly. Goldwasser-Micali: replay same ciphertext N times, distinguish via hash oracle.

Deep dive: `zkp-and-advanced.md`, `exotic-crypto.md`, `exotic-crypto-2.md`

---

## 12. Common Patterns

**Standard RSA decrypt:**
```python
from Crypto.Util.number import long_to_bytes
phi = (p - 1) * (q - 1)
d = pow(e, -1, phi)
m = pow(c, d, n)
flag = long_to_bytes(m)
```

**Multi-layer:** Crypto is gate 1. Then derive AES key (SHA-256 of secret), unwrap nested encryption, parse plaintext.

**Endianness:** LWE and custom protocols. If AES-GCM MAC fails, try swapping byte order.

**Flag format as crib:** Always try XOR/Vigenere with `flag{`, `CTF{`, etc.

**When stuck:**
1. factordb.com for n
2. RsaCtfTool (tries 30+ attacks)
3. `{plugin_root}/prior-art-query.py --category crypto --keyword "<technique>"`
4. Challenge name/description is often a hint (cipher name, attack name, mathematician)
5. Read challenge source for implementation bugs (reused nonces, weak PRNG, wrong padding)
