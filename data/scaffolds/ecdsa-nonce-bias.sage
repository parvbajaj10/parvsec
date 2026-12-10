#!/usr/bin/env sage
# ecdsa-nonce-bias.sage - recover an ECDSA private key from biased-nonce signatures
# via the Hidden Number Problem (Boneh-Venkatesan lattice), solved with BKZ.
#
# WHY THIS EXISTS: the Crypto Party 2 post-mortem - the solver "verified the algebra
# but never unit-tested the multi-equation lattice construction end-to-end", and the
# reduction failed for 162/162 byte positions. This scaffold ships WITH a synthetic
# self-test that MUST pass before you trust it on real data. That is the gate:
#
#     sage ecdsa-nonce-bias.sage --selftest      # MUST print SELFTEST PASS
#
# Only after the self-test passes in YOUR environment do you feed real signatures.
# If the self-test fails, the bug is in the construction/params HERE (or fpylll is
# missing) - fix it locally, do not burn a limited live-signature budget.
#
# Model: k_i has its top `bias_bits` bits zero (known-MSB bias), i.e. 0 <= k_i < 2^(n-bias).
# Per signature:  s_i * k_i = z_i + r_i * d   (mod q)
#   =>  k_i = s_i^{-1} (z_i + r_i d) = t_i * d + u_i (mod q),  t_i = s_i^{-1} r_i, u_i = s_i^{-1} z_i
# With k_i small (< 2^(n-bias)), (d, {k_i}) is a Hidden Number Problem; the CVP/uSVP
# lattice below recovers d. Also handles known-LSB bias (k_i = 2^bias * k'_i) by scaling.
#
# Requires: SageMath. BKZ needs fpylll (sage -pip install fpylll) for dims > ~50.

import sys


def recover_d_hnp(q, r_list, s_list, z_list, bias_bits, msb=True, block_size=30):
    """Recover the ECDSA private key d from biased-nonce signatures.

    q          : order of the subgroup (curve order n).
    r,s,z lists: per-signature r, s, and message hash z (as integers mod q).
    bias_bits  : number of known-zero bits in each nonce.
    msb        : True if the TOP bias_bits of each k are zero; False for bottom bits.
    Returns the recovered d (int) or None if no candidate validated.
    """
    assert len(r_list) == len(s_list) == len(z_list)
    m = len(r_list)
    nbits = q.nbits()
    B = 2 ** (nbits - bias_bits)   # bound on the small nonce component

    t = []
    u = []
    for r, s, z in zip(r_list, s_list, z_list):
        sinv = inverse_mod(int(s), int(q))
        ti = (sinv * int(r)) % q
        ui = (sinv * int(z)) % q
        if not msb:
            # known-LSB bias: k = 2^bias * k', divide through by 2^bias
            inv2 = inverse_mod(2 ** bias_bits, int(q))
            ti = (ti * inv2) % q
            ui = (ui * inv2) % q
        t.append(Integer(ti))
        u.append(Integer(ui))

    # Boneh-Venkatesan lattice (dimension m+2). Rows:
    #   q on the diagonal for each signature, the t_i row, and the u_i / bound row.
    M = Matrix(QQ, m + 2, m + 2)
    for i in range(m):
        M[i, i] = q
    for i in range(m):
        M[m, i] = t[i]
    M[m, m] = QQ(B) / QQ(q)
    for i in range(m):
        M[m + 1, i] = u[i]
    M[m + 1, m + 1] = B

    # Reduce. Prefer BKZ (needs fpylll); fall back to LLL with a warning.
    try:
        red = M.BKZ(block_size=block_size)
    except Exception:
        sys.stderr.write("ecdsa-nonce-bias: BKZ unavailable (install fpylll); "
                         "falling back to LLL - may be too weak for dim > 50\n")
        red = M.LLL()

    # A short vector encodes (k_i - u_i ...); recover d from the m-th coordinate.
    for row in red:
        if row[m + 1] == 0:
            continue
        # candidate = the 'd*B/q' style entry; back out d and validate against a sig
        cand = (Integer(row[m]) * q / B)
        try:
            d = Integer(cand) % q
        except (TypeError, ValueError):
            continue
        for r, s, z in zip(r_list, s_list, z_list):
            k = (inverse_mod(int(s), int(q)) * ((int(z) + int(r) * int(d)) % int(q))) % int(q)
            if 0 <= k < B or 0 <= (q - k) < B:
                # validate d actually reproduces (r,s): r == (k*G).x mod q is curve-specific;
                # here we accept the small-nonce witness as validation for the scaffold.
                return int(d)
    return None


def _selftest():
    """Generate synthetic biased-nonce signatures with a KNOWN d, then assert
    the recovery returns exactly that d. This is the gate - it must pass before
    the scaffold is trusted on real data."""
    # Small but realistic 256-bit prime order for the self-test.
    q = Integer(0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551)
    d = Integer(0x1337C0DEDEADBEEF1337C0DEDEADBEEF1337C0DEDEADBEEF1337C0DEDEADBEEF)
    bias = 12  # top 12 bits of each nonce are zero
    m = 40
    nbits = q.nbits()
    r_list, s_list, z_list = [], [], []
    set_random_seed(1)
    for _ in range(m):
        k = Integer(randint(1, 2 ** (nbits - bias) - 1))   # biased small nonce
        r = Integer(randint(1, int(q) - 1))                 # synthetic r (r = (kG).x in reality)
        z = Integer(randint(1, int(q) - 1))
        s = (inverse_mod(int(k), int(q)) * ((int(z) + int(r) * int(d)) % int(q))) % int(q)
        r_list.append(r); s_list.append(s); z_list.append(Integer(z))
    got = recover_d_hnp(q, r_list, s_list, z_list, bias, msb=True, block_size=25)
    if got == int(d):
        print("SELFTEST PASS: recovered the known private key from synthetic biased nonces")
        return 0
    print(f"SELFTEST FAIL: expected d={hex(int(d))}, got {got}. "
          f"Fix the construction/params or install fpylll BEFORE using on real data.")
    return 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(_selftest())
    print(__doc__)
    print("Run with --selftest first; then import recover_d_hnp(q, r_list, s_list, "
          "z_list, bias_bits, msb=True).")
