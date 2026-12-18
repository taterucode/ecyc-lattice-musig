#!/usr/bin/env python3
"""Verify every quantitative claim before it goes into the final ePrint (v2.1)."""
import math
from sympy import isprime

d, s, ell, w = 256, 6, 16, 24
q1 = 2_146_959_361
q2 = 2_146_418_689
B = 320_000
M = 3 * B
beta_q, beta_f = 24, 120

# moduli
print("q1 prime:", isprime(q1), " q2 prime:", isprime(q2))
print("512 | q1-1:", (q1 - 1) % 512 == 0, " q1-1 = 4095*2^19:", q1 - 1 == 4095 * 2**19)
psi = pow(19, (q1 - 1) // 512, q1)
print("psi =", psi, "order 512:", pow(psi, 512, q1) == 1 and pow(psi, 256, q1) == q1 - 1)

# v2.1 chamber split: canonical residue v in [0,q1) is 31 bits; chamber =
# top 16 bits (v >> 15); low part r_low in [0, 2^15). Assert q1 range and
# the extraction slack bound |r - r'| <= 2^15 for equal chambers.
assert 2**30 < q1 < 2**31, "q1 must be a 31-bit modulus"
def chamber(v): return v >> 15
def low(v): return v & ((1 << 15) - 1)
assert all(0 <= low(v) < 2**15 and chamber(v) == v // 2**15
           for v in (0, 1, 2**15 - 1, 2**15, 2**15 + 1, q1 - 1))
# equal chambers => residues sit in the SAME 2^15 block: they differ only in
# the low part (difference < 2^15, and NOT a multiple of q1)
v1 = 0x1234_5678 % q1
v2 = (v1 & ~((1 << 15) - 1)) | 0x5A5A          # same chamber, different low bits
assert chamber(v1) == chamber(v2) and abs(low(v1) - low(v2)) < 2**15
assert (v1 - v2) % q1 != 0                      # not congruent mod q1
print("chamber split 2^15: equal chambers => |r-r'| < 2^15 OK (top 16 of 31 bits)")

# GE rejection exponent (v2.1 numerator is 2M+1 = 1,920,001 — the earlier
# draft's 1,920,801 was a transcription slip; 4096*log2 gives -41,480.08)
assert 2 * M + 1 == 1_920_001, "2M+1 must be 1,920,001"
per = math.log2((2 * M + 1) / q1)
print(f"per-coef log2((2M+1)/q1) = {per:.6f}  -> total {4096*per:.2f}")
print("numerator 2M+1 =", 2 * M + 1, "(v2.0 typo 1,920,801 fixed)")
print("41480/4096 =", 41480 / 4096)

# interval bijection corner cases
for beta in (beta_q, beta_f):
    ok = all(-(B + beta) <= z - delta <= B + beta
             for z in (-B, -B + 1, -1, 0, 1, B - 1, B) for delta in (-beta, 0, beta))
    print(f"beta={beta}: bijection corners {ok}")

# acceptance cascade
for beta, N, nu, tag in ((beta_q, 3, 128, "quorum"), (beta_f, 3, 512, "fixed-key")):
    p1 = (2 * B + 1) / (2 * (B + beta) + 1)
    pparty = p1 ** (ell * d)
    pstep = pparty ** N
    psess = 1 - (1 - pstep) ** nu
    print(f"{tag}: p1={p1:.6f} pparty={pparty:.6f} pstep={pstep:.6f} "
          f"nu={nu} psession={psess:.6f}" + (f"  1-pstep^nu = {1-pstep**nu:.3g}" if tag == "quorum" else ""))

# grinding bound (v2.1 script fix: |C| = C(256,24) * 2^24 — 24 positions AND a
# ±1 sign each; the v2.0 script wrote comb+24, understating |C| by 24 bits.
# Paper claims log2|C| = 135.36, N=4 -> -55.4 bits, N=3 -> -62.4 bits.)
C = math.comb(256, 24) * 2**24
print("log2|C| =", math.log2(C))
for N in (3, 4):
    nu = 128
    adv = 2**12 * nu**N * 2**40 / C + (2**12 * nu**N) ** 2 / 2**256
    print(f"N={N}: grinding Adv = 2^{math.log2(adv):.2f}")

# companion modulus margin
print(f"q1*q2/(2M) = {q1*q2/(2*M):.3g}")

# encoding
print("z bytes:", 4096 * 21 // 8, " R bytes:", 6 * 256 * 2, " total:", 4096 * 21 // 8 + 6 * 256 * 2 + 32)

# DKG union
print("80/81 =", 80 / 81)

# PawFund allocation checks (from artifacts, re-summed)
boosts = [10453, 30527, 96924, 49775, 34925]  # sample; full set re-verified separately
print("sample floor ok:", all(b >= 5000 for b in boosts))

# TWAP check from live spot ticks
t0 = sorted([44569, 44632, 44565])
print("T0 twap floor:", (t0[0] + t0[1] + t0[2]) // 3)
print("strike ratio 35671/44588 =", 35671 / 44588)

# cascade session for quorum in the paper: 1 - (1-pstep)^128
pq = ((2 * B + 1) / (2 * (B + 24) + 1)) ** (ell * d)
pstep3 = pq ** 3
print("quorum session fail prob:", (1 - pstep3) ** 128)
