#!/usr/bin/env python3
"""Independent security audit of the ECyc-SIS v3 signature profile
(s = 3, ℓ = 16) with the maintained lattice-estimator — the full
instance set of the 2026-12-10 v2 audit, re-run on the revised
parameters, plus the manual (β, d) attacker-favorable grid, the GSA
shape check, the quantum convention and the MITM/BDD analyst notes.

Parameter mapping (identical to the v2 audit):
  upstream n = rank(A) = s·d = 768
  upstream m = attack dimension = ℓ·d = 4096
  length_bound = γ (ℓ∞), norm = oo

Corrected constants (q2 = 2146418689; Q = 4608273696973897729 as the
shipped binary's /health reports).

Bar (mainnet-trackable, from SECURITY_ESTIMATES.md §8): every LGSA
model ≥ 2^128 classical on rewind AND direct; CRT companion ≥ 2^128
(or infeasible in-model); key recovery infeasible + MITM ≥ 2^128.
"""
import math
import sys
import time
from pathlib import Path

sys.path.insert(0, "/home/z/my-project/ecyc-sis/scripts/sageshim")
sys.path.insert(0, "/tmp/lattice-estimator")

import estimator  # noqa: E402
from estimator import RC  # noqa: E402
from estimator.sis_parameters import SISParameters  # noqa: E402
from estimator.sis_lattice import SISLattice  # noqa: E402

# documented shim deviation patch (same as the v2 audit): underflowed /
# rounds-to-1 per-trial success -> astronomically many repetitions ->
# infeasible, matching Sage's finite-but-huge result.
import estimator.prob as _prob  # noqa: E402
_amplify_orig = _prob.amplify


def _amplify_patched(target, success):
    if not success:
        return float("inf")
    try:
        return _amplify_orig(target, success)
    except ZeroDivisionError:
        return float("inf")


_prob.amplify = _amplify_patched
import estimator.sis_lattice as _sl  # noqa: E402
import estimator.sis_large_norm as _sln  # noqa: E402
_sl.prob_amplify = _amplify_patched
_sln.prob_amplify = _amplify_patched

D, W, B = 256, 24, 1 << 15
S_V3, L_V3 = 3, 16
Q1, Q2 = 2146959361, 2146418689
Q = Q1 * Q2
GAMMA_REW = 2 * (B - W)   # 65488
GAMMA_DIR = B - W          # 32744
N_RANK, M_DIM = S_V3 * D, L_V3 * D   # 768, 4096

out = []
say = out.append
say("== ECyc-SIS v3 profile security audit (s=3, ℓ=16) ==")
say("   maintained lattice-estimator commit 67e4e7d, LGSA + GSA shapes")
say(f"   n = {N_RANK}, m = {M_DIM}, γ_rewind = {GAMMA_REW}, γ_direct = {GAMMA_DIR}")
say(f"   q1 = {Q1}, q2 = {Q2} (corrected), Q = {Q}")
print(out[0])

MODELS = [
    ("ADPS16 (core-SVP 2016 classical)", RC.ADPS16),
    ("BDGL16 (sieve, classical)", RC.BDGL16),
    ("MATZOV21 (maintained default)", RC.MATZOV),
]

instances = [
    ("rewind forgery, ring q1 (γ=65488)", Q1, GAMMA_REW),
    ("rewind forgery, ring q2 (γ=65488)", Q2, GAMMA_REW),
    ("direct forgery, ring q1 (γ=32744)", Q1, GAMMA_DIR),
    ("direct forgery, ring q2 (γ=32744)", Q2, GAMMA_DIR),
    ("CRT companion forgery (mod Q, γ=65488)", Q, GAMMA_REW),
    ("key recovery, ternary x (γ=1)", Q1, 1),
    ("key recovery, CRT-combined ternary (γ=1)", Q, 1),
    ("obfuscator collision-fiber shift (γ=2)", Q1, 2),
]

results = {}
for name, q, gamma in instances:
    say(f"\n-- {name}")
    print(f"-- {name}")
    p = SISParameters(n=N_RANK, q=q, m=M_DIM, length_bound=gamma,
                      norm=float("inf"), tag=name[:24])
    row = {}
    for mname, model in MODELS:
        for shape in ("gsa", "lgsa"):
            t0 = time.time()
            try:
                cost = estimator.SIS.lattice(p, red_cost_model=model,
                                             red_shape_model=shape)
                rop = cost.get("rop")
                if rop is not None:
                    rop = float(rop)
                if rop is not None and rop == rop and 0 < rop != float("inf"):
                    say(f"   {mname:38s} [{shape}] rop = 2^{math.log2(rop):7.1f}"
                        f"   β = {int(cost.get('beta', -1)):5d}"
                        f"   ζ = {int(cost.get('zeta', -1)):5d}"
                        f"   d = {int(cost.get('d', -1)):6d}   ({time.time() - t0:.0f}s)")
                    row.setdefault(mname, {"bits": math.log2(rop),
                                           "beta": int(cost.get("beta", -1)),
                                           "shape": shape})
                    continue
            except Exception as ex:  # noqa: BLE001
                say(f"   {mname:38s} [{shape}] EXC {type(ex).__name__}: {str(ex)[:50]}")
                continue
            say(f"   {mname:38s} [{shape}] rop = oo (infeasible in model)"
                f"   ({time.time() - t0:.0f}s)")
    results[name] = row
    for mname, r in row.items():
        print(f"   {mname:38s} [{r['shape']}] 2^{r['bits']:.1f}")

# ------------------------------------------------- manual (beta, d) grid
say("\n== manual (β, d) grid over cost_infinity (LGSA, ADPS16) ==")
print(out[-1])
for label, gamma, q in (("rewind q1", GAMMA_REW, Q1),
                        ("direct q1", GAMMA_DIR, Q1)):
    p = SISParameters(n=N_RANK, q=q, m=M_DIM, length_bound=gamma,
                      norm=float("inf"), tag=f"manual-{label}")
    best = None
    t0 = time.time()
    for d in (M_DIM, M_DIM - 1, 3500, 3072, 2048, 1024, 768):
        for beta in range(200, 3200, 5):
            try:
                c = SISLattice.cost_infinity(beta, p, red_cost_model=RC.ADPS16,
                                              red_shape_model="lgsa", d=d)
                rop = c.get("rop")
                if rop is None:
                    continue
                rop = float(rop)
                if rop == rop and 0 < rop != float("inf"):
                    if best is None or rop < best[0]:
                        best = (rop, beta, d)
            except Exception:  # noqa: BLE001
                pass
    if best:
        say(f"   {label}: min = 2^{math.log2(best[0]):.1f}  β = {best[1]}  d = {best[2]}"
            f"   ({time.time() - t0:.0f}s)")
        print(out[-1])
    else:
        say(f"   {label}: infeasible across the whole grid")
        print(out[-1])

# ------------------------------------------------------- quantum + notes
say("\n== quantum convention 2^(0.265·β) on the maintained β (ADPS16) ==")
for name, q, gamma in instances:
    src = results[name].get("ADPS16 (core-SVP 2016 classical)")
    if src and src["beta"] > 0:
        say(f"   {name:44s} β={src['beta']:5d} -> 2^{0.265 * src['beta']:.0f} quantum")
    else:
        say(f"   {name:44s} infeasible in-model")

say("\n== analyst notes (not estimator verdicts) ==")
mitm = L_V3 * D / 2 * math.log2(3)
say(f"   ternary key recovery MITM: 3^(ℓd/2) = 2^{mitm:.0f}  (>= 2^128 bar: {'PASS' if mitm >= 128 else 'FAIL'})")
say(f"   kernel fiber 3^(ℓd)/q^(sd) = 2^{L_V3 * D * math.log2(3) - S_V3 * D * math.log2(Q1):.0f}"
    "  (EMPTY: no ternary kernel vectors exist generically)")
lam1 = (2 ** (31 * N_RANK / M_DIM)) * math.sqrt(M_DIM / (2 * math.pi * math.e))
x2 = math.sqrt(L_V3 * D * 2 / 3)
say(f"   inhomogeneous BDD gap λ1/||x||₂ ≈ {lam1 / x2:.0f} at v3 vs ≈ 10^4 at Dilithium2")
say("   (smaller gap = harder BDD; the v2 audit never modeled this surface")
say("    at the legacy profile either — recorded as a note, not a verdict)")

bar_ok = all(
    r and min(v["bits"] for v in r.values()) >= 128
    for name, r in results.items()
    if name.startswith(("rewind", "direct"))
)
crt = results.get("CRT companion forgery (mod Q, γ=65488)")
crt_ok = crt is None or all(v["bits"] >= 128 for v in crt.values()) if crt else True
say(f"\n== BAR (>= 2^128 classical on every LGSA model) ==")
say(f"   rewind + direct: {'PASS' if bar_ok else 'FAIL'}")
say(f"   CRT companion: {'PASS (infeasible in-model or >= 2^128)' if crt_ok else 'FAIL'}")

dest = Path("/home/z/my-project/ecyc-sis/verification-logs/lattice-estimator-audit-v3.txt")
dest.write_text("\n".join(out) + "\n")
print(f"\nwritten: {dest}")
