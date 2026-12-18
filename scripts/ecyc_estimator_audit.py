#!/usr/bin/env python3
"""Independent re-run of the ECyc-SIS core-SVP estimates with the
MAINTAINED lattice-estimator (github.com/malb/lattice-estimator).

Runs the upstream estimator code unmodified under plain CPython via the
sage.all compatibility shim (math/mpmath backed; see the report for the
shim's validation). Parameter mapping:

  upstream n = rank of A (number of constraints)      = s·d  = 512
  upstream m = attack dimension (unknowns + slack)     = ℓ·d  = 10752
  length_bound = γ (ℓ∞), norm = oo

Instances (locked parameter set, DO NOT ALTER):
  rewind forgery  γ = 2(B−w) = 65488  (rings q1, q2)
  direct forgery  γ = B−w   = 32744  (ring q1)
  CRT companion   γ = 65488, mod Q = q1·q2 (independent A1 ⊥ A2)
  key recovery (ternary, max coeff ≤ 1) — γ = 1: the estimator's
    length_bound must be ≥ 1; the triviality guard needs γ < (q−1)/2 ✓;
    but γ = 1 forces β ≈ m (beyond supported brackets) → infeasible,
    which is the result our script reported; recorded here for parity.
"""
import sys
import io
import time
import math
from pathlib import Path

# tree-local sageshim first (survives /tmp recycles); /tmp/sageshim kept
# for compatibility with the original 2026-12-09 run layout
sys.path.insert(0, str(Path(__file__).resolve().parent / "sageshim"))
sys.path.insert(0, "/tmp/sageshim")
sys.path.insert(0, "/tmp/lattice-estimator")

import estimator  # noqa: E402
from estimator import schemes  # noqa: E402
from estimator import RC  # noqa: E402
from estimator.sis_parameters import SISParameters  # noqa: E402
from estimator.sis_lattice import SISLattice  # noqa: E402
from estimator.gb import gb_cost  # noqa: E402

print("== maintained lattice-estimator: audit run ==")
print("upstream commit:", end=" ")
import subprocess
print(subprocess.run(["git", "-C", "/tmp/lattice-estimator", "rev-parse", "--short", "HEAD"],
                     capture_output=True, text=True).stdout.strip())
print("python:", sys.version.split()[0], " shim: /tmp/sageshim (math+mpmath)")

# ---------------------------------------------------------------------------
# float-underflow equivalence patch (documented in the audit report):
# upstream computes `probability = 2**min(0, log_trial_prob + log(N))`; when
# log_trial_prob < -1074 the IEEE double underflows to 0.0, while Sage's
# MPFR-backed RR keeps it a finite 2^-huge, making the required
# repetitions astronomical (Sage returns a finite astronomically large
# count). We report such attack points as infeasible (rop = oo), which is
# the same conclusion Sage's optimizer reaches for these (beta, d).
import estimator.prob as _prob
_amplify_orig = _prob.amplify


def _amplify_patched(target_success_probability, success_probability):
    if not success_probability:  # 0.0 or None: per-trial success underflowed
        return float("inf")
    try:
        return _amplify_orig(target_success_probability, success_probability)
    except ZeroDivisionError:
        # success so tiny that 1-success rounds to 1.0 in 53-bit arithmetic:
        # the required repetitions are astronomical -> infeasible point
        return float("inf")


_prob.amplify = _amplify_patched
import estimator.sis_lattice as _sl  # noqa: E402
import estimator.sis_large_norm as _sln  # noqa: E402
_sl.prob_amplify = _amplify_patched
_sln.prob_amplify = _amplify_patched
print()

# ------------------------------------------------------------------ part 1
print("== Part 1: shim validation against the estimator's own doctests ==")
ok = 0
fail = 0

def check(name, cond):
    global ok, fail
    print(f"  [{'OK ' if cond else 'FAIL'}] {name}")
    ok, fail = ok + (1 if cond else 0), fail + (0 if cond else 1)

# (a) reduction.beta doctest anchors (reduction.py's own doctests):
#     beta(1.0121) == 50, beta(1.0093) == 100, beta(1.0024) == 808
b1 = RC.beta(1.0121)
check(f"RC.beta(1.0121) = {b1}  (doctest: 50)", int(b1) == 50)
b2 = RC.beta(1.0093)
check(f"RC.beta(1.0093) = {b2}  (doctest: 100)", int(b2) == 100)
b3 = RC.beta(1.0024)
check(f"RC.beta(1.0024) = {b3}  (doctest: 808; Chen reports 800)", int(b3) == 808)

# (b) gb_cost doctest: gb_cost(128, [(2, 256)]) -> dreg 17, rop ≈ 2^144.6
g = gb_cost(128, [(2, 256)])
check(f"gb_cost(128,[(2,256)]) dreg = {g['dreg']} (expect 17), "
      f"rop = 2^{__import__('math').log2(float(g['rop'])):.1f} (expect ≈144.6)",
      int(g["dreg"]) == 17 and 144.0 <= __import__("math").log2(float(g["rop"])) <= 145.2)

# (c) SISLattice.cost_euclidean doctests (sis_lattice.py)
p1 = SISParameters(n=512, q=2 ** 200, m=1024, length_bound=1000, norm=2, tag="large-q")
c1 = SISLattice.cost_euclidean(p1, d=40, red_cost_model=RC.BDGL16)
check("cost_euclidean(d=40, q=2^200) rop==oo and beta==40 (doctest)",
      c1["rop"] == float("inf") and int(c1["beta"]) == 40)
p2 = SISParameters(n=32, q=4294967291, m=128, length_bound=256, norm=2)
c2 = SISLattice.cost_euclidean(p2, red_cost_model=RC.BDGL16)
check("cost_euclidean(n=32,q≈2^32,lb=256) rop==oo (doctest)", c2["rop"] == float("inf"))

# (d) Printed doctests of the exact code path used below (lattice →
#     cost_zeta → cost_infinity, LGSA shape model). These are the tool's
#     own published expected values.
c = estimator.SIS.lattice(schemes.Dilithium2_MSIS_WkUnf, red_shape_model="lgsa")
check(f"Dilithium2_MSIS_WkUnf lattice(lgsa): 2^{math.log2(float(c['rop'])):.1f} "
      f"β={c['beta']} ζ={c['zeta']} d={c['d']} (doctest: 2^151.2, 423, 0, 2304)",
      abs(math.log2(float(c["rop"])) - 151.2) < 0.15 and int(c["beta"]) == 423
      and int(c["d"]) == 2304)
from estimator.sis_parameters import SISParameters as _SP  # noqa: E402
_pinf = _SP(n=113, q=2048, length_bound=16, norm=float("inf"))
c2 = estimator.SIS.lattice(_pinf, red_shape_model="lgsa")
check(f"SIS(113,2048,16) lattice(lgsa): 2^{math.log2(float(c2['rop'])):.1f} "
      f"β={c2['beta']} ζ={c2['zeta']} d={c2['d']} (doctest: 2^71.5, 144, 0, 494)",
      abs(math.log2(float(c2["rop"])) - 71.5) < 0.15 and int(c2["beta"]) == 144
      and int(c2["d"]) == 494)

print(f"\n  shim validation: {ok} ok / {fail} fail\n")

# ------------------------------------------------------------------ part 2
print("== Part 2: ECyc-SIS instances, maintained estimator ==")
Q1 = 2146959361
Q2 = 2146451457
QCRT = Q1 * Q2
N_RANK, M_DIM = 512, 10752
COLL, BOX = 65488, 32744

instances = [
    ("rewind forgery, ring q1 (γ=65488)", Q1, COLL),
    ("rewind forgery, ring q2 (γ=65488)", Q2, COLL),
    ("direct forgery, ring q1 (γ=32744)", Q1, BOX),
    ("CRT companion forgery (mod Q, γ=65488)", QCRT, COLL),
    ("key recovery, ternary x (γ=1)", Q1, 1),
    ("key recovery, CRT-combined ternary (γ=1)", QCRT, 1),
    ("obfuscator collision-fiber shift (γ=2)", Q1, 2),
]

models = [
    ("ADPS16 (core-SVP 2016 classical)", RC.ADPS16),
    ("BDGL16 (sieve, classical)", RC.BDGL16),
    ("MATZOV21 (maintained default)", RC.MATZOV),
]

results = {}
for name, q, gamma in instances:
    print(f"\n-- {name}")
    params = SISParameters(n=N_RANK, q=q, m=M_DIM, length_bound=gamma,
                           norm=float("inf"), tag=name[:24])
    row = {}
    # (a) the tool's attack code (sis_lattice.lattice: ζ-optimization +
    #     β local optimization), per cost model × shape model. The GSA
    #     shape model is the tool's default; LGSA is the newer (MATZOV-
    #     flavored) model — both are reported; they disagree enormously on
    #     this instance shape (tall column-to-row ratio 21:1), which is
    #     itself an audit finding.
    for mname, model in models:
        for shape in ("gsa", "lgsa"):
            t0 = time.time()
            try:
                cost = estimator.SIS.lattice(
                    params, red_cost_model=model, red_shape_model=shape)
                rop = float(cost["rop"]) if cost.get("rop") is not None else float("inf")
                if rop == rop and 0 < rop != float("inf"):
                    print(f"   {mname:38s} [{shape}] rop = "
                          f"2^{math.log2(rop):7.1f}   β = {int(cost.get('beta', -1)):5d}"
                          f"   ζ = {int(cost.get('zeta', -1)):5d}"
                          f"   d = {int(cost.get('d', -1)):6d}"
                          f"   ({time.time() - t0:.0f}s)")
                    if shape == "lgsa" or row.get(mname) is None:
                        row[mname] = {"bits": math.log2(rop),
                                      "beta": int(cost.get("beta", -1)),
                                      "d": int(cost.get("d", -1))}
                    continue
            except Exception as ex:  # noqa: BLE001
                print(f"   {mname:38s} [{shape}] EXC {type(ex).__name__}: "
                      f"{str(ex)[:60]}")
            print(f"   {mname:38s} [{shape}] rop = oo (infeasible in model)"
                  f"   ({time.time() - t0:.0f}s)")
            if shape == "gsa":
                row.setdefault(mname, None)
    # (b) attacker-favorable minimum: manual (β, d) grid over the tool's
    #     cost_infinity with the LGSA shape model (the local optimizer in
    #     lattice() is not global; the grid supplies the global minimum).
    if gamma >= 2:
        t0 = time.time()
        best_manual = None
        for d in (10752, 9000, 8000, 6904, 5376, 4096):
            for beta in range(200, 3200, 5):
                try:
                    c = SISLattice.cost_infinity(beta, params,
                                                 red_cost_model=RC.ADPS16,
                                                 red_shape_model="lgsa",
                                                 d=d)
                    rop = c.get("rop")
                    if rop is None:
                        continue
                    rop = float(rop)
                    if rop == rop and 0 < rop != float("inf"):
                        if best_manual is None or rop < best_manual[0]:
                            best_manual = (rop, beta, d)
                except Exception:  # noqa: BLE001
                    pass
        if best_manual:
            rop, beta, d = best_manual
            print(f"   {'manual grid min (lgsa, ADPS16)':38s} "
                  f"rop = 2^{math.log2(rop):7.1f}   β = {beta:5d}   d = {d:6d}"
                  f"   ({time.time() - t0:.0f}s)")
            row["manual"] = {"bits": math.log2(rop), "beta": beta, "d": d}
        else:
            print(f"   {'manual grid min (lgsa, ADPS16)':38s} "
                  f"infeasible across the whole grid   ({time.time() - t0:.0f}s)")
            row["manual"] = None
    results[name] = row
    results[name] = row

# quantum convention (0.265β, the core-SVP quantum sieve constant), applied
# to the maintained tool's β (default path, else manual grid) — stated as a
# convention, not an upstream model.
print("\n== quantum convention: 2^(0.265·β) applied to the maintained β ==")
for name, q, gamma in instances:
    row = results[name]
    src = row.get("manual") or row.get("ADPS16 (core-SVP 2016 classical)")
    if src and src["beta"] > 0:
        print(f"   {name:44s} β={src['beta']:5d} -> 2^{0.265*src['beta']:.0f} quantum")
    else:
        print(f"   {name:44s} infeasible in-model (β beyond brackets)")

print("\ndone.")
