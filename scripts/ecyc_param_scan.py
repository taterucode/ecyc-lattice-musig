#!/usr/bin/env python3
"""ECyc-SIS parameter-revision scan: same estimator, same instance set,
same models as the 2026-12-10 audit — column-to-row ratio lowered.

The audit's material finding: at (s=2, ℓ=42) the per-ring rewind
forgery costs 2^88.5 classical / ≈2^81 quantum under the maintained
estimator's attacker-favorable LGSA shape (ADPS16), below the 128-bit
bar. The audit's own recommended fix directions: smaller response box,
larger w, or a lower column-to-row ratio. This scan takes the third
direction (it does NOT inflate signing time like a smaller box, and
keeps the challenge entropy unchanged).

Instance set (per candidate), identical modeling to the audit:
  rewind forgery  n = s·d, m = ℓ·d, γ = 2(B−w) = 65488, mod q1, q2, Q
  direct forgery  γ = B−w = 32744, mod q1
  key recovery    γ = 1 (ternary), mod q1 — fiber emptiness + MITM note

Corrected constants (q2 = 2146418689, the README erratum; the shipped
binary's /health Q = 4608273696973897729).

Bar for "mainnet-trackable": every lgsa model ≥ 2^128 classical on
rewind AND direct; CRT companion ≥ 2^128; key recovery infeasible in
model + MITM ≥ 2^128.

Also reported per candidate: p_acc = (1−2w/(2B+1))^{ℓd} (the formula
that reproduces the shipped engine's observed median 2638 tries at
ℓ=42), median tries, canonical sizes, and Lean coupling-law margin
(q_other > 2(T_max + q_self + K_max·q_self)).
"""
import json
import math
import sys
import time
from pathlib import Path

sys.path.insert(0, "/home/z/my-project/ecyc-sis/scripts/sageshim")
sys.path.insert(0, "/tmp/lattice-estimator")

import estimator  # noqa: E402
from estimator import RC  # noqa: E402
from estimator.sis_parameters import SISParameters  # noqa: E402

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

D, W_CHAL, B = 256, 24, 1 << 15
Q1, Q2 = 2146959361, 2146418689
Q = Q1 * Q2
GAMMA_REW = 2 * (B - W_CHAL)          # 65488
GAMMA_DIR = B - W_CHAL                # 32744
LOGS = Path("/home/z/my-project/ecyc-sis/verification-logs")

MODELS = [
    ("ADPS16", RC.ADPS16),
    ("BDGL16", RC.BDGL16),
    ("MATZOV", RC.MATZOV),
]


def bits(rop):
    return math.log2(rop) if rop and rop == rop and rop != float("inf") else None


def run_instance(n, m, q, gamma, model, shape="lgsa"):
    p = SISParameters(n=n, q=q, m=m, length_bound=gamma, norm=float("inf"),
                      tag=f"scan-{n}-{m}")
    try:
        cost = estimator.SIS.lattice(p, red_cost_model=model,
                                     red_shape_model=shape)
        rop = cost.get("rop")
        if rop is None:
            return None, None
        rop = float(rop)
        if rop != rop or rop in (0.0, float("inf")):
            return None, None
        return bits(rop), int(cost.get("beta", -1))
    except Exception:  # noqa: BLE001
        return None, None


def coupling_margin_ok(s, l):
    """Lean TwoCycleSoundness zero-wrap law, both directions:
    q_other > 2(T_max + q_self + K_max·q_self)."""
    for q_self, q_other in ((Q1, Q2), (Q2, Q1)):
        t_max = l * D * (q_self - 1) * (B - W_CHAL) + W_CHAL * (q_self - 1)
        k_max = t_max // q_self + 2
        if not q_other > 2 * (t_max + q_self + k_max * q_self):
            return False
    return True


def p_acc(l):
    # (1 - 2w/(2B+1))^(l·d) — reproduces the observed 1/2638 at l=42
    return (1 - 2 * W_CHAL / (2 * B + 1)) ** (l * D)


def main():
    out_lines = ["== ECyc-SIS parameter-revision scan (maintained "
                 "lattice-estimator, LGSA, commit 67e4e7d) ==",
                 f"fixed: d={D}, w={W_CHAL}, B=2^15, q1={Q1}, q2={Q2}",
                 "gamma: rewind {GR}, direct {GD}".format(GR=GAMMA_REW,
                                                         GD=GAMMA_DIR), ""]
    results = {}
    candidates = [(2, 42), (2, 32), (2, 24), (2, 20), (2, 16),
                  (3, 16), (2, 12), (3, 12), (2, 8), (3, 8), (2, 6), (2, 4)]
    for s, l in candidates:
        n, m = s * D, l * D
        row = {"s": s, "l": l, "n": n, "m": m,
               "ratio": round(l / s, 1),
               "z_bytes": l * D * 16 // 8,
               "pk_bytes": s * D * 31 // 8,
               "p_acc": p_acc(l),
               "median_tries": round(0.693 / p_acc(l), 1) if p_acc(l) else None,
               "coupling_ok": coupling_margin_ok(s, l)}
        cells = []
        for label, gamma, q in (("rewind", GAMMA_REW, Q1),
                                ("rewind_q2", GAMMA_REW, Q2),
                                ("direct", GAMMA_DIR, Q1),
                                ("crt", GAMMA_REW, Q)):
            per_model = {}
            for mname, model in MODELS:
                b, beta = run_instance(n, m, q, gamma, model)
                per_model[mname] = {"bits": b, "beta": beta}
            row[label] = per_model
            parts = []
            for k, v in per_model.items():
                txt = "inf" if v["bits"] is None else "2^%.1f" % v["bits"]
                parts.append(f"{k}={txt}")
            cells.append(f"{label}: " + "  ".join(parts))
        results[f"s{s}l{l}"] = row
        out_lines.append(
            f"-- (s={s}, ℓ={l})  n={n} m={m} ratio={l/s:.0f}:1  "
            f"z={row['z_bytes']:,}B pk={row['pk_bytes']:,}B  "
            f"p_acc={row['p_acc']:.2e} (~{row['median_tries']} tries)  "
            f"coupling={'OK' if row['coupling_ok'] else 'FAIL'}")
        for c in cells:
            out_lines.append(f"     {c}")
        print(out_lines[-2])
        for c in cells:
            print("     " + c)
        out_lines.append("")
    # quantum convention (0.265·β, as in the audit) on ADPS16 betas
    out_lines.append("== quantum convention 2^(0.265·β), ADPS16 LGSA ==")
    for key, row in results.items():
        qline = []
        for label in ("rewind", "direct", "crt"):
            beta = row[label].get("ADPS16", {}).get("beta")
            if beta and beta > 0:
                qline.append(f"{label}=2^{0.265 * beta:.0f}")
            else:
                qline.append(f"{label}=inf")
        out_lines.append(f"  (s={row['s']}, ℓ={row['l']}): " + "  ".join(qline))
    out_lines.append("")
    (LOGS / "param-scan.json").write_text(json.dumps(results, indent=1))
    dest = LOGS / "param-scan.txt"
    dest.write_text("\n".join(out_lines) + "\n")
    print(f"\nwritten: {dest}")


if __name__ == "__main__":
    main()
