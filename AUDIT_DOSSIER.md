# ECyc-SIS audit dossier (fresh-machine re-verification)

**Date:** 2026-12-10 · **Battery:** `scripts/production_audit.sh`
**Logs:** `verification-logs/production-audit-20261210.log`,
`lattice-estimator-audit-20261210.txt` (v2 instances),
`lattice-estimator-audit-v3-20261210.txt` (v3 instances),
`go-live.log`.

What this dossier is: every verification below was re-executed from
scratch today, on a rebuilt toolchain, against the restored tree —
and every number is copied from the fresh logs. What it is **not**: an
independent audit. The same party that produced the work ran the
checks; §3 lists what a genuinely independent audit must still cover.

---

## 1. Verification battery — all green

| Check | Result (2026-12-10) |
|---|---|
| `cargo test --release --workspace` | **33/33 pass** (cycle 7, node 7, ring 8, sig 6, obf 5), 0 failures |
| Go-live smoke (all routes, twice) | **10/10** at 12:55Z and 13:00Z — health, locked q1, demo, metrics, obf compile/eval, prove (908 tries, ~1 s), verify, tamper-reject |
| C++ port selftest | PASS — Barrett / NTT / schoolbook cross-checks |
| C++ port on live transcript | `v3_live_deploy.json` ring 1 → **ACCEPT** (sign 8,038 µs, 9 tries) |
| Black-box tamper fuzz | **100/100 rejected** (deterministic seed; classes: z-coeff 41, z-overflow 16, z-zero-row 13, r_hi 12, pk 9, context 9); control transcript ACCEPTs |
| Lean 4 (`lake build`) | **Build completed successfully** — v2 structure theorems + v3 zero-wrap decides (lake-build-recovered.log) |
| `cargo clippy --release --workspace` | **0 errors**; 16 style lints (needless range-loop indexing ×7, manual range-contains ×2, arg count ×1, redundant cast ×1, crate summaries) — no correctness or security lints |
| Core patch at pin | `bip-ecyc-integration.patch` applies **cleanly** (dry-run + real) to Core `75d50cb2ccbd501881a88bf527fcb6dc0a050877`; 9 files, 10 hunks |
| Estimator v2 re-run | reproduces §7 exactly: rewind 2^88.5 cl / 2^81 qu (ADPS16 LGSA), direct 2^101.9 cl / 2^93 qu, CRT companion infeasible in-model |
| Estimator v3 re-run | reproduces §8 exactly — see §2 below |

Reproduce everything: `bash scripts/production_audit.sh all`.

## 2. v3 security profile — fresh estimator numbers (upstream `malb/lattice-estimator` @ 67e4e7d, unmodified, under the rebuilt CPython sageshim; shim doctests 8/8 OK)

| Instance (s=3, ℓ=16; n=768, m=4096) | weakest model (attacker-favorable) | bar | verdict |
|---|---|---|---|
| rewind forgery q1/q2 (γ=65 488) | **2^167.6 cl / 2^158 qu** (ADPS16 LGSA; manual grid 2^167.9, β=575) | ≥2^128 cl, ≥2^64 qu | ✓ |
| direct forgery q1/q2 (γ=32 744) | **2^191.3 cl / 2^187 qu** (manual grid β=655) | ≥2^128 cl | ✓ |
| CRT companion forgery (mod Q) | no feasible attack point in-model (all models, both shapes) | — | ✓ |
| key recovery, ternary (γ=1) | infeasible in-model; MITM 3^(ℓd/2) = 2^3246 | — | ✓ |
| key recovery, CRT-combined ternary | infeasible in-model | — | ✓ |
| obfuscator collision-fiber shift (γ=2) | infeasible in-model | — | ✓ |
| kernel fiber (v3) | **empty** — 3^(ℓd)/q^(sd) = 2^−17316 | — | removed |

Known honest caveats (unchanged from SECURITY_ESTIMATES §8): the
inhomogeneous-BDD key-recovery surface (λ₁/‖x‖₂ ≈ 17 at v3) is outside
both audits' instance sets and is recorded as an analyst note, not a
result; the obfuscator intentionally keeps the legacy 2×42 profile
(its hiding argument needs the collision fiber v3 empties).

## 3. What an independent third-party audit must still cover

This dossier does **not** substitute for any of the following — each is
open:

1. **Independence.** Every check above was executed by the author's own
   tooling. An independent party must re-run the battery from the
   tarball on their own machines (the battery is one command) and,
   crucially, review the *code and proofs*, not just rerun them.
2. **Cryptanalysis of the model choices.** core-SVP 2016 / ADPS16 /
   BDGL16 / MATZOV21 are heuristic; the attacker-favorable LGSA shape
   and the 2-cycle coupling (the CRT companion argument) need peer
   lattice cryptanalysis, especially the BDD key-recovery note above.
3. **Fiat–Shamir in the model.** The C(256,24) FS challenge's
   security is asserted heuristically; no ROM proof exists for the
   composed scheme.
4. **Implementation assurance.** No `cargo audit`/dependency CVE sweep;
   no libFuzzer/AFL memory-safety fuzz of the C++ TU (today's fuzz is
   100 black-box semantic mutations); HTTP layer un-fuzzed; signer is
   **not constant-time** (rejection count is visible in transcripts by
   design — quantify what it leaks); C++ verifier timing unanalyzed.
5. **Formal linkage gap.** Lean certifies the *structure theorems*
   (v2) and the v3 zero-wrap decides, but nothing formally ties the
   Rust/C++ implementations to the Lean definitions (no extraction, no
   refinement proof) — the usual gap, stated plainly.
6. **Standardization.** No NIST/IETF status; a custom primitive will
   be measured against FIPS 204/205 (ML-DSA/SLH-DSA) in any serious
   review.

Suggested auditability package for an external reviewer: this dossier,
the tree tarball, the three estimator logs, the Lean sources with
`lake build`, and the recorded transcripts (btc-port `*.json`).

## 4. Bottom line

What can honestly be claimed today: a **reproducible** engineering
artifact — 33/33 tests, 10/10 live smoke, 100/100 tamper rejection,
clean Lean build, clean patch application at a pinned Core commit —
with **estimator-audited** v3 parameters (weakest forgery surface
2^167.6 cl) and machine-checked structure theorems. What cannot:
independence, standardization, or production readiness for other
people's value. The battery is one command; any reviewer can confirm
every number above.
