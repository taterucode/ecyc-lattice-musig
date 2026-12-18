# ECyc-SIS — the post-quantum spine, and ECyc One — the network built on it

**ECyc-SIS:** noise-free Ring-SIS over coupled negacyclic rings
`R_{q1} ↔ R_{q2}` (d = 256), sound CRT-companion verifier, v3 profile
(s=3, ℓ=16, rewind ≥ 2^167.6 cl), Lean-certified structure theorems.

**ECyc One (2026-12-11): the L1-equivalent network, live.** A minimal
post-quantum settlement chain (`rust/crates/ecyc-l1`), Bitcoin testnet4
anchored INTO its consensus by SPV (real headers, PoW + BIP-94 DAA
recomputed on-chain; the anchor followed the live chain through a
difficulty-regime change the same day), a programmable L2 (swaps,
perp vAMM, shielding) settled by committee ECyc-SIS attestation with
the full op log on-chain, and a single-network gateway where Bitcoin,
L1 and L2 read as one network. Existing secp256k1 keys continue
safely — that is the curve-continuation record. Social go-live:
**2026-12-25** (`GO_LIVE_2026-12-25_L1_RUNBOOK.md`, live-profile
`strict_go_live`). Spec suite in SHRINCS form factor: `specs/`,
`bips/bip-pqrh-ecyc/`. Acceptance battery (running network, phases
A–H): `l1ops/acceptance_l1l2.py` → `verification-logs/`.

> **Go-live hardening pass (2026-12-11, second continuation).** The
> four open go-live gaps are closed with evidence: ① the single-authored
> PoA rules have an independent second pass — a spec-derived oracle
> (`l1ops/poa_oracle.py`) audits the full chain on all four replicas,
> runs a 12/12 mutation matrix + a live tampered-replay differential,
> and found three real edge defects (all fixed + regression-tested:
> `reviews/poa-rules-independent-review.md`); ② peg-out execution is
> now a **2-of-3 authority** (genesis-registered ECyc-SIS keys,
> consensus-verifier-enforced approvals over `ECyc-L1/pegout/v1`,
> fail closed, plus a 2-of-3 P2WSH hot wallet — `reviews/pegout-authority.md`);
> ③ a second-reader pass over every live-profile parameter
> (`reviews/live-profile-params-second-read.md` — caught an incomplete
> live-genesis command, a mis-documented K, and a missing live ladder
> file); ④ a REAL AFL++ campaign over the btc-port (124,301 execs,
> ASan+UBSan) found and fixed a 15-crash assert-as-validation class in
> the transcript parser, post-fix campaign clean (`btc-port/fuzz/README.md`).
> One consensus bug found live by the new battery checks is recorded in
> `AUDIT_ADDENDUM_L1L2.md` §4.7 (the peg-out `executed` ops flag was
> folded into the state root — one local mark split the network).

> **v3 revision + recovery note (2026-12-10).** The estimator audit
> (SECURITY_ESTIMATES.md §7) found the v2 signature profile's per-ring
> rewind surface below the 128-bit bar under the attacker-favorable
> LGSA model; §8 records the fix — the **signature profile moves to
> (s=3, ℓ=16)**, re-audited at rewind ≥ 2^167.6 cl / 2^158 qu with the
> CRT companion infeasible in-model. Mid-day an unknown event deleted
> several workspace sources; the originals were **recovered the same
> day** from a complete sync mirror (including the daemonless build
> context's pristine copies), and the workspace now carries both
> layers: the original crates verbatim (ring, full node with web demo
> + obfuscator endpoints, `ecyc-wasm`, benches) and the v3 layer
> (`ecyc-sig`, `ecyc-node-v3`). The Lean sources were recovered,
> `lake build` re-certifies the v2 theorems, and two new `decide`-closed
> instantiations certify the **v3** zero-wrap coupling law (×4.00
> margin, both rings) — see `verification-logs/lake-build-recovered.log`
> and SECURITY_ESTIMATES.md §8 addendum. The historical text below
> describes the v2 build and is kept for the record.

---

## Why this exists: the on-spend quantum threat, quantified

Khattar, Zalcman, Ekerå, Babbush & Gidney (Google Quantum AI; arXiv:2612.13694,
Dec 2026) show that **distributed Shor recovers a secp256k1 private key in
~21 seconds** on a fast-clock superconducting architecture — with **13
quantumly networked or 37 classically networked machines** (each in the
≤ 1457-logical-qubit / ≤ 90M-Toffoli class of Babbush et al. 2026).  A primed
machine *re-uses its pre-key state against many public keys*, so every key
that ever appears in a pending transaction is attackable:

* **Bitcoin on-spend success rises from ~61.4% to ~96.6%** (key recovery
  inside the confirmation window, then spend-to-attacker; Litecoin 87%,
  Zcash 75.7%, Dogecoin 70.6%);
* **Ethereum enters on-spend territory for the first time** (9.8% success
  per attempt: 12 s blocks vs. ~21 s recovery under favorable mempool
  conditions — the paper's Table I);
* the same techniques attack TLS handshakes and IoT endpoints, and a
  primed fleet **re-uses its state against many public keys**;
* the paper's Theorem 3 makes the cloned-priming superposition preparation
  *cheapest exactly on j-invariant-0 curves* (`y² = x³ + b`, p ≡ 1 mod 3):
  sixth-root scaling alone, no modular inversion, gcd(6, p−1) = 6 — i.e.
  every CM(−3)/j=0 peer curve (p ≡ 1 mod 3) inherits secp256k1's full
  attack surface verbatim.

Every EC signature revealed before confirmation is therefore on a timer.
ECyc-SIS is the other side of that timer: a **lattice-based (Ring-SIS)
signing and verification stack** whose security rests on Module-SIS-type
hardness, not on the discrete logarithm — with the verification math
itself machine-checked in Lean 4, and the concrete core-SVP hardness of
the locked parameters quantified in
[`SECURITY_ESTIMATES.md`](SECURITY_ESTIMATES.md) (all attack-relevant
instances ≥ 2^508 quantum core-SVP).

## Monorepo layout

```
ecyc-sis/
├── README.md                  ← this file
├── SECURITY_ESTIMATES.md     ← core-SVP hardness of the locked parameters
├── lean4/                     ← Gate 1: sorry-free, Mathlib-free proofs
│   ├── lakefile.lean  lean-toolchain (leanprover/lean4:v4.14.0)
│   └── ECycSIS/
│       ├── ChamberUniqueness.lean      # canonical HighBits_α + no-wrap
│       ├── TwoCycleSoundness.lean      # zero-wrap lift + CRT-companion corollary
│       ├── CollisionFiberCapacity.lean # pure pigeonhole, ≥ 2^1169 fibers
│       └── SliceLowerBound.lean        # m(k+1) ≥ r extraction floor
├── rust/                      ← Gates 2-3: production workspace
│   └── crates/
│       ├── ecyc-ring/   # O(d log d) CT/GS NTTs (q1,q2, CRT), Barrett, σ_k, chambers
│       ├── ecyc-cycle/  # BLAKE3 FS, rejection sampling, witness lifter,
│       │                # sound CRT-companion verifier, PoP aggregation
│       ├── ecyc-obf/    # depth-2 threshold obfuscator (collision-fiber gates)
│       ├── ecyc-node/  # Axum HTTP node + Prometheus + static demo
│       │               # (/v1/cycle/prove, /v1/cycle/verify, …)
│       └── ecyc-wasm/  # wasm-bindgen bindings (browser demo)
├── scripts/
│   └── ecyc-estimator.py      # the lattice-hardness estimates (self-contained)
├── verification-logs/         ← gate outputs: lake build, tests, bench, smoke
└── deploy/
    ├── Dockerfile  docker-compose.yml  go-live.sh
    └── web-demo/   # interactive page + built WASM package (gate 4)
```

## The locked specification (and its two errata)

| Parameter | Value | Note |
|---|---|---|
| Ring degree | `d = 256`, `R = Z_q[X]/(X^256+1)` | `q ≡ 1 (mod 512)` |
| `q1` | `2146959361 = 2^31 − 2^19 + 1` | prime |
| `q2` | `2146418689` | **corrected** — see erratum E1 |
| Chamber widths | `α1 = 2^19` (M₁ = 4095), `α2 = 2^14` (M₂ = 131007) | `α ∣ q−1` |
| Matrix | `s = 2, ℓ = 42` | capacity `ℓd·log₂3 > sd·log₂q`, margin **2^1169.7** |
| Challenge | `c ∈ C_{256,24}` (ternary, weight 24) | entropy **2^135.4** |
| Mask/response | `B = 2^15`, `‖z‖∞ ≤ B−w = 32744`, m-party `m(B−w)` | see erratum E2 |

### Parameter errata (found by exact arithmetic, kept honest in code + Lean)

**E1 — the locked q₂ is composite.**  `2146451457 = 3 · 1291 · 554209`: no
512th root of unity exists, so *no negacyclic NTT exists over R_{q₂}*.
Corrected to the nearest prime preserving every structural property
(`≡ 1 (mod 2^14)`, same 2^31 scale): **q₂ = 2146418689** (`= q₂_locked −
2·16384`).  Regression-tested (`locked_primes_are_prime_and_structurally_sound`).

**E2 — the locked mask bound B = 1024 cannot sign.**  The spec's own
acceptance formula `p_acc = (1 − 2w/(2B+1))^{ℓd}` evaluates to
`e^{−254} ≈ 10^{−110}` at B = 1024 — rejection sampling never terminates.
Raised to **B = 2^15** (p_acc ≈ 3.8·10⁻⁴, ~2638 tries/proof, median full
sign **3.65 s**), which still keeps the CRT zero-wrap coupling law
satisfied with ×1.52 margin.  The formula is evaluated honestly in the
workspace test.

**E3 — the per-prime companion is consistency-only.**  The zero-wrap
coupling law `q_other > 2(T_max + q_self + K_max·q_self)` is
**unsatisfiable for any near-equal prime pair** (2·q_self > q_other in both
directions).  The sound instantiation is the **CRT companion modulus
`Q = q1·q2 ≈ 2^62`**, for which the law holds with real margin —
machine-certified by `TwoCycleSoundness.two_cycle_soundness_crt_locked`
(ground arithmetic closed by `decide`).  One native mod-Q check certifies
the identity in **both rings simultaneously**.  A dedicated test exhibits
a forged witness that the literal per-prime check *accepts* and the CRT
check *rejects* — the reason the shipped engine uses the CRT companion.

**E4 — chamber gap bucket.**  Residues `x ∈ (q−1−α/2, q−1]` have no
representation with `R_hi ≤ M−1`; the naive `R_hi mod M` wrap subtracts
`M·α = q−1` (not `q`) and corrupts the exact-integer witness identity
(found by a bench run).  The shipped `decompose_chamber` uses the natural
`R_hi = (x−r_0)/α ∈ [0, M]` — the gap bucket `R_hi = M` carries
`r_0 ∈ (−α/2, 0]`, reconstructs **exactly**, and is unique by the same
window argument (documented in `TwoCycleSoundness.lean`; the Lean
`ValidChamber` certifies the core range `[0, M−1]`).

## Security theorems (Lean 4, zero Mathlib, zero sorry — Gate 1)

| Module | Theorem | Content |
|---|---|---|
| ChamberUniqueness | `chamber_decomposition_unique` | a valid `(R_hi, r_0)` pair is uniquely determined by its integer value — no quotient/remainder malleability |
| ChamberUniqueness | `chamber_value_no_wrap` | every chamber value lies in `(−α/2, q)` — never wraps the modulus |
| TwoCycleSoundness | `zero_wrap_integer_lift` | `E ≡ 0 (mod q)` and `\|E\| < q/2` force `E = 0` over Z |
| TwoCycleSoundness | `two_cycle_soundness_1_to_2` | companion check + range checks ⟹ exact same-ring identity, under the coupling inequality |
| TwoCycleSoundness | `two_cycle_soundness_crt_locked` | **the shipped constants satisfy the coupling law** (Q = 4608273696973897729 > 2·(T_max + q₁ + K_max·q₁), ground-checked) — the CRT companion is certified end-to-end |
| CollisionFiberCapacity | `pure_pigeonhole` | dependency-free pigeonhole (strong induction on N+M) |
| CollisionFiberCapacity | `capacity_pigeonhole_collision` | `3^{ℓd} > q^{sd}` ⟹ two ternary keys share a public key; their difference is a kernel witness in `K_q(A,2)` |
| CollisionFiberCapacity | `fiber_cover_bound` | `M` fibers of size ≤ K cover ≤ M·K items (≥ 2^1169 preimages per key) |
| CollisionFiberCapacity | `kernel_shift_preserves_image` | `A·δ ≡ 0` ⟹ `A·(x+δ) ≡ A·x` — the obfuscator's colliding gate keys |
| SliceLowerBound | `joint_threshold_slice_compression` | slice family ≤ `(2^k+1)^m` (Lemma 3.1 of the depth-2 paper) |
| SliceLowerBound | `obfuscated_slice_lower_bound` | `m·(k+1) ≥ r` — the adversarial extraction floor |

## Live benchmarks (Gate 3 — `cargo bench --workspace`, this machine; log in
`verification-logs/cargo-bench.log`)

| Operation | Median |
|---|---|
| `ntt_256_fwd` (Cooley–Tukey, i64 + constant-time Barrett) | **2.55 µs** |
| `ntt_256_fwd+intt` q₁ / q₂ | 5.54 / 5.67 µs |
| `ntt_256_fwd+intt` CRT companion (i128) | 32.1 µs |
| `ntt_mul_256` (full negacyclic product) | 8.39 µs |
| `barrett_reduce_u64` | **8.5 ns** |
| `galois_sigma_k` (zero multiplications) | 141 ns |
| `high_bits_poly_256` (chambers, ring 1) | 150 ns |
| one rejection-sampling attempt (`R=A·y`, `z=y+c·x`, CT box check) | 1.29 ms |
| **full sign** (rejection included, median) | **3.65 s** |
| `verify_same_ring` | 3.29 ms |
| `export_witness` (exact-Z lifter) | 5.14 ms |
| `verify_in_crt_companion` (i128 NTT, sound path) | 4.40 ms |
| obfuscator `compile` (3-gate policy) | 5.96 ms |
| obfuscator `evaluate + verify` (depth-2, 3 gates) | **101 ms** |

Exact serialization sizes (live endpoint): response `z` **21 504 B**;
`R_hi` 1 024 B (ring 1) / 1 536 B (ring 2); `r₀` 1 536 B; quotient `k`
2 048 B; public key 2 048 B.  A full 2-cycle round trip over HTTP
(sign+verify in both rings incl. CRT companion) measured **15.9 s** wall
on one run (ring 1 drew a 7 376-try rejection streak; ring 2 signed in
355 tries — the variance is real and reported, not smoothed).

## API (Gate 2-tested, Gate 5 smoke-tested live)

```
GET  /health
     → {"status":"ok","ring_degree":256,"q1":2146959361,"q2":2146418689,
        "crt_companion":4608273696973897729, ...,"lean_theorems":[...]}

POST /v1/cycle/prove                  {"context":"...","ring":1,"max_tries":500000}
     → sign with the node's deterministic demo signer; returns the full
       self-contained transcript {a_seed, pk, r_hi, z} (no secret in it),
       sign_us, sign_tries, exact z_bytes — anything a verifier needs

POST /v1/cycle/verify                 {…the transcript from /prove…}
     → strict shape/range validation (400 on malformed: wrong ring, bad
       hex seed, wrong poly counts, pk/r_hi/z outside their ranges,
       ‖z‖∞ > B−w), then same-ring chamber check + CRT-companion check
       → {ok, same_ring_ok, crt_companion_ok, verify_us, …}

POST /v1/cycle/prove-and-verify        {"context": "..."}
     → full R_{q1} → R_{q2} → R_{q1} round trip: per-ring sign µs, tries,
       same-ring + CRT-companion verification, byte sizes, entropy margins

POST /v1/obf/compile                  {"gate_thresholds":[10,10,10],"top_threshold":2}
     → {"policy_id":"…","num_gates":3,"compile_ms":…}

POST /v1/obf/eval                     {"policy_id":"…","input":[256 ints]}
     → {"top_gate":true,"fired_count":2,"evaluate_us":…,"verify_us":…}
     (input validation: exactly 256 integers, else 400; unknown id → 404)

GET  /metrics                          → Prometheus text
GET  /                                 → interactive demo (embedded)
GET  /pkg/*                            → WASM package (gate 4 artifact)
```

## WASM (Gate 4)

`wasm-pack build --target web` produces `deploy/web-demo/pkg/`
(`ecyc_wasm.js` 9.5 KB, `ecyc_wasm_bg.wasm` 167 KB after `wasm-opt`,
TypeScript definitions included).  The demo page runs the **entire 2-cycle
round trip inside the browser** (real rejection sampling, ~seconds) and
the depth-2 obfuscator, with graceful fallback if the package is absent.

## Deployment (Gate 5)

Two paths, both tested from this tree:

**Native one-command go-live** (no Docker required):

```bash
deploy/go-live.sh            # preflight → release build → launch → health
                             # check → live API smoke test → clean shutdown
                             # (or: deploy/go-live.sh --keep to leave it up)
```

**Docker** (where a daemon exists):

```bash
docker build -f deploy/Dockerfile -t ecyc-sis:live .   # musl static binary
docker compose -f deploy/docker-compose.yml up          # one command, port 8080
```

The Dockerfile is a two-stage Debian-slim build (rust builder + musl
static node, non-root user, healthcheck).  **v2: a daemonless build is
also available** — `python3 deploy/daemonless-build.py` pulls the base
images from the registry, runs every Dockerfile step (apt musl-tools,
rustup target, musl cargo build) inside user-namespace chroots, packs a
docker-load image tar, and boot-smokes it (`deploy/daemonless-smoke.sh`);
see `build/daemonless/`.  **Honest note:** on a daemon machine,
`docker build` remains the canonical path; the daemonless builder
executes the same steps and produces a loadable image, but is not
Docker's own build engine.  The same
node code path was validated natively by `deploy/go-live.sh` — release
binary, `GET /health` HTTP 200 (JSON above), embedded demo at `/`,
`GET /pkg/*` serving the built WASM (200, `application/wasm`), `/metrics`
counters, the separate prove → verify endpoints, and the live 2-cycle
endpoint.  Run the docker commands where a daemon exists; the compose file
pins the same `ecyc-sis:live` tag built above.

## Verification pipeline — the five gates

| Gate | Command | Status (this machine) |
|---|---|---|
| 1 | `cd lean4 && lake build` | **PASS** — 0 errors, 0 warnings, 0 `sorry` |
| 2 | `cd rust && cargo test --workspace --release` | **PASS** — 24/24 (ring 7, cycle 6 incl. forgery demo, obf 4, node 7 incl. prove→verify round trip, tamper rejection, healthcheck probe) |
| 3 | `cd rust && cargo bench` | **PASS** — numbers above, written here |
| 4 | `wasm-pack build --target web --out-dir ../../../deploy/web-demo/pkg` | **PASS** — package built + optimized |
| 5 | `deploy/go-live.sh` (`docker build …` + `GET /health` = 200 where a daemon exists) | **PASS (native)** — preflight, release build, all routes live-smoked incl. prove→verify; Docker image build unexecuted in sandbox (no daemon), see note above |

## Honest limitations (v2 — each item now carries its resolution status)

* **Side-channel audit (v2: executed, the timing channel now a theorem).**
  Static scan: `scripts/ct-audit.py` + manual review — **zero** long-term-
  key-controlled branches on any production path (the six lexical hits are
  reviewed false positives). The rejection sampler's accept/exit — the one
  secret-adjacent control flow — is now *proved* key-independent:
  `lean4/ECycSIS/RejectionUniformity.lean` (kernel-decided anchor + full
  49-shift sweep) + `scripts/rejection-uniformity.py` (exact integers,
  49/49) — acceptance count 65489 for every |shift| ≤ 24, so the `tries`
  telemetry and signing-time distribution are key-independent by
  theorem. Dynamic audit (cargo test
  `side_channel_audit_rejection_uniformity_and_timing`): per-attempt
  out-of-box coefficients heavy-keys 7.96±3.07 vs light-keys 7.64±2.74
  (predicted 7.88; <1σ apart), per-attempt wall-clock identical.
  **Remaining:** the audit covers the shipped code paths, not future
  changes; no EM/power analysis (no hardware model); the obfuscator's
  packing loop is distribution-analyzed, not instrumented.
* **Depth-2 obfuscator (v2: the proof obligation is now precise).**
  Still an illustrative primitive — but Target B v2 pins down exactly
  what a proof needs: the compression floor is *tight* (compression
  alone caps at Ω(n^{3/2}/log^{5/2} n), Target B Cor. 7.3), and there
  exist pairwise non-proportional, full-richness profiles on which all
  gates live/die together (Target B Prop. 7.2′), instantiated here by
  the test `clumped_profile_exhibit_targetb_v2` (joint-fire rate 1.00
  vs the 0.50 independent baseline, compression floor still obeyed).
  The remaining proof obligation is an **anti-clumping hypothesis** on
  the weight profile; the machine-verified content remains the
  compression/extraction floor (`SliceLowerBound`).
* **Lattice hardness (v2: the independent estimator re-run is DONE —
  and it changes the per-ring forgery figures).**
  [`SECURITY_ESTIMATES.md` §7](SECURITY_ESTIMATES.md): the maintained
  lattice-estimator (upstream commit 67e4e7d, sage.all shim validated
  8/8 on its own doctests incl. two exact printed values) —
  attacker-favorable LGSA model: **per-ring rewind forgery β≈305 →
  2^88.5 classical / ≈2^81 quantum (BELOW the 128-bit target)**;
  direct forgery 2^102/2^93; **CRT companion 2^230.7/2^209**; key
  recovery and the collision-fiber shift infeasible in every model.
  The v1 δ^m-GSA self-contained figures (2^560/2^508) and the tool's
  own default GSA model (infeasible) bracket an enormous shape-model
  gap on this 21:1 column-to-row instance shape — all three readings
  are recorded. The Lean theorems still certify the *structure*, not
  SIS hardness.
* The per-prime companion mode is kept for the literal round-trip and is
  explicitly **consistency-only** (see E3); sound companion verification
  is `verify_in_crt_companion`.
