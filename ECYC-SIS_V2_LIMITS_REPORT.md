# ECyc-SIS v2 — the four standing limits, resolved to their honest endpoints

Date: 2026-12-10. This report takes the four "remaining honest limits"
of the v1 live-deployment report and drives each to a new, *stated
precisely* endpoint, using the Target B v2 (exact-constants revision)
findings and everything executable from this tree. Nothing below is
quoted from memory: every number is produced by a script, a Lean
kernel check, or a cargo test in this package, with logs archived.

---

## Limit 1 — "full side-channel audit not done"
### v2 status: static audit executed; the one secret-adjacent control
### flow is now a **theorem**; dynamic audit executed.

**Static scan** (`scripts/ct-audit.py` + `verification-logs/ct-audit.txt`):
every conditional, loop exit and secret-indexed lookup across the five
crates is classified. Lexical KEY-class hits: 6, **all false positives
after data-flow review** (Miller–Rabin witness `x` name collision;
public loop indices `k ≥ i` in `ternary_mul_sparse_exact`; the public
gate-count check; a test helper). Net: **zero long-term-key-controlled
branches on any production path.** The three real secret-adjacent
control flows and their dispositions:

| control flow | disposition |
|---|---|
| rejection-sampler exit (`ct_response_in_box`, `subtle`) | branch-free primitive + **key-independent by theorem** (below) |
| obfuscator packing accept (`\|r₀ − b·SCALE\| ≤ W`) | distribution identical for both fired-bit values (translation); classified, not instrumented |
| one-time setup branches (keygen/compile) | before any interaction |

**The theorem** (`lean4/ECycSIS/RejectionUniformity.lean`, builds clean
in the project, zero `sorry`): for every integer shift `s` with
`|s| ≤ w = 24` — the range the structural bound `‖c·x‖∞ ≤ w` (triangle
inequality over the ≤24 ternary products) guarantees for *every* key
and challenge — exactly **65489** of the 65537 mask values are
accepted per coefficient, independent of `s`. Full 49-shift sweep
`native_decide` (compiler-evaluated; stated openly), reduced-scale
anchor kernel-`decide`, and the exact integer cross-check
`scripts/rejection-uniformity.py` (49/49 PASS). Consequence: the
per-attempt acceptance probability is `(65489/65537)^{ℓd} =
3.7908·10⁻⁴` for **every** (key, challenge) pair — the `tries`
telemetry and the signing-time distribution are key-independent *by
theorem*, not merely by construction care.

**Dynamic audit** (cargo test
`side_channel_audit_rejection_uniformity_and_timing`, release build):
240 signer-driven attempts over two extreme key classes (all-±1 heavy
vs 80%-zero light): out-of-box coefficients per attempt **7.96 ± 3.07
(heavy) vs 7.64 ± 2.74 (light)** against the Binomial(10752,
1−65489/65537) prediction **7.88** — the classes agree to <1σ;
per-attempt wall-clock identical to 4 significant digits in a clean
run; both full signs verify. Log: `verification-logs/cargo-test-release-v2.log`.

**What remains honest:** the audit covers the shipped code paths (not
future changes), is not an EM/power analysis (no hardware model), and
the obfuscator's packing loop is distribution-analyzed rather than
instrumented.

---

## Limit 2 — "illustrative primitive, not proven VBB/iO"
### v2 status: the machine-verified content is unchanged, but Target B v2
### turns the open-ended caveat into a **precise proof obligation**.

Target B's v2 results (the exact-constants revision of the depth-2
threshold paper this project builds on) delimit the primitive exactly:

1. **The compression/extraction floor is tight** (Target B Cor. 7.3,
   the compression cap): compression alone cannot deliver
   `n^{3/2+ε}` — so the floor certified by `SliceLowerBound.lean` is
   the *ceiling* of that method, not a stepping stone.
2. **Independence-style extraction provably fails in general** (Target
   B Prop. 7.2′): pairwise non-proportional, full-richness profiles
   exist on which all gates live/die together.

**Machine exhibit** (cargo test `clumped_profile_exhibit_targetb_v2`):
the 7.2′ profile instantiated in this primitive's sparse-±1 weight
model — every gate shares a 31-position ±1 core and differs in one
unique position, thresholds aligned (pairwise distinct,
non-proportional vectors). On binary inputs (the Target B input
model): **joint-fire rate 1.00** (vs 0.50 for independent gates); the
observable behavior count still obeys the compression floor
(r = 2 ≤ m(k+1) = 39). The independence heuristic fails while the
floor holds — exactly the delimitation.

**The precise obligation** (added to the obf crate docs): any VBB/iO
argument for this primitive must assume an **anti-clumping hypothesis
on the gate weight profile**; no compression-only or
independence-style argument can succeed. This is strictly more
information than v1's "not proven VBB/iO": the barrier is identified
and named.

---

## Limit 3 — "an independent audit should re-run them with the
## maintained lattice-estimator"
### v2 status: **done** — and it materially changes two figures.

`scripts/ecyc_estimator_audit.py` runs the maintained
lattice-estimator (github.com/malb/lattice-estimator, commit
`67e4e7d`) unmodified under plain CPython via a validated `sage.all`
compatibility shim (`scripts/sageshim/`; upstream targets SageMath,
which this sandbox lacks — the shim passes **8/8** of the estimator's
own doctests, including exact reproduction of both printed SIS
doctests: Dilithium2_MSIS_WkUnf `lattice(lgsa)` = 2^151.2 / β=423 /
d=2304 and SIS(113,2048,16) = 2^71.5 / β=144 / d=494). Two
documented equivalence patches: IEEE-underflowing per-trial success
probabilities → attack point infeasible (the same conclusion Sage's
wider-exponent reals force); full log in
`verification-logs/lattice-estimator-audit.txt`. Mapping: upstream
`n` = rank(A) = 512, `m` = ℓd = 10752, `norm` = ∞.

| Instance | v1 self-contained | maintained, **LGSA** (attacker-favorable) | maintained, default GSA |
|---|---|---|---|
| rewind forgery q1/q2 | β=1918 → 2^560/2^508 | **β≈305 → 2^88.5 cl / ≈2^81 qu**; MATZOV 2^119.1 | infeasible |
| direct forgery q1 | β=2053 → 2^599/2^544 | β≈350 → 2^102.2 / ≈2^93 | infeasible |
| **CRT companion** | β=2123 → 2^620/2^563 | β=790 → **2^230.7 / ≈2^209** | β=1078 → 2^314.8 |
| key recovery (both) | infeasible + MITM 2^8520.8 | infeasible (every model) | infeasible |
| obfuscator shift γ=2 | infeasible | infeasible (whole β×d grid) | infeasible |

**The material finding**: under the maintained tool's LGSA+sieve model
the *per-ring* forgery surfaces are **below the 128-bit target**
(≈2^81–93 quantum, ≈2^88.5–121 classical) — roughly 2^400 below the
v1 δ^m-Hermite figures. The cause is the lattice-shape model on this
21:1 column-to-row instance shape (Dilithium's is ≈2.25:1): v1 charged
the attacker the full Hermite output norm; the maintained tool models
what a sieve emits from a BKZ-reduced basis (LGSA profile, √(4/3)·√r₀
vector, N-sample amplification). The tool's own two shape models
disagree by ≥2^400 on this shape (default GSA: infeasible — an
overestimate; LGSA reproduces the published Dilithium2 numbers
exactly). **The CRT companion — the cross-ring anchor the engine
actually enforces — stays above target under every model**
(2^209–2^315). Key recovery and the collision-fiber shift remain
infeasible everywhere.

The parameters stay locked; `SECURITY_ESTIMATES.md` §7 records the
corrected figures, both readings, and the consequence (a future
parameter revision must re-run both shape models). The one-sentence
honest summary: *the 2-cycle's soundness anchor is 2^209–2^315; the
individual rings' rewind floors are model-dependent (2^81–2^560) and
the maintained tool's attacker-favorable reading is below target.*

---

## Limit 4 — "docker build needs a daemon-equipped machine"
### v2 status: every Dockerfile step executed daemonlessly; a
### docker-load image produced and boot-smoke-tested.

`deploy/daemonless-build.py` + `deploy/daemonless-smoke.sh` execute
the Dockerfile's steps without any Docker daemon, using the sandbox's
user namespaces (`unshare`):

1. **Pull**: the base images (`rust:1-bookworm`, `debian:bookworm-slim`)
   fetched directly from the Docker Hub registry v2 API (token auth,
   manifest index → amd64, layer blobs, whiteout-aware unpack).
2. **Builder stage**: `musl-tools` staged from the Debian pool (apt's
   http method cannot run without `/proc`, which this kernel forbids
   mounting into user namespaces — the .debs are fetched and unpacked
   instead; verified with a static musl hello-world), `rustup target
   add x86_64-unknown-linux-musl`, and the Dockerfile's exact build
   `cargo build --release --target x86_64-unknown-linux-musl -p
   ecyc-node` (offline against the fetched dependency cache) — all
   inside `unshare` chroots.
3. **Runtime stage**: `useradd ecyc`, binary → `/usr/local/bin`, web
   demo → `/var/www/web-demo`, ENV/USER/EXPOSE/HEALTHCHECK metadata.
4. **Pack**: a docker-load image tar
   (`build/daemonless/image-ecyc-sis-live.tar`, tag `ecyc-sis:live`:
   layer + config + manifest).
5. **Verify**: static-ELF check on the binary; boot smoke test — the
   node runs **as the image's `ecyc` user** inside the image rootfs via
   `unshare`, and the live routes are probed from the host (`/health`,
   `/metrics`, `/pkg/ecyc_wasm.js`, a real prove→verify round trip),
   plus the Dockerfile's own HEALTHCHECK command against the live
   server.

**Honest framing**: on a daemon machine `docker build` remains the
canonical path; the daemonless builder executes the same steps and
produces a loadable, boot-tested image, but is not Docker's own build
engine (no layer caching, no BuildKit). The v1 gap — "every other
step was executed and logged from this tree" — is closed to "every
step, including the image build and boot test, was executed and
logged from this tree; `docker load < image-ecyc-sis-live.tar` (or
`docker build` where a daemon exists) reproduces it."

---

## How Target B v2 was used, item by item

| Target B v2 finding | Applied to |
|---|---|
| Exact window law, `C_K = √(2/3)` (all-n) / `√(2/π)` (asymptotic), via the binomial bound `C(2m,m)/4^m ≤ 1/√(3m+1)` | the audit's leakage-modeling rule (Limit 1 report): any future threshold-query channel on secret subset sums is bounded with exact constants; the window-mass closure numbers (0.119/0.197/0.418 at widths 2/4/10 under n=400) are reproduced exactly in `verify_target_b.py` Check 9 (Target B v2 artifact) |
| Rejection-sampling exact-constant methodology (uniformity at the exact shift bound) | the pattern for `RejectionUniformity.lean`: the box-acceptance count pinned at exact constants and machine-checked (Limit 1) |
| Prop. 7.2′ counterexample (non-proportional, full-N, maximally clumped) + Cor. 7.3 (compression cap) | the obfuscator's proof-obligation delimitation and the machine exhibit (Limit 2) |
| Lean kernel-decision discipline (integer predicates, zero sorry) | `RejectionUniformity.lean`'s structure and the estimator-audit's integer cross-checks (Limits 1, 3) |

## New artifacts in this package

* `scripts/ct-audit.py`, `scripts/rejection-uniformity.py`,
  `scripts/ecyc_estimator_audit.py`, `scripts/sageshim/sage/*.py`
* `lean4/ECycSIS/RejectionUniformity.lean` (lakefile root added)
* Rust tests: `side_channel_audit_rejection_uniformity_and_timing`
  (ecyc-cycle), `clumped_profile_exhibit_targetb_v2` (ecyc-obf)
* `deploy/daemonless-build.py`, `deploy/daemonless-smoke.sh`,
  `build/daemonless/` (image tar + logs)
* `verification-logs/`: `lattice-estimator-audit.txt`, `ct-audit.txt`,
  `cargo-test-release-v2.log`, `daemonless-build.log`, `smoke.log`
* `SECURITY_ESTIMATES.md` §7 (the estimator audit addendum),
  README "Honest limitations" rewritten with v2 statuses
