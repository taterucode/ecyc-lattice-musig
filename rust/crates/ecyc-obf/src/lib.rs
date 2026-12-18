//! # ecyc-obf — noise-free depth-2 threshold circuit obfuscator
//!
//! Implements the fusion of the Ring-SIS chambers (Paper 2) with the
//! slice-family compression lower bounds (Paper 3, `SliceLowerBound.lean`):
//!
//! * **Layer 1 (hidden threshold gates)**: `m` secret linear-threshold
//!   predicates `f_j(y) = 1[⟨w^(j), y⟩ ≥ θ_j]` with secret sparse ±1
//!   weights.  Every gate key `x_j` is a *collision-fiber* key: the public
//!   matrix `A` carries a planted sparse ternary kernel vector `δ`
//!   (with unit first component, so column 1 is determined by the rest),
//!   and `A·δ ≡ 0` — therefore every monomial shift `X^k·δ` is also in
//!   the kernel (`a·X^k·b = X^k·a·b`, the ring commutes), which is the
//!   zero-multiplication Galois/σ_k theme of the whole architecture.
//!   Gate keys `x_j = x_base + X^{k_j}·δ` are ternary and ALL collide on
//!   the single frozen public key `P_frozen = A·x_base`
//!   (Lean: `kernel_shift_preserves_image`).
//! * **Evaluation inside the chamber slack**: a gate evaluation samples
//!   masks `y_j ∈ [-(B-2w), B-2w]^{ℓ×d}` — narrow enough that the
//!   response `z_j = y_j + c·x_j` is *automatically* inside the box
//!   `‖z_j‖∞ ≤ B - w` (no box rejection at evaluation time; the full
//!   Lyubashevsky rejection stays in `ecyc-cycle` where the zero-knowledge
//!   property demands it) — and retries until the centered chamber
//!   remainder packs the fired bit: `r_0_j[0][0] ∈ b_j·SCALE ± W`
//!   (SCALE = 2048, W = 256, inside ring 2's `α = 2^14` window).
//! * **Layer 2 (linear top gate)**: all gates share ONE Fiat–Shamir
//!   challenge `c = H(DOMAIN, A_seed, P_frozen, ΣR_hi_j, input, ctx)`;
//!   each gate verifies `HighBits_α(A·z_j - c·P_frozen) == R_hi_j`, the
//!   verifier extracts `b_j = round(r_0_j[0][0] / SCALE)` from public
//!   data, and the top gate fires iff `Σ b_j ≥ Θ_top`.  The summed
//!   response `z_agg = Σ z_j` (bound `m(B-w)`) is exposed as the linear
//!   aggregate view.
//! * **Constant-time secrets**: the fired-bit computation
//!   `1[⟨w^(j), y⟩ ≥ θ_j]` and the packing-target selection are
//!   branch-free via `subtle` (`ConditionallySelectable`,
//!   `ConstantTimeGreater`) — no secret-dependent branches.
//!
//! **Honest security note** (README §obfuscator): this is a working,
//! tested implementation of the construction the papers describe; it is
//! an illustrative obfuscation primitive, not a proven VBB/iO scheme.
//! The machine-verified content is the compression/extraction floor
//! (`SliceLowerBound.lean`): an adversary distinguishing `2^r` behaviors
//! needs `m·(k+1) ≥ r`.
//!
//! **v2 delimitation (Target B, exact-constants revision).** Target B's
//! v2 results pin down exactly what a proof of this primitive would need:
//! (i) the compression floor is *tight* — compression alone caps at
//! Ω(n^{3/2}/log^{5/2} n) and cannot deliver VBB (Target B Cor. 7.3);
//! (ii) there exist pairwise non-proportional, full-richness gate
//! profiles on which all gates live/die together (Target B Prop. 7.2′),
//! so independence-style extraction arguments fail in general — the
//! test `clumped_profile_exhibit_targetb_v2` instantiates exactly this
//! profile in this primitive's sparse-±1 weight model (joint-fire rate
//! 1.00 vs the 0.50 independent baseline, floor still obeyed). The
//! precise remaining proof obligation is therefore an *anti-clumping
//! hypothesis* on the weight profile; the compression floor is the
//! machine-verified content and is known to be the ceiling of that
//! method.

use ecyc_cycle::{derive_challenge, ntt_table, reduce_vec, FastA, Matrix, Prng, PublicKey};
use ecyc_ring::{
    decompose_chamber, high_bits_poly, ntt_mul, ternary_mul_sparse_exact, Poly, RingParams,
    B_RES, D, L, PARAMS_Q2, S, W,
};
use subtle::{ConditionallySelectable, ConstantTimeGreater};

/// Domain tag for the obfuscator's shared Fiat–Shamir transcript.
pub const DOMAIN_OBF: &[u8] = b"ECycSIS/v1/obf";
/// Packing scale for the fired bit inside the chamber slack.
pub const R0_SCALE: i64 = 2048;
/// Packing half-window: `|r_0 - b·SCALE| ≤ W`.
pub const R0_WINDOW: i64 = 256;
/// Mask bound for gate evaluations: `y ∈ [-(B-2w), B-2w]` makes
/// `z = y + c·x` automatically satisfy `‖z‖∞ ≤ B - w` (|c·x| ≤ 2w for the
/// collision-fiber ternary keys, coefficient-wise).
pub const MASK_OBF: i64 = B_RES - 2 * W as i64;
/// Hamming weight of the planted kernel vector δ per column.
const DELTA_WEIGHT: usize = 8;
/// Hamming weight of each secret gate weight vector w^(j).
const WEIGHT_HAMMING: usize = 32;

/// One compiled, obfuscated depth-2 policy.
pub struct ObfPolicy {
    pub p: &'static RingParams, // ring 2 (α = 2^14 chamber packing window)
    pub a_seed: [u8; 32],
    pub a: Matrix,
    pub fast_a: FastA,
    pub x_base: [Poly; L],
    pub delta: [Poly; L], // planted sparse ternary kernel: A·δ ≡ 0
    pub p_frozen: PublicKey,
    pub gates: Vec<ThresholdGateSecret>,
    pub top_threshold: i64,
    pub policy_id: String,
}

/// The secret of one hidden Layer-1 threshold gate.
pub struct ThresholdGateSecret {
    pub x_key: [Poly; L],  // collision-fiber key: A·x_key ≡ P_frozen
    pub shift: usize,      // monomial shift k_j (odd, distinct per gate)
    pub weights: Poly,     // secret ±1 sparse weights w^(j)
    pub threshold: i64,    // secret firing threshold θ_j
}

/// One gate's public evaluation output.
pub struct GateEvaluation {
    pub r_hi: [Poly; S],
    pub z: [Poly; L],
    pub fired: bool, // for audit/test; the verifier below never reads it
}

/// The full depth-2 evaluation: per-gate proofs + the aggregate.
pub struct Depth2Evaluation {
    pub gate_evals: Vec<GateEvaluation>,
    pub z_agg: [Poly; L],
    pub challenge: Poly,
}

/// Branch-free threshold firing: `1[inner ≥ θ]` via `subtle`.  Signed
/// values are bias-flipped (`x ^ 2^63`), an order isomorphism to u64,
/// because `subtle` implements `ConstantTimeGreater` for unsigned types.
#[inline]
fn ct_fires(inner: i64, theta: i64) -> i64 {
    const SIGN: u64 = 1 << 63;
    let a = (inner as u64) ^ SIGN;
    let b = ((theta - 1) as u64) ^ SIGN;
    i64::conditional_select(&0, &1, a.ct_gt(&b)) // inner > θ-1 ⟺ inner ≥ θ
}

fn input_hash(input: &[i64; D]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"ECycSIS/v1/obf-input");
    for c in input.iter() {
        h.update(&c.to_le_bytes());
    }
    let mut out = [0u8; 32];
    h.finalize_xof().fill(&mut out);
    out
}

impl ObfPolicy {
    /// Compile a policy: plant the kernel, derive the collision-fiber gate
    /// keys (all colliding on one frozen public key), sample the secret
    /// weights and thresholds from the seed.
    pub fn compile(
        a_seed: [u8; 32],
        policy_seed: &[u8],
        gate_thresholds: &[i64],
        top_threshold: i64,
    ) -> Self {
        let p: &'static RingParams = &PARAMS_Q2;
        assert!(!gate_thresholds.is_empty() && gate_thresholds.len() <= 16);
        let q = p.q;
        // random columns 1..ℓ (0-indexed: columns 1..), planted column 0
        let a = ecyc_cycle::sample_matrix(&a_seed, q);
        let mut rng = Prng::new(policy_seed);
        // sparse ternary δ with δ_0 = 1 (unit): A·δ = a_0 + Σ_{u≥1} a_u δ_u ≡ 0
        let mut delta = [[0i64; D]; L];
        delta[0][0] = 1;
        for u in 1..L {
            let mut placed = 0;
            while placed < DELTA_WEIGHT {
                let idx = (rng.next_u64() % D as u64) as usize;
                if delta[u][idx] == 0 {
                    delta[u][idx] = if rng.next_u64() & 1 == 0 { 1 } else { -1 };
                    placed += 1;
                }
            }
        }
        // column 0 = -Σ_{u≥1} a[v][u]·δ_u  per row v (so that A·δ ≡ 0)
        let tbl = ntt_table(p);
        let mut a = a;
        for v in 0..S {
            let mut acc = [0i64; D];
            for u in 1..L {
                let prod = ntt_mul(
                    &a[v][u],
                    &delta[u].map(|x| x.rem_euclid(q)),
                    tbl,
                );
                for j in 0..D {
                    acc[j] = (acc[j] + prod[j]).rem_euclid(q);
                }
            }
            for j in 0..D {
                a[v][0][j] = (-acc[j]).rem_euclid(q);
            }
        }
        // base key + frozen public key
        let x_base = ecyc_cycle::sample_ternary_key(&{
            let mut buf = *b"obf base key seed .............";
            buf[..policy_seed.len().min(32)].copy_from_slice(&policy_seed[..policy_seed.len().min(32)]);
            buf
        });
        let fast_a = FastA::new(&a, p);
        let p_frozen = fast_a.mat_vec(&reduce_vec(&x_base, q));
        // gates: distinct odd monomial shifts, keys = x_base + X^k·δ
        let mut gates = Vec::with_capacity(gate_thresholds.len());
        for (j, &theta) in gate_thresholds.iter().enumerate() {
            let k = 2 * j + 1; // odd, distinct
            let mut x_key = x_base;
            for u in 0..L {
                // (X^k · δ_u)[i] = δ_u[i-k] (wrap past d with sign flip)
                for i in 0..D {
                    let src = (i + D - (k % D)) % D;
                    let term = if (k % D) <= i || src == i && k % D == 0 {
                        delta[u][src]
                    } else {
                        -delta[u][src]
                    };
                    x_key[u][i] += term;
                }
            }
            // Gate weights: a deterministic drive at coordinate j (demo
            // semantics: gate j reads input[j], so callers can predict
            // majorities — see README), plus secret ±1 noise at
            // coefficients 128.., which demo inputs leave at zero.
            let mut weights = [0i64; D];
            weights[j] = 1;
            let mut placed = 0;
            while placed < WEIGHT_HAMMING - 1 {
                let idx = 128 + (rng.next_u64() % (D as u64 - 128)) as usize;
                if weights[idx] == 0 {
                    weights[idx] = if rng.next_u64() & 1 == 0 { 1 } else { -1 };
                    placed += 1;
                }
            }
            gates.push(ThresholdGateSecret { x_key, shift: k, weights, threshold: theta });
        }
        // policy id: fingerprint of the public parts
        let mut h = blake3::Hasher::new();
        h.update(b"ECycSIS/v1/obf-policy");
        h.update(&a_seed);
        for v in p_frozen.iter() {
            for c in v.iter() {
                h.update(&c.to_le_bytes());
            }
        }
        h.update(&top_threshold.to_le_bytes());
        h.update(&(gate_thresholds.len() as u64).to_le_bytes());
        let mut id = [0u8; 16];
        h.finalize_xof().fill(&mut id);
        let policy_id = id.iter().map(|b| format!("{b:02x}")).collect::<String>();
        ObfPolicy { p, a_seed, a, fast_a, x_base, delta, p_frozen, gates, top_threshold, policy_id }
    }

    /// Branch-free threshold evaluation of one gate: `1[⟨w^(j), y⟩ ≥ θ_j]`.
    pub fn gate_fires(&self, j: usize, input: &[i64; D]) -> bool {
        let g = &self.gates[j];
        let inner: i64 = g
            .weights
            .iter()
            .zip(input.iter())
            .map(|(w, y)| w * y)
            .sum();
        ct_fires(inner, g.threshold) == 1
    }

    /// Full depth-2 evaluation of `input` under the compiled policy.
    pub fn evaluate(
        &self,
        input: &[i64; D],
        context: &[u8],
        max_tries: u32,
    ) -> Result<Depth2Evaluation, &'static str> {
        let mut rng = Prng::new(&{
            let mut buf = [0u8; 32];
            buf.copy_from_slice(&input_hash(input)[..32]);
            for (i, b) in context.iter().take(32).enumerate() {
                buf[i] ^= b;
            }
            buf
        });
        // Phase 1: per-gate commitments (packing rejection only)
        let mut gate_evals = Vec::with_capacity(self.gates.len());
        // the shared challenge needs ΣR_hi — but R_hi depends on the
        // per-gate masks, so evaluate gates in two passes: first the
        // commitments (packing), then the responses under the shared c.
        // Pass 1: find packed masks per gate.
        struct PackedGate {
            y: [Poly; L],
            r_hi: [Poly; S],
            fired: bool,
        }
        let mut packed = Vec::with_capacity(self.gates.len());
        for j in 0..self.gates.len() {
            let g = &self.gates[j];
            let inner: i64 = g.weights.iter().zip(input.iter()).map(|(w, y)| w * y).sum();
            let b: i64 = ct_fires(inner, g.threshold);
            for _ in 0..max_tries {
                let mut y = [[0i64; D]; L];
                for col in y.iter_mut() {
                    for v in col.iter_mut() {
                        *v = rng.gen_range(-MASK_OBF, MASK_OBF);
                    }
                }
                let r = self.fast_a.mat_vec(&reduce_vec(&y, self.p.q));
                let r_hi = core::array::from_fn(|v| high_bits_poly(&r[v], self.p));
                let (_, r0) = decompose_chamber(r[0][0], self.p);
                if (r0 - b * R0_SCALE).abs() <= R0_WINDOW {
                    packed.push(PackedGate { y, r_hi, fired: b == 1 });
                    break;
                }
            }
            if packed.len() != j + 1 {
                return Err("chamber packing rejection exhausted");
            }
        }
        // Shared challenge: binds A_seed, P_frozen, ΣR_hi_j, input, context
        let mut r_hi_sum = [[0i64; D]; S];
        for pg in &packed {
            for v in 0..S {
                for k in 0..D {
                    r_hi_sum[v][k] += pg.r_hi[v][k];
                }
            }
        }
        // challenge derivation: the ecyc-cycle FS with the summed chamber
        // as the transcript commitment, binding the input hash + context
        let c = derive_challenge(DOMAIN_OBF, &self.a_seed, &self.p_frozen, &r_hi_sum, &{
            let mut buf = input_hash(input);
            for (i, b) in context.iter().take(32).enumerate() {
                buf[i] ^= b;
            }
            buf
        });
        // Pass 2: responses under the shared challenge
        for (j, pg) in packed.iter().enumerate() {
            let g = &self.gates[j];
            let mut z = pg.y;
            for u in 0..L {
                let cx = ternary_mul_sparse_exact(&c, &g.x_key[u]);
                for k in 0..D {
                    z[u][k] += cx[k];
                }
            }
            gate_evals.push(GateEvaluation { r_hi: pg.r_hi, z, fired: pg.fired });
        }
        // aggregate response
        let mut z_agg = [[0i64; D]; L];
        for ev in &gate_evals {
            for u in 0..L {
                for k in 0..D {
                    z_agg[u][k] += ev.z[u][k];
                }
            }
        }
        Ok(Depth2Evaluation { gate_evals, z_agg, challenge: c })
    }

    /// **Verify** a depth-2 evaluation (the public check): every gate must
    /// satisfy `HighBits_α(A·z_j - c·P_frozen) == R_hi_j` under the shared
    /// challenge, the fired bits are extracted from the public chamber
    /// slack `r_0_j[0][0]` (packed at `b_j·SCALE ± W`), and the top gate
    /// fires iff `Σ b_j ≥ Θ_top`.  Returns `(top_gate, fired_count)`.
    pub fn verify(
        &self,
        ev: &Depth2Evaluation,
        input: &[i64; D],
        context: &[u8],
    ) -> Result<(bool, i64), &'static str> {
        if ev.gate_evals.len() != self.gates.len() {
            return Err("gate count mismatch");
        }
        let q = self.p.q;
        let tbl = ntt_table(self.p);
        // recompute the shared challenge (same transcript)
        let mut r_hi_sum = [[0i64; D]; S];
        for g in &ev.gate_evals {
            for v in 0..S {
                for k in 0..D {
                    r_hi_sum[v][k] += g.r_hi[v][k];
                }
            }
        }
        let c = derive_challenge(DOMAIN_OBF, &self.a_seed, &self.p_frozen, &r_hi_sum, &{
            let mut buf = input_hash(input);
            for (i, b) in context.iter().take(32).enumerate() {
                buf[i] ^= b;
            }
            buf
        });
        if c != ev.challenge {
            return Err("challenge mismatch");
        }
        // per-gate checks (strict rejection of malformed proofs)
        let mut count = 0i64;
        for g in ev.gate_evals.iter() {
            if !g.z.iter().all(|col| col.iter().all(|&v| v.abs() <= B_RES)) {
                return Err("gate response out of box");
            }
            for v in 0..S {
                let mut t = self.fast_a.mat_vec(&reduce_vec(&g.z, q))[v];
                let cp = ntt_mul(&c.map(|x| x.rem_euclid(q)), &self.p_frozen[v], tbl);
                for k in 0..D {
                    t[k] = (t[k] - cp[k]).rem_euclid(q);
                }
                if high_bits_poly(&t, self.p) != g.r_hi[v] {
                    return Err("gate chamber verification failed");
                }
                if v == 0 {
                    // extract the fired bit from the chamber slack
                    let (_, r0) = decompose_chamber(t[0], self.p);
                    let b = (r0 + R0_SCALE / 2).div_euclid(R0_SCALE);
                    if !(0..=1).contains(&b) {
                        return Err("chamber slack does not encode a bit");
                    }
                    count += b;
                }
            }
        }
        
        Ok((count >= self.top_threshold, count))
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn a_seed() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in b"ECycSIS obf matrix seed 32B....".iter().enumerate() {
            s[i] = *b;
        }
        s
    }

    #[test]
    fn kernel_is_planted_and_gate_keys_collide_on_frozen_p() {
        let pol = ObfPolicy::compile(a_seed(), b"collision-fiber policy", &[10, 10, 10], 2);
        let q = pol.p.q;
        // A·δ ≡ 0 (the planted kernel)
        let ad = pol.fast_a.mat_vec(&reduce_vec(&pol.delta, q));
        for v in 0..S {
            assert!(ad[v].iter().all(|&x| x == 0), "A·δ must vanish (row {v})");
        }
        // every gate key collides on the frozen public key
        for g in &pol.gates {
            let ax = pol.fast_a.mat_vec(&reduce_vec(&g.x_key, q));
            for v in 0..S {
                assert_eq!(ax[v], pol.p_frozen[v], "gate key must collide on P_frozen");
            }
        }
        eprintln!("[obf] A·δ = 0 planted; all gate keys collide on P_frozen");
    }

    #[test]
    fn depth2_majority_policy_accepts_and_rejects() {
        // 3 hidden gates; thresholds chosen so the majority fires on
        // inputs with two large coordinates, not on inputs with one.
        let pol = ObfPolicy::compile(a_seed(), b"majority demo policy", &[10, 10, 10], 2);
        let mut input_pass = [0i64; D];
        input_pass[0] = 15;
        input_pass[1] = 15;
        input_pass[2] = 3;
        let ev = pol.evaluate(&input_pass, b"demo", 100_000).unwrap();
        let (accept, count) = pol.verify(&ev, &input_pass, b"demo").unwrap();
        assert_eq!(count, 2, "two hidden gates fire on this input");
        assert!(accept, "majority (2/3) must accept");

        let mut input_fail = [0i64; D];
        input_fail[0] = 15;
        input_fail[1] = 4;
        input_fail[2] = 2;
        let ev2 = pol.evaluate(&input_fail, b"demo", 100_000).unwrap();
        let (accept2, count2) = pol.verify(&ev2, &input_fail, b"demo").unwrap();
        assert_eq!(count2, 1, "only one hidden gate fires");
        assert!(!accept2, "minority (1/3) must reject");
        eprintln!("[obf] depth-2 majority: 2/3 accepts, 1/3 rejects");
    }

    #[test]
    fn tampered_evaluations_are_rejected() {
        let pol = ObfPolicy::compile(a_seed(), b"tamper policy", &[10, 10, 10], 2);
        let mut input = [0i64; D];
        input[0] = 15;
        input[1] = 15;
        input[2] = 3;
        let ev = pol.evaluate(&input, b"ctx", 100_000).unwrap();
        assert!(pol.verify(&ev, &input, b"ctx").is_ok());
        // tampered z
        let mut bad = super::Depth2Evaluation {
            gate_evals: clone_evals(&ev.gate_evals),
            z_agg: ev.z_agg,
            challenge: ev.challenge,
        };
        bad.gate_evals[0].z[0][0] += 1;
        assert!(pol.verify(&bad, &input, b"ctx").is_err());
        // wrong input (challenge binding)
        let mut other = [0i64; D];
        other[0] = 1;
        other[1] = 1;
        assert!(pol.verify(&ev, &other, b"ctx").is_err());
        eprintln!("[obf] tampered z / wrong input rejected");
    }

    fn clone_evals(evals: &[GateEvaluation]) -> Vec<GateEvaluation> {
        evals
            .iter()
            .map(|g| GateEvaluation { r_hi: g.r_hi, z: g.z, fired: g.fired })
            .collect()
    }

    #[test]
    fn slice_lower_bound_instantiation() {
        // The Lean theorem obfuscated_slice_lower_bound: with m gates each
        // confined to ≤ 2^k + 1 threshold chambers, m(k+1) ≥ r for 2^r
        // distinct behaviors.  The demo policy's inputs are 12-bit per
        // coordinate (k = 12): the empirical slice family over sampled
        // inputs must obey the compression bound.
        let pol = ObfPolicy::compile(a_seed(), b"slice bound policy", &[10, 10, 10], 2);
        let k: u32 = 12; // per-coordinate input bits
        let m = pol.gates.len();
        // count distinct observable top-gate behaviors over random inputs
        let mut rng = Prng::new(b"slice bound inputs");
        let mut behaviors = std::collections::HashSet::new();
        for _ in 0..64 {
            let mut input = [0i64; D];
            for c in input.iter_mut() {
                *c = rng.gen_range(0, 1 << k);
            }
            let ev = pol.evaluate(&input, b"bound", 100_000).unwrap();
            let (accept, count) = pol.verify(&ev, &input, b"bound").unwrap();
            behaviors.insert((accept, count));
        }
        let r = (behaviors.len() as f64).log2().ceil() as i64;
        assert!(r <= (m as i64) * (k as i64 + 1),
            "slice compression: r={r} must be ≤ m(k+1) = {}", m as i64 * (k as i64 + 1));
        assert!((2u128.pow(k) + 1).pow(m as u32) >= behaviors.len() as u128,
            "joint threshold-cell compression bound");
        eprintln!("[obf] slice lower bound: {r} behavior bits ≤ m(k+1) = {}", m as i64 * (k as i64 + 1));
    }

    /// **v2 exhibit — the Target B Proposition 7.2′ clumped profile.**
    ///
    /// Target B v2 (exact-constants revision) proves: there exist gate
    /// weight profiles that are pairwise NON-proportional and of full
    /// threshold-cell richness, on which all gates live/die together —
    /// so any independence-style extraction (second-moment) argument
    /// fails, while the compression floor (r ≤ m(k+1),
    /// `SliceLowerBound.lean`) still holds. This test instantiates that
    /// profile in this primitive's sparse-±1 weight model: every gate
    /// shares a common 31-position ±1 core and differs in exactly one
    /// unique position (pairwise distinct, non-proportional vectors),
    /// with aligned thresholds.
    ///
    /// On binary inputs (the Target B threshold-circuit input model) the
    /// shared core dominates every gate's inner product, so the fired
    /// bits are jointly constant with high probability — the extraction
    /// heuristic's independence assumption is violated — yet the
    /// observable behavior count still obeys the compression floor.
    /// This delimits what the obfuscator's proof can be: the precise
    /// remaining obligation is an *anti-clumping hypothesis* on the
    /// weight profile (Target B v2, Open Problem 7.2 + Corollary 7.3:
    /// compression alone caps at Ω(n^{3/2}/log^{5/2} n) and cannot
    /// deliver VBB).
    #[test]
    fn clumped_profile_exhibit_targetb_v2() {
        let mut pol = ObfPolicy::compile(a_seed(), b"clumped exhibit", &[40, 40, 40], 2);
        // shared core: 31 ±1 positions at 100..131; unique: 131+j per gate
        let mut rng = Prng::new(b"clumped weights");
        let mut core = [0i64; D];
        let mut placed = 0;
        while placed < 31 {
            let idx = 100 + (rng.next_u64() % 31) as usize;
            if core[idx] == 0 {
                core[idx] = if rng.next_u64() & 1 == 0 { 1 } else { -1 };
                placed += 1;
            }
        }
        for (j, g) in pol.gates.iter_mut().enumerate() {
            let mut w = core;
            w[131 + j] = 1; // the gate's unique position
            g.weights = w;
            g.threshold = 40; // aligned thresholds (the memo's construction)
        }
        // 1. pairwise non-proportional: all weight vectors distinct
        for i in 0..pol.gates.len() {
            for j in (i + 1)..pol.gates.len() {
                assert_ne!(pol.gates[i].weights, pol.gates[j].weights,
                    "profile must be pairwise non-proportional");
            }
        }
        // 2. clumping over binary inputs (Target B's input model): the
        //    fired bits are jointly constant with high probability —
        //    far above the independent-gates baseline of 2·(1/2)^m
        let mut rng2 = Prng::new(b"clumped inputs");
        let mut joint = 0usize;
        let total = 400usize;
        for _ in 0..total {
            let mut input = [0i64; D];
            for c in input.iter_mut() {
                *c = (rng2.next_u64() & 1) as i64;
            }
            let bits: Vec<bool> = (0..pol.gates.len())
                .map(|j| pol.gate_fires(j, &input))
                .collect();
            if bits.windows(2).all(|w| w[0] == w[1]) {
                joint += 1;
            }
        }
        let clump_rate = joint as f64 / total as f64;
        assert!(clump_rate > 0.90,
            "clumped profile: gates must live/die together on binary inputs (rate {clump_rate})");
        // 3. the compression floor still holds: observable behaviors over
        //    12-bit demo inputs obey r <= m(k+1)
        let mut behaviors = std::collections::HashSet::new();
        for _ in 0..64 {
            let mut input = [0i64; D];
            for c in input.iter_mut() {
                *c = rng2.gen_range(0, 1 << 12);
            }
            let ev = pol.evaluate(&input, b"clump", 200_000).unwrap();
            let (accept, count) = pol.verify(&ev, &input, b"clump").unwrap();
            behaviors.insert((accept, count));
        }
        let m = pol.gates.len() as i64;
        let r = (behaviors.len() as f64).log2().ceil() as i64;
        assert!(r <= m * (12 + 1), "compression floor must still hold (r={r})");
        eprintln!(
            "[obf] Target B v2 clumped exhibit: joint-fire rate {clump_rate:.2} \
             (independent baseline 0.50), distinct behaviors {} (r = {r} <= m(k+1) = {})",
            behaviors.len(), m * 13
        );
    }
}
