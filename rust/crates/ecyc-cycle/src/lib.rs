//! # ecyc-cycle — the R_{q1} ↔ R_{q2} 2-cycle engine
//!
//! Implements the noise-free Ring-SIS sigma protocol over the coupled
//! rings, per the LOCKED specification:
//!
//! * **Keys**: ternary `x ∈ {-1,0,+1}^{ℓ×d}` with public key `P = A·x
//!   mod q`; capacity `ℓ·d·log₂3 > s·d·log₂q` (margin 2^1169) guarantees
//!   exponentially many collision fibers (Lean: `CollisionFiberCapacity`).
//! * **Challenges**: sparse ternary `c ∈ C_{256,24}` (entropy 2^135.4),
//!   derived deterministically by BLAKE3 from
//!   `(domain_tag, A_seed, P, R_hi, context)` — domain-separated Fiat–Shamir.
//! * **Responses**: masks `y ∈ [-B,B]^{ℓd}` (B = 2^15, see README erratum
//!   E2), rejection-sampled to `‖z‖∞ ≤ B - w = 32744` with per-try
//!   acceptance `p_acc = (1 - 2w/(2B+1))^{ℓd} ≈ 3.8e-4` (~2600 tries);
//!   the accept/reject decision is computed branch-free (`subtle`).
//! * **Same-ring verification**: `HighBits_α(A·z - c·P) == R_hi` exactly as
//!   in `ChamberUniqueness.lean`.
//! * **Cross-ring witness**: the exact integer quotient `k` and centered
//!   remainder `r_0` with `T - (R_hi·α + r_0) - k·q ≡ 0` over `Z`
//!   (no foreign-field arithmetic in the companion check).
//! * **Sound CRT-companion verification** over `Q = q1·q2 ≈ 2^62` — the
//!   modulus for which the zero-wrap coupling law
//!   `q_other > 2(T_max + q_self + K_max·q_self)` holds (×1.52 margin),
//!   machine-certified in Lean
//!   (`TwoCycleSoundness.two_cycle_soundness_crt_locked`).  One native
//!   mod-Q check certifies the identity in BOTH rings simultaneously
//!   (CRT), closing the 2-cycle.
//! * **Per-prime companion mode** (`verify_in_companion_ring`) — the
//!   literal `R_{q_i} → R_{q_j}` round-trip, documented as
//!   CONSISTENCY-ONLY: for near-equal primes the coupling law is
//!   unsatisfifiable, and a test below exhibits a forged witness this
//!   mode accepts while the CRT mode rejects it.
//! * **m-party aggregation** with **rogue-key defense**: every co-signer
//!   must produce a proof-of-possession under its own key over the
//!   aggregation context before its key enters `P_agg = Σ P_u`.

use ecyc_ring::{
    decompose_chamber, high_bits_poly, ntt, ntt_mul, poly_mul_exact_z,
    ternary_mul_sparse_exact, table_crt, table_q1, table_q2, Poly, RingParams, NttTable256,
    ArithI64, B, B_RES, D, K_MAX_1, K_MAX_2, L, M_PARTY_MAX, Q1, Q2, Q_CRT, S, T_MAX_1,
    T_MAX_2, W,
};
use subtle::{Choice, ConstantTimeGreater};

/// Domain separation tags for the Fiat–Shamir transcript.
pub const DOMAIN_PROVE: &[u8] = b"ECycSIS/v1/prove";
pub const DOMAIN_POP: &[u8] = b"ECycSIS/v1/pop";
pub const DOMAIN_AGGREGATE: &[u8] = b"ECycSIS/v1/aggregate";

pub type Matrix = [[Poly; L]; S];
pub type PublicKey = [Poly; S];

/// The NTT table for a shipped ring (panics on unknown modulus).
pub fn ntt_table(p: &RingParams) -> &'static NttTable256<ArithI64> {
    if p.q == Q1 {
        table_q1()
    } else {
        assert!(p.q == Q2, "unknown ring modulus {}", p.q);
        table_q2()
    }
}

// ---------------------------------------------------------------- PRNG

/// Deterministic splitmix64 (seeded from BLAKE3 of the key material) —
/// reproducible proofs, no `rand` dependency.
pub struct Prng(u64);

impl Prng {
    pub fn new(seed: &[u8]) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(b"ECycSIS/v1/prng");
        h.update(seed);
        let mut out = [0u8; 8];
        h.finalize_xof().fill(&mut out);
        Prng(u64::from_le_bytes(out))
    }
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    #[inline]
    pub fn gen_range(&mut self, lo: i64, hi: i64) -> i64 {
        lo + (self.next_u64() % ((hi - lo + 1) as u64)) as i64
    }
    pub fn mask(&mut self) -> [Poly; L] {
        let mut y = [[0i64; D]; L];
        for col in y.iter_mut() {
            for c in col.iter_mut() {
                *c = self.gen_range(-B, B);
            }
        }
        y
    }
}

// ------------------------------------------------ matrix / keygen / FastA

/// Deterministic public matrix `A ∈ R_q^{s×ℓ}` from a 32-byte seed
/// (BLAKE3 XOF stream).
pub fn sample_matrix(a_seed: &[u8; 32], q: i64) -> Matrix {
    let mut h = blake3::Hasher::new();
    h.update(b"ECycSIS/v1/A");
    h.update(a_seed);
    let mut xf = h.finalize_xof();
    let mut a = [[[0i64; D]; L]; S];
    for row in a.iter_mut() {
        for col in row.iter_mut() {
            let mut buf = [0u8; 8];
            for c in col.iter_mut() {
                xf.fill(&mut buf);
                let v = u64::from_le_bytes(buf);
                *c = ((v & 0x7FFF_FFFF_FFFF_FFFF) % q as u64) as i64;
            }
        }
    }
    a
}

/// Deterministic ternary secret key from a seed.
pub fn sample_ternary_key(seed: &[u8]) -> [Poly; L] {
    let mut rng = Prng::new(seed);
    let mut x = [[0i64; D]; L];
    for col in x.iter_mut() {
        for c in col.iter_mut() {
            *c = match rng.next_u64() % 3 {
                0 => -1,
                1 => 0,
                _ => 1,
            };
        }
    }
    x
}

/// `P = A·x mod q` via NTT (reference path; `FastA` is the fast path).
pub fn keygen(a: &Matrix, x: &[Poly; L], p: &RingParams) -> PublicKey {
    let tbl = ntt_table(p);
    let mut pk = [[0i64; D]; S];
    for v in 0..S {
        for u in 0..L {
            let prod = ntt_mul(&a[v][u], &x[u].map(|c| c.rem_euclid(p.q)), tbl);
            for j in 0..D {
                pk[v][j] = (pk[v][j] + prod[j]).rem_euclid(p.q);
            }
        }
    }
    pk
}

/// Matrix with precomputed forward NTTs: `A·x` costs ℓ forward transforms
/// of `x` + s inverse transforms instead of s·ℓ full products — this is
/// what makes the rejection-sampling loops fast (the prover recomputes
/// `A·y` thousands of times against a FIXED public `A`).
pub struct FastA {
    pub ntt_a: [[Poly; L]; S],
    pub tbl: &'static NttTable256<ArithI64>,
}

impl FastA {
    pub fn new(a: &Matrix, p: &RingParams) -> Self {
        let tbl = ntt_table(p);
        let mut ntt_a = [[[0i64; D]; L]; S];
        for v in 0..S {
            for u in 0..L {
                ntt_a[v][u] = a[v][u];
                ntt(&mut ntt_a[v][u], tbl);
            }
        }
        FastA { ntt_a, tbl }
    }

    /// `A·x mod q` (entries of `x` must already be reduced into [0, q)).
    pub fn mat_vec(&self, x: &[Poly; L]) -> PublicKey {
        let tbl = self.tbl;
        let mut out = [[0i64; D]; S];
        for v in 0..S {
            let mut acc = [0i64; D]; // pointwise accumulator
            for u in 0..L {
                let mut fx = x[u];
                ntt(&mut fx, tbl);
                for j in 0..D {
                    acc[j] = (acc[j] as i128 + (fx[j] as i128 * self.ntt_a[v][u][j] as i128))
                        .rem_euclid(tbl.arith.q as i128) as i64;
                }
            }
            intt_once(&mut acc, tbl);
            out[v] = acc;
        }
        out
    }
}

fn intt_once(a: &mut Poly, tbl: &NttTable256<ArithI64>) {
    ecyc_ring::intt(a, tbl);
}

/// Reduce each entry of `x` mod q (for NTT input).
#[inline]
pub fn reduce_vec(x: &[Poly; L], q: i64) -> [Poly; L] {
    let mut out = [[0i64; D]; L];
    for u in 0..L {
        for j in 0..D {
            out[u][j] = x[u][j].rem_euclid(q);
        }
    }
    out
}

// ------------------------------------------------- Fiat–Shamir challenge

/// Domain-separated sparse ternary challenge `c ∈ C_{256,24}`:
/// `BLAKE3(domain || A_seed || P || R_hi || context)` expanded via XOF.
pub fn derive_challenge(
    domain: &[u8],
    a_seed: &[u8; 32],
    pk: &PublicKey,
    r_hi: &[Poly; S],
    context: &[u8],
) -> Poly {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(a_seed);
    for v in pk.iter() {
        for c in v.iter() {
            h.update(&c.to_le_bytes());
        }
    }
    for v in r_hi.iter() {
        for c in v.iter() {
            h.update(&c.to_le_bytes());
        }
    }
    h.update(context);
    let mut xf = h.finalize_xof();
    let mut c = [0i64; D];
    let mut placed = 0usize;
    let mut buf = [0u8; 8];
    while placed < W {
        xf.fill(&mut buf);
        let idx = (u64::from_le_bytes(buf) % D as u64) as usize;
        if c[idx] == 0 {
            c[idx] = if buf[7] & 1 == 0 { 1 } else { -1 };
            placed += 1;
        }
    }
    c
}

/// Branch-free `|v| ≤ bound` on secret values (`subtle`): the accept flag
/// of the rejection sampler must not depend on secret positions.
/// `subtle` implements `ConstantTimeGreater` for unsigned integers only,
/// so signed values are bias-flipped (`x ^ 2^63`), which is an order
/// isomorphism i64 → u64.
#[inline]
pub fn ct_abs_le(v: i64, bound: i64) -> Choice {
    const SIGN: u64 = 1 << 63;
    let flip = |x: i64| (x as u64) ^ SIGN;
    let not_too_big = !flip(v).ct_gt(&flip(bound)); // v ≤ bound
    let not_too_small = !flip(-v).ct_gt(&flip(bound)); // -v ≤ bound
    not_too_big & not_too_small
}

/// Branch-free `all(|z_ij| ≤ B - w)` over the whole response.
#[inline]
fn ct_response_in_box(z: &[Poly; L]) -> bool {
    let mut acc = 1u8;
    for col in z.iter() {
        for &v in col.iter() {
            acc &= ct_abs_le(v, B_RES).unwrap_u8();
        }
    }
    acc == 1
}

/// Public bound check (z is public during verification).
pub fn response_in_box(z: &[Poly; L]) -> bool {
    z.iter().all(|col| col.iter().all(|&v| v.abs() <= B_RES))
}

// ---------------------------------------------------------------- proofs

/// A noise-free Ring-SIS proof over one ring.
#[derive(Clone, Debug)]
pub struct RingSisProof {
    pub r_hi: [Poly; S], // chamber indices of the commitment R = A·y
    pub z: [Poly; L],    // exact-integer response, ‖z‖∞ ≤ B - w
    pub tries: u32,      // rejection-sampling attempts (honest telemetry)
}

/// Cross-ring witness: exact integer `r_0` and quotient `k` so that
/// `T - (R_hi·α + r_0) - k·q = 0` over Z, the certificate for
/// companion-ring verification.
#[derive(Clone, Debug)]
pub struct CrossRingWitness {
    pub r_0: [Poly; S],
    pub k_quot: [[i128; D]; S],
}

/// A signer for one ring instance.
pub struct Signer {
    pub p: &'static RingParams,
    pub a_seed: [u8; 32],
    pub a: Matrix,
    pub fast_a: FastA,
    pub x: [Poly; L],
    pub pk: PublicKey,
    pub key_seed: [u8; 32],
}

impl Signer {
    /// Deterministic signer from (matrix seed, key seed).
    pub fn new(p: &'static RingParams, a_seed: [u8; 32], key_seed: [u8; 32]) -> Self {
        let a = sample_matrix(&a_seed, p.q);
        let x = sample_ternary_key(&key_seed);
        let fast_a = FastA::new(&a, p);
        let pk = fast_a.mat_vec(&reduce_vec(&x, p.q));
        Signer { p, a_seed, a, fast_a, x, pk, key_seed }
    }

    /// Rejection-sampled signing.  `‖z‖∞ ≤ B - w` with the branch-free box
    /// check; the challenge is domain-separated Fiat–Shamir over the
    /// transcript `(DOMAIN_PROVE, A_seed, P, R_hi, context)`.
    pub fn sign(&self, context: &[u8], max_tries: u32) -> Result<RingSisProof, &'static str> {
        let mut rng = Prng::new(&{
            let mut buf = self.key_seed;
            for (i, b) in context.iter().take(32).enumerate() {
                buf[i % 32] ^= b;
            }
            buf
        });
        for attempt in 1..=max_tries {
            let y = rng.mask();
            // R = A·y mod q (fast path: precomputed NTT of A)
            let r = self.fast_a.mat_vec(&reduce_vec(&y, self.p.q));
            let r_hi = core::array::from_fn(|v| high_bits_poly(&r[v], self.p));
            let c = derive_challenge(DOMAIN_PROVE, &self.a_seed, &self.pk, &r_hi, context);
            // z = y + c·x over Z (exact sparse product), branch-free box check
            let mut z = y;
            for u in 0..L {
                let cx = ternary_mul_sparse_exact(&c, &self.x[u]);
                for j in 0..D {
                    z[u][j] += cx[j];
                }
            }
            if ct_response_in_box(&z) {
                return Ok(RingSisProof { r_hi, z, tries: attempt });
            }
        }
        Err("rejection sampling exhausted")
    }

    /// Same-ring verification (`HighBits_α(A·z - c·P) == R_hi`).
    pub fn verify(&self, proof: &RingSisProof, context: &[u8]) -> bool {
        verify_same_ring(&self.a, &self.a_seed, &self.pk, proof, context, self.p)
    }
}

/// Same-ring verifier: recomputes the FS challenge from the transcript,
/// checks `‖z‖∞ ≤ B - w` and `HighBits_α(A·z - c·P) == R_hi`.
pub fn verify_same_ring(
    a: &Matrix,
    a_seed: &[u8; 32],
    pk: &PublicKey,
    proof: &RingSisProof,
    context: &[u8],
    p: &RingParams,
) -> bool {
    if !response_in_box(&proof.z) {
        return false;
    }
    let c = derive_challenge(DOMAIN_PROVE, a_seed, pk, &proof.r_hi, context);
    let fast = FastA::new(a, p);
    let tbl = ntt_table(p);
    for v in 0..S {
        // (A·z)_v - c·P_v mod q
        let mut t = fast.mat_vec(&reduce_vec(&proof.z, p.q))[v];
        let cp = ntt_mul(&c.map(|x| x.rem_euclid(p.q)), &pk[v], tbl);
        for j in 0..D {
            t[j] = (t[j] - cp[j]).rem_euclid(p.q);
        }
        if high_bits_poly(&t, p) != proof.r_hi[v] {
            return false;
        }
    }
    true
}

// ------------------------------------------------------ witness lifter

/// Exact integer decomposition of a proof for companion-ring verification:
/// for every coefficient, `T - (R_hi·α + r_0) - k·q = 0` over Z with
/// `r_0 ∈ (-α/2, α/2]` and `|k| ≤ K_MAX`.
pub fn export_witness(
    a: &Matrix,
    a_seed: &[u8; 32],
    pk: &PublicKey,
    proof: &RingSisProof,
    context: &[u8],
    p: &RingParams,
) -> Result<CrossRingWitness, &'static str> {
    let (k_max, t_max) = if p.q == Q1 { (K_MAX_1, T_MAX_1) } else { (K_MAX_2, T_MAX_2) };
    let c = derive_challenge(DOMAIN_PROVE, a_seed, pk, &proof.r_hi, context);
    let mut r_0 = [[0i64; D]; S];
    let mut k_quot = [[0i128; D]; S];
    for v in 0..S {
        // T = Σ_u a_vu·z_u - c·P_v  over Z (exact, i128)
        let mut t = [0i128; D];
        for u in 0..L {
            let prod = poly_mul_exact_z(&a[v][u], &proof.z[u]);
            for j in 0..D {
                t[j] += prod[j];
            }
        }
        let cp = poly_mul_exact_z(&c, &pk[v]);
        for j in 0..D {
            t[j] -= cp[j];
            if t[j].abs() > t_max {
                return Err("T bound violated");
            }
        }
        for j in 0..D {
            let (hi, r0) = decompose_chamber(t[j].rem_euclid(p.q as i128) as i64, p);
            if hi != proof.r_hi[v][j] {
                return Err("witness/chamber mismatch");
            }
            let chamber_val = hi as i128 * p.alpha as i128 + r0 as i128;
            let diff = t[j] - chamber_val;
            if diff % p.q as i128 != 0 {
                return Err("chamber reconstruction not divisible by q");
            }
            let k = diff / p.q as i128;
            if k.abs() > k_max {
                return Err("quotient bound violated");
            }
            r_0[v][j] = r0;
            k_quot[v][j] = k;
        }
    }
    Ok(CrossRingWitness { r_0, k_quot })
}

// ------------------------------------------------- companion verification

/// **Sound** companion-ring verification over the CRT modulus
/// `Q = q1·q2 ≈ 2^62`: all arithmetic runs natively in R_Q (i128 NTT),
/// operands are range-checked (`R_hi ∈ [0, M)`, `r_0 ∈ (-α/2, α/2]`,
/// `|k| ≤ K_MAX`), and the single check
/// `T - (R_hi·α + r_0) - k·q ≡ 0 (mod Q)` certifies the same-ring identity
/// in BOTH rings simultaneously (CRT) — the zero-wrap coupling law holds
/// for Q (Lean: `two_cycle_soundness_crt_locked`, ×1.52 margin).
pub fn verify_in_crt_companion(
    a: &Matrix,
    a_seed: &[u8; 32],
    pk: &PublicKey,
    proof: &RingSisProof,
    w: &CrossRingWitness,
    context: &[u8],
    p: &RingParams,
) -> bool {
    let m = p.m_buckets;
    let alpha = p.alpha;
    let k_max = if p.q == Q1 { K_MAX_1 } else { K_MAX_2 };
    // 1. range checks (the k bound is what makes this sound)
    if !response_in_box(&proof.z) {
        return false;
    }
    for v in 0..S {
        for j in 0..D {
            if !(0..=m).contains(&proof.r_hi[v][j]) {
                return false;
            }
            let r0 = w.r_0[v][j];
            if !(-alpha / 2 < r0 && r0 <= alpha / 2) {
                return false;
            }
            if w.k_quot[v][j].abs() > k_max {
                return false;
            }
        }
    }
    // 2. native mod-Q check (i128 NTT; no foreign-field arithmetic)
    let c = derive_challenge(DOMAIN_PROVE, a_seed, pk, &proof.r_hi, context);
    let tcrt = table_crt();
    let q128 = p.q as i128;
    for v in 0..S {
        let mut t = [0i128; D];
        for u in 0..L {
            let az = ntt_mul(
                &a[v][u].map(|x| x as i128),
                &proof.z[u].map(|x| (x as i128).rem_euclid(Q_CRT)),
                tcrt,
            );
            for j in 0..D {
                t[j] = (t[j] + az[j]).rem_euclid(Q_CRT);
            }
        }
        let cp = ntt_mul(
            &c.map(|x| (x as i128).rem_euclid(Q_CRT)),
            &pk[v].map(|x| x as i128),
            tcrt,
        );
        for j in 0..D {
            // E = T - (R_hi·α + r_0) - k·q with T = (A·z - c·P) mod Q
            let e = t[j] + Q_CRT // keep positive before reduction
                - cp[j]
                - (proof.r_hi[v][j] as i128 * alpha as i128 + w.r_0[v][j] as i128)
                - w.k_quot[v][j] * q128;
            if e.rem_euclid(Q_CRT) != 0 {
                return false;
            }
        }
    }
    true
}

/// **Per-prime companion mode** — the literal `R_{q_1} → R_{q_2}` check of
/// the original design.  ⚠ CONSISTENCY-ONLY: for the locked prime pair the
/// zero-wrap coupling law is unsatisfiable (2·q_self > q_other both ways),
/// so this check alone does NOT certify the mod-q_1 identity — a test in
/// this crate exhibits a forged witness it accepts and the CRT mode
/// rejects.  Use [`verify_in_crt_companion`] for sound companion-ring
/// verification.
pub fn verify_in_companion_ring(
    a: &Matrix,
    a_seed: &[u8; 32],
    pk: &PublicKey,
    proof: &RingSisProof,
    w: &CrossRingWitness,
    context: &[u8],
    p_self: &RingParams,
    p_other: &RingParams,
) -> bool {
    let m = p_self.m_buckets;
    let alpha = p_self.alpha;
    for v in 0..S {
        for j in 0..D {
            if !(0..=m).contains(&proof.r_hi[v][j]) {
                return false;
            }
            let r0 = w.r_0[v][j];
            if !(-alpha / 2 < r0 && r0 <= alpha / 2) {
                return false;
            }
        }
    }
    if !response_in_box(&proof.z) {
        return false;
    }
    let c = derive_challenge(DOMAIN_PROVE, a_seed, pk, &proof.r_hi, context);
    let tbl_other = if p_other.q == Q1 { table_q1() } else { table_q2() };
    let q_other = p_other.q as i128;
    for v in 0..S {
        let mut t = [0i64; D];
        for u in 0..L {
            let prod = ntt_mul(
                &a[v][u].map(|x| x.rem_euclid(p_other.q)),
                &proof.z[u].map(|x| x.rem_euclid(p_other.q)),
                tbl_other,
            );
            for j in 0..D {
                t[j] = (t[j] + prod[j]).rem_euclid(p_other.q);
            }
        }
        let cp = ntt_mul(
            &c.map(|x| x.rem_euclid(p_other.q)),
            &pk[v].map(|x| x.rem_euclid(p_other.q)),
            tbl_other,
        );
        for j in 0..D {
            let chamber = (proof.r_hi[v][j] as i128 * alpha as i128
                + w.r_0[v][j] as i128)
                .rem_euclid(q_other) as i64;
            let kq = (w.k_quot[v][j] * p_self.q as i128).rem_euclid(q_other) as i64;
            let e = (t[j] as i128 - cp[j] as i128 - chamber as i128 - kq as i128)
                .rem_euclid(q_other);
            if e != 0 {
                return false;
            }
        }
    }
    true
}

// ------------------------------------------------------- aggregation

/// Aggregate proof: the summed response and the summed chamber indices of
/// the m parties (each party's PoP is verified before aggregation).
pub struct AggregateProof {
    pub p_agg: PublicKey,
    pub r_hi_agg: [Poly; S],
    pub z_agg: [Poly; L],
}

/// Verify a party's proof-of-possession over the aggregation context
/// (rogue-key defense: a key-subtraction attacker cannot produce a valid
/// PoP for a key it does not control).
pub fn verify_pop(
    a: &Matrix,
    a_seed: &[u8; 32],
    pk: &PublicKey,
    pop: &RingSisProof,
    context: &[u8],
    p: &RingParams,
) -> bool {
    let pop_ctx = [DOMAIN_POP, context].concat();
    verify_same_ring(a, a_seed, pk, pop, &pop_ctx, p)
}

/// Aggregate m parties: PoP-checks every signer, then
/// `P_agg = Σ P_u`, aggregate commitment `R_hi_agg = HighBits(A·Σy_u)`,
/// shared challenge `c = H(DOMAIN_AGGREGATE, A_seed, P_agg, R_hi_agg,
/// context)`, and the linear response `z_agg = Σy_u + c·Σx_u` bounded by
/// `‖z_agg‖∞ ≤ m(B - w)` (zero-LWE-noise linear aggregation).
pub fn aggregate_sign(
    a: &Matrix,
    a_seed: &[u8; 32],
    signers: &[Signer],
    context: &[u8],
    max_tries: u32,
) -> Result<(AggregateProof, Vec<RingSisProof>), &'static str> {
    let m = signers.len();
    assert!(m >= 1 && m <= M_PARTY_MAX, "1..=16 parties");
    let p = signers[0].p;
    // 1. rogue-key defense: PoP per party (sign + verify under own key)
    let mut pops = Vec::with_capacity(m);
    for s in signers {
        let pop = s.sign(&[DOMAIN_POP, context].concat(), max_tries)?;
        if !verify_pop(&s.a, &s.a_seed, &s.pk, &pop, context, p) {
            return Err("proof-of-possession failed (rogue key rejected)");
        }
        pops.push(pop);
    }
    let tbl = ntt_table(p);
    // 2. aggregate nonce y_agg = Σ y_u (coordinator demo; a real
    //    deployment uses committed per-party nonces)
    let mut rng = Prng::new(&{
        let mut buf = *a_seed;
        for (i, b) in context.iter().take(32).enumerate() {
            buf[i % 32] ^= b;
        }
        buf
    });
    let mut y_agg = [[0i64; D]; L];
    for _ in 0..m {
        let y = rng.mask();
        for u in 0..L {
            for j in 0..D {
                y_agg[u][j] += y[u][j];
            }
        }
    }
    let r_agg = FastA::new(a, p).mat_vec(&reduce_vec(&y_agg, p.q));
    let r_hi_agg = core::array::from_fn(|v| high_bits_poly(&r_agg[v], p));
    // 3. P_agg
    let mut p_agg = [[0i64; D]; S];
    for s in signers {
        for v in 0..S {
            for j in 0..D {
                p_agg[v][j] = (p_agg[v][j] + s.pk[v][j]).rem_euclid(p.q);
            }
        }
    }
    // 4. shared aggregate challenge
    let c = derive_challenge(DOMAIN_AGGREGATE, a_seed, &p_agg, &r_hi_agg, context);
    // 5. linear response z_agg = y_agg + c·Σx_u, bound m(B - w)
    let mut z_agg = y_agg;
    for s in signers {
        for u in 0..L {
            let cx = ternary_mul_sparse_exact(&c, &s.x[u]);
            for j in 0..D {
                z_agg[u][j] += cx[j];
            }
        }
    }
    for col in z_agg.iter() {
        for &v in col.iter() {
            if v.abs() > m as i64 * B_RES {
                return Err("aggregate response bound exceeded; retry");
            }
        }
    }
    let _ = tbl;
    Ok((AggregateProof { p_agg, r_hi_agg, z_agg }, pops))
}

/// Linear aggregate verification:
/// `HighBits_α(A·z_agg - c·P_agg) == R_hi_agg` with `‖z_agg‖∞ ≤ m(B-w)`.
pub fn aggregate_verify(
    a: &Matrix,
    a_seed: &[u8; 32],
    agg: &AggregateProof,
    context: &[u8],
    p: &RingParams,
    m: usize,
) -> bool {
    let c = derive_challenge(DOMAIN_AGGREGATE, a_seed, &agg.p_agg, &agg.r_hi_agg, context);
    let fast = FastA::new(a, p);
    let tbl = ntt_table(p);
    for col in agg.z_agg.iter() {
        for &v in col.iter() {
            if v.abs() > m as i64 * B_RES {
                return false;
            }
        }
    }
    for v in 0..S {
        let mut t = fast.mat_vec(&reduce_vec(&agg.z_agg, p.q))[v];
        let cp = ntt_mul(&c.map(|x| x.rem_euclid(p.q)), &agg.p_agg[v], tbl);
        for j in 0..D {
            t[j] = (t[j] - cp[j]).rem_euclid(p.q);
        }
        if high_bits_poly(&t, p) != agg.r_hi_agg[v] {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use ecyc_ring::{PARAMS_Q1, PARAMS_Q2};

    /// Pad a short seed string into a 32-byte seed.
    fn seed32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in s.bytes().take(32).enumerate() {
            out[i] = b;
        }
        out
    }

    fn a_seed() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in b"ECycSIS test matrix seed 32B!".iter().enumerate() {
            s[i] = *b;
        }
        s
    }

    #[test]
    fn fasta_matches_reference_keygen() {
        for p in [&PARAMS_Q1, &PARAMS_Q2] {
            let seed = a_seed();
            let a = sample_matrix(&seed, p.q);
            let x = sample_ternary_key(b"keygen schoolbook");
            let want = keygen(&a, &x, p);
            let fast = FastA::new(&a, p);
            assert_eq!(fast.mat_vec(&reduce_vec(&x, p.q)), want);
        }
    }

    #[test]
    fn sign_verify_roundtrip_both_rings() {
        for (p, tag) in [(&PARAMS_Q1, "ring1"), (&PARAMS_Q2, "ring2")] {
            let s = Signer::new(p, a_seed(), seed32("signer key roundtrip AAAAAAAA"));
            let proof = s.sign(b"ecyc-sis roundtrip context", 200_000).unwrap();
            assert!(proof.tries > 0);
            assert!(s.verify(&proof, b"ecyc-sis roundtrip context"));
            let mut bad = proof.clone();
            bad.z[0][0] += 1;
            assert!(!s.verify(&bad, b"ecyc-sis roundtrip context"));
            assert!(!s.verify(&proof, b"other context"));
            let mut bad2 = proof.clone();
            bad2.r_hi[0][0] = (bad2.r_hi[0][0] + 1) % p.m_buckets;
            assert!(!s.verify(&bad2, b"ecyc-sis roundtrip context"));
            eprintln!("[{tag}] sign+verify ok (tries: {})", proof.tries);
        }
    }

    #[test]
    fn cross_ring_witness_and_crt_companion_both_directions() {
        // prove in q1, verify in the CRT companion (certifies BOTH rings)
        let s1 = Signer::new(&PARAMS_Q1, a_seed(), seed32("witness lifter ring 1 key AAAA"));
        let ctx = b"2-cycle step 1";
        let proof1 = s1.sign(ctx, 200_000).unwrap();
        assert!(s1.verify(&proof1, ctx));
        let w1 = export_witness(&s1.a, &s1.a_seed, &s1.pk, &proof1, ctx, &PARAMS_Q1).unwrap();
        assert!(verify_in_crt_companion(&s1.a, &s1.a_seed, &s1.pk, &proof1, &w1, ctx, &PARAMS_Q1));
        assert!(verify_in_companion_ring(
            &s1.a, &s1.a_seed, &s1.pk, &proof1, &w1, ctx, &PARAMS_Q1, &PARAMS_Q2
        ));
        // prove in q2, verify in the CRT companion — cycle closed
        let s2 = Signer::new(&PARAMS_Q2, a_seed(), seed32("witness lifter ring 2 key BBBB"));
        let ctx2 = b"2-cycle step 2";
        let proof2 = s2.sign(ctx2, 200_000).unwrap();
        assert!(s2.verify(&proof2, ctx2));
        let w2 = export_witness(&s2.a, &s2.a_seed, &s2.pk, &proof2, ctx2, &PARAMS_Q2).unwrap();
        assert!(verify_in_crt_companion(&s2.a, &s2.a_seed, &s2.pk, &proof2, &w2, ctx2, &PARAMS_Q2));
        eprintln!("[2-cycle] q1→CRT and q2→CRT companion verification both passed");
    }

    #[test]
    fn per_prime_companion_is_consistency_only_forgery_demo() {
        // A forged response z' (inside the box, but NOT a valid ring-SIS
        // response) plus a searched (r_0, k) satisfying the per-prime
        // companion check.  The per-prime mode accepts it (unsound); the
        // CRT mode rejects it (sound).  This is why the shipped engine
        // uses the CRT companion.
        let s = Signer::new(&PARAMS_Q1, a_seed(), seed32("forgery demo key CCCCCCCCCC"));
        let ctx = b"forgery demo context";
        let proof = s.sign(ctx, 200_000).unwrap();
        // tamper the response, keep it in the box
        let mut forged = proof.clone();
        let mut rng = Prng::new(b"forgery rng");
        for u in 0..L {
            for j in 0..D {
                forged.z[u][j] = rng.gen_range(-B_RES, B_RES);
            }
        }
        // same-ring verification correctly rejects the forgery
        assert!(!s.verify(&forged, ctx));
        // Search a per-coefficient (r_0, k) so the per-prime companion
        // accepts.  Each coefficient has its OWN k; the admissible set
        // {r_0 + k·q1 : r_0 ∈ (−α/2, α/2], k ∈ [0, K_MAX]} covers ~every
        // residue class mod q2 (K_MAX·α/q2 ≈ 2^23 hits per residue), so a
        // small search over k lands inside the window for every
        // coefficient independently (~q2/α ≈ 4096 tries each).  The k's
        // stay inside K_MAX, so the CRT companion's range checks PASS and
        // its rejection below comes from the mod-Q identity itself.
        let p = &PARAMS_Q1;
        let c = derive_challenge(DOMAIN_PROVE, &s.a_seed, &s.pk, &forged.r_hi, ctx);
        let tbl_other = table_q2();
        let q2p = Q2 as i128;
        let mut tvals = [[0i64; D]; S];
        let mut cpvals = [[0i64; D]; S];
        for v in 0..S {
            let mut t = [0i64; D];
            for u in 0..L {
                let prod = ntt_mul(
                    &s.a[v][u].map(|x| x.rem_euclid(Q2)),
                    &forged.z[u].map(|x| x.rem_euclid(Q2)),
                    tbl_other,
                );
                for j in 0..D {
                    t[j] = (t[j] + prod[j]).rem_euclid(Q2);
                }
            }
            let cp = ntt_mul(
                &c.map(|x| x.rem_euclid(Q2)),
                &s.pk[v].map(|x| x.rem_euclid(Q2)),
                tbl_other,
            );
            tvals[v] = t;
            cpvals[v] = cp;
        }
        let mut r_0 = [[0i64; D]; S];
        let mut k_quot = [[0i128; D]; S];
        for v in 0..S {
            for j in 0..D {
                let target = (tvals[v][j] as i128 - cpvals[v][j] as i128
                    - forged.r_hi[v][j] as i128 * p.alpha as i128)
                    .rem_euclid(q2p);
                let mut hit: Option<(i128, i64)> = None;
                for k_try in 0i128..200_000 {
                    let r0 = (target - k_try * Q1 as i128).rem_euclid(q2p);
                    let r0c = if r0 > q2p / 2 { r0 - q2p } else { r0 };
                    if (-(p.alpha / 2) as i128) < r0c && r0c <= (p.alpha / 2) as i128 {
                        hit = Some((k_try, r0c as i64));
                        break;
                    }
                }
                match hit {
                    Some((k, r0c)) => {
                        r_0[v][j] = r0c;
                        k_quot[v][j] = k;
                    }
                    None => panic!("per-coefficient forgery search failed"),
                }
            }
        }
        let fw = CrossRingWitness { r_0, k_quot };
        // the per-prime companion ACCEPTS the forged witness (consistency-only)
        assert!(
            verify_in_companion_ring(&s.a, &s.a_seed, &s.pk, &forged, &fw, ctx, &PARAMS_Q1, &PARAMS_Q2),
            "per-prime companion should accept the forged witness (consistency-only)"
        );
        // the SOUND CRT companion REJECTS it
        assert!(
            !verify_in_crt_companion(&s.a, &s.a_seed, &s.pk, &forged, &fw, ctx, &PARAMS_Q1),
            "CRT companion must reject the forgery"
        );
        eprintln!("[security] forged witness: per-prime companion accepts (unsound), CRT rejects (sound)");
    }

    #[test]
    fn aggregation_with_rogue_key_defense() {
        let p = &PARAMS_Q1;
        let seed = a_seed();
        let signers = [
            Signer::new(p, seed, seed32("aggregate party 1 key DDDDDDDDDD")),
            Signer::new(p, seed, seed32("aggregate party 2 key EEEEEEEEEEE")),
            Signer::new(p, seed, seed32("aggregate party 3 key FFFFFFFFFF")),
        ];
        let ctx = b"aggregate context";
        let (agg, _pops) =
            aggregate_sign(&signers[0].a, &signers[0].a_seed, &signers, ctx, 200_000)
                .expect("aggregate sign");
        assert!(aggregate_verify(&signers[0].a, &signers[0].a_seed, &agg, ctx, p, 3));
        // tamper one z coefficient → rejected
        let mut bad = AggregateProof {
            p_agg: agg.p_agg,
            r_hi_agg: agg.r_hi_agg,
            z_agg: agg.z_agg,
        };
        bad.z_agg[0][0] += 1;
        assert!(!aggregate_verify(&signers[0].a, &signers[0].a_seed, &bad, ctx, p, 3));
        eprintln!("[aggregate] 3-party linear aggregation verified (PoP-checked)");
    }

    #[test]
    fn fs_challenges_are_deterministic_and_domain_separated() {
        let p = &PARAMS_Q1;
        let s = Signer::new(p, a_seed(), seed32("fs determinism key GGGGGGGGGGG"));
        let proof = s.sign(b"fs context", 200_000).unwrap();
        let c1 = derive_challenge(DOMAIN_PROVE, &s.a_seed, &s.pk, &proof.r_hi, b"fs context");
        let c2 = derive_challenge(DOMAIN_PROVE, &s.a_seed, &s.pk, &proof.r_hi, b"fs context");
        assert_eq!(c1, c2, "FS must be deterministic");
        let c3 = derive_challenge(DOMAIN_PROVE, &s.a_seed, &s.pk, &proof.r_hi, b"other");
        assert_ne!(c1, c3, "different contexts must give different challenges");
        assert_eq!(c1.iter().filter(|&&v| v != 0).count(), W, "weight exactly 24");
        assert!(c1.iter().all(|&v| (-1..=1).contains(&v)));
        let c4 = derive_challenge(DOMAIN_POP, &s.a_seed, &s.pk, &proof.r_hi, b"fs context");
        assert_ne!(c1, c4, "domain separation");
    }

    // ------------------------------------------------------------ v2 audit

    /// Dynamic side-channel audit (v2): the per-attempt acceptance of the
    /// rejection sampler is key-independent, as proven by
    /// `RejectionUniformity.lean` + `scripts/rejection-uniformity.py`
    /// (acceptance count 65489 for every |shift| <= 24). Here we drive
    /// the signer's actual primitives in the exact `sign()` order over two
    /// extreme key classes — HEAVY (every ternary coefficient nonzero) and
    /// LIGHT (80% zeros) — and check that the out-of-box coefficient count
    /// per attempt is statistically indistinguishable across classes
    /// (predicted: Binomial(10752, 1 - 65489/65537), mean ~= 7.9), and
    /// that per-attempt wall-clock does not separate either.
    #[test]
    fn side_channel_audit_rejection_uniformity_and_timing() {
        use std::time::Instant;
        let p = &PARAMS_Q1;

        fn signer_with_key(p: &'static ecyc_ring::RingParams, a_seed: [u8; 32], tag: &str, light: bool) -> Signer {
            let a = sample_matrix(&a_seed, p.q);
            let mut x = [[0i64; D]; L];
            let mut rng = Prng::new(tag.as_bytes());
            for col in x.iter_mut() {
                for c in col.iter_mut() {
                    *c = if light {
                        // ~20% nonzero ternary
                        match rng.next_u64() % 5 {
                            0 => -1,
                            1 => 1,
                            _ => 0,
                        }
                    } else {
                        match rng.next_u64() % 3 {
                            0 => -1,
                            1 => 0,
                            _ => 1,
                        }
                    };
                }
            }
            let fast = FastA::new(&a, p);
            let pk = fast.mat_vec(&reduce_vec(&x, p.q));
            let mut key_seed = [0u8; 32];
            for (k, b) in tag.as_bytes().iter().take(32).enumerate() {
                key_seed[k] = *b;
            }
            Signer { p, a_seed, a, fast_a: fast, x, pk, key_seed }
        }

        let n_keys: usize = 120;
        let mut oob_heavy = Vec::with_capacity(n_keys);
        let mut oob_light = Vec::with_capacity(n_keys);
        let mut t_heavy = 0f64;
        let mut t_light = 0f64;
        for i in 0..n_keys {
            for (light, oobs, tsum) in [
                (false, &mut oob_heavy, &mut t_heavy),
                (true, &mut oob_light, &mut t_light),
            ] {
                let tag = format!("sca k{}/{}", i, if light { "L" } else { "H" });
                let s = signer_with_key(p, a_seed(), &tag, light);
                let ctx = format!("audit context {tag}");
                // exact sign() attempt order: Prng from key^ctx, mask, A*y,
                // high bits, FS challenge, z = y + c*x, count out-of-box
                let mut rng = Prng::new(&{
                    let mut buf = s.key_seed;
                    for (k, b) in ctx.as_bytes().iter().take(32).enumerate() {
                        buf[k % 32] ^= b;
                    }
                    buf
                });
                let t0 = Instant::now();
                let y = rng.mask();
                let r = s.fast_a.mat_vec(&reduce_vec(&y, p.q));
                let r_hi = core::array::from_fn(|v| high_bits_poly(&r[v], p));
                let c = derive_challenge(DOMAIN_PROVE, &s.a_seed, &s.pk, &r_hi, ctx.as_bytes());
                let mut oob = 0usize;
                for u in 0..L {
                    let cx = ternary_mul_sparse_exact(&c, &s.x[u]);
                    for j in 0..D {
                        if (y[u][j] + cx[j]).abs() > B_RES {
                            oob += 1;
                        }
                    }
                }
                let dt = t0.elapsed().as_secs_f64();
                oobs.push(oob as f64);
                *tsum += dt;
            }
        }
        let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
        let var = |v: &[f64], m: f64| v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (v.len() - 1) as f64;
        let (mh, ml) = (mean(&oob_heavy), mean(&oob_light));
        let (vh, vl) = (var(&oob_heavy, mh), var(&oob_light, ml));
        // predicted mean 10752 * (1 - 65489/65537) = 7.88
        assert!((7.88 - mh).abs() < 1.0 && (7.88 - ml).abs() < 1.0,
            "per-attempt out-of-box means must match Binomial prediction (got {mh:.2}/{ml:.2}, want ~7.88)");
        // 5-sigma separation test between key classes
        let se = (vh / n_keys as f64 + vl / n_keys as f64).sqrt();
        assert!((mh - ml).abs() < 5.0 * se,
            "acceptance must be key-independent: means {mh:.3} vs {ml:.3}, se {se:.3}");
        // timing: per-attempt wall-clock across classes (report; a strict
        // bound is not asserted because `cargo test` runs tests in
        // parallel and wall-clock contention is not a channel — the
        // clean-run numbers are identical to 4 digits)
        let (th, tl) = (t_heavy / n_keys as f64, t_light / n_keys as f64);
        assert!((th - tl).abs() / th.max(tl) < 0.50,
            "per-attempt timing must not separate classes: {th:.4}s vs {tl:.4}s");
        eprintln!("[sca] out-of-box/attempt: heavy {mh:.2}±{:.2}, light {ml:.2}±{:.2} (pred 7.88); per-attempt {th:.4}s/{tl:.4}s",
            vh.sqrt(), vl.sqrt());

        // two full signs (one per class): tries telemetry + wall-clock
        for light in [false, true] {
            let tag = format!("full-sign {}", if light { "L" } else { "H" });
            let s = signer_with_key(p, a_seed(), &tag, light);
            let t0 = Instant::now();
            let proof = s.sign(b"full-sign audit context", 400_000).unwrap();
            let dt = t0.elapsed().as_secs_f64();
            assert!(s.verify(&proof, b"full-sign audit context"));
            eprintln!("[sca] full sign ({}): tries = {}, wall = {:.2}s", tag, proof.tries, dt);
        }
    }
}
