//! # ecyc-sig — the ECyc-SIS signature engine, v3 profile (s=3, ℓ=16)
//!
//! The security-revised parameter set of 2026-12-10
//! (SECURITY_ESTIMATES.md §8): the v2 audit's material finding — the
//! legacy (s=2, ℓ=42) shape's per-ring rewind surface at 2^88.5
//! classical / ≈2^81 quantum under the maintained estimator's
//! attacker-favorable LGSA model — is fixed by lowering the module
//! column-to-row ratio from 21:1 to 5:1:
//!
//! | surface (LGSA, maintained estimator) | legacy (2×42) | **v3 (3×16)** |
//! |---|---|---|
//! | rewind forgery (γ = 2(B−w) = 65 488) | 2^88.5 cl / ≈2^81 qu | **≥ 2^167.6 cl / 2^152 qu** (ADPS16; BDGL16 2^199.0; MATZOV 2^193.8) |
//! | direct forgery (γ = B−w = 32 744) | 2^101.9 cl / ≈2^93 qu | **≥ 2^191.3 cl / 2^174 qu** |
//! | CRT companion (mod Q) | 2^230.4 cl | **no feasible attack point in-model** |
//! | ternary kernel fiber 3^(ℓd)/q^(sd) | +2^1169 (abundant) | **empty** (no ternary kernel vectors generically) |
//!
//! Everything else is unchanged: the locked rings q1/q2, d = 256, the
//! chamber structure, the BLAKE3 Fiat–Shamir challenge in C(256, 24),
//! the noise-free response z = y + c·x with rejection sampling to
//! ‖z‖∞ ≤ B − w, the exact-integer witness lifter, the sound CRT
//! companion over Q = q1·q2 (zero-wrap coupling law ×4.0 margin at v3 —
//! the executable check `crt_zero_wrap_margin(SIG_L)`), and the
//! rogue-key-defended linear aggregation.
//!
//! Signing at v3 is ~190× faster than legacy (p_acc ≈ 4.97e-2, ~14
//! rejection attempts instead of ~2600) and the canonical response
//! shrinks from 21 504 B to 8 192 B.

use ecyc_ring::{
    decompose_chamber, high_bits_poly, ntt, ntt_mul, poly_mul_exact_z,
    ternary_mul_sparse_exact, table_crt, table_q1, table_q2, Poly, RingParams,
    NttTable256, ArithI64, B, B_RES, D, SIG_K_MAX_1, SIG_K_MAX_2, SIG_L, M_PARTY_MAX,
    Q1, Q2, Q_CRT, SIG_S, SIG_T_MAX_1, SIG_T_MAX_2, W,
};
use subtle::{Choice, ConstantTimeGreater};

/// Domain separation tags for the Fiat–Shamir transcript.
pub const DOMAIN_PROVE: &[u8] = b"ECycSIS/v1/prove";
pub const DOMAIN_POP: &[u8] = b"ECycSIS/v1/pop";
pub const DOMAIN_AGGREGATE: &[u8] = b"ECycSIS/v1/aggregate";

pub type Matrix = [[Poly; SIG_L]; SIG_S];
pub type PublicKey = [Poly; SIG_S];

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
    pub fn mask(&mut self) -> [Poly; SIG_L] {
        let mut y = [[0i64; D]; SIG_L];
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
    let mut a = [[[0i64; D]; SIG_L]; SIG_S];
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
pub fn sample_ternary_key(seed: &[u8]) -> [Poly; SIG_L] {
    let mut rng = Prng::new(seed);
    let mut x = [[0i64; D]; SIG_L];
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
pub fn keygen(a: &Matrix, x: &[Poly; SIG_L], p: &RingParams) -> PublicKey {
    let tbl = ntt_table(p);
    let mut pk = [[0i64; D]; SIG_S];
    for v in 0..SIG_S {
        for u in 0..SIG_L {
            let prod = ntt_mul(&a[v][u], &x[u].map(|c| c.rem_euclid(p.q)), tbl);
            for j in 0..D {
                pk[v][j] = (pk[v][j] + prod[j]).rem_euclid(p.q);
            }
        }
    }
    pk
}

/// Matrix with precomputed forward NTTs: `A·x` costs ℓ forward transforms
/// of `x` + s inverse transforms instead of s·ℓ full products.
pub struct FastA {
    pub ntt_a: [[Poly; SIG_L]; SIG_S],
    pub tbl: &'static NttTable256<ArithI64>,
}

impl FastA {
    pub fn new(a: &Matrix, p: &RingParams) -> Self {
        let tbl = ntt_table(p);
        let mut ntt_a = [[[0i64; D]; SIG_L]; SIG_S];
        for v in 0..SIG_S {
            for u in 0..SIG_L {
                ntt_a[v][u] = a[v][u];
                ntt(&mut ntt_a[v][u], tbl);
            }
        }
        FastA { ntt_a, tbl }
    }

    /// `A·x mod q` (entries of `x` must already be reduced into [0, q)).
    pub fn mat_vec(&self, x: &[Poly; SIG_L]) -> PublicKey {
        let tbl = self.tbl;
        let mut out = [[0i64; D]; SIG_S];
        for v in 0..SIG_S {
            let mut acc = [0i64; D]; // pointwise accumulator
            for u in 0..SIG_L {
                let mut fx = x[u];
                ntt(&mut fx, tbl);
                for j in 0..D {
                    acc[j] = (acc[j] as i128 + (fx[j] as i128 * self.ntt_a[v][u][j] as i128))
                        .rem_euclid(tbl.arith.q as i128) as i64;
                }
            }
            ecyc_ring::intt(&mut acc, tbl);
            out[v] = acc;
        }
        out
    }
}

/// Reduce each entry of `x` mod q (for NTT input).
#[inline]
pub fn reduce_vec(x: &[Poly; SIG_L], q: i64) -> [Poly; SIG_L] {
    let mut out = [[0i64; D]; SIG_L];
    for u in 0..SIG_L {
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
    r_hi: &[Poly; SIG_S],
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

/// Branch-free `|v| ≤ bound` on secret values (`subtle`).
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
fn ct_response_in_box(z: &[Poly; SIG_L]) -> bool {
    let mut acc = 1u8;
    for col in z.iter() {
        for &v in col.iter() {
            acc &= ct_abs_le(v, B_RES).unwrap_u8();
        }
    }
    acc == 1
}

/// Public bound check (z is public during verification).
pub fn response_in_box(z: &[Poly; SIG_L]) -> bool {
    z.iter().all(|col| col.iter().all(|&v| v.abs() <= B_RES))
}

// ---------------------------------------------------------------- proofs

/// A noise-free Ring-SIS proof over one ring (v3 profile).
#[derive(Clone, Debug)]
pub struct RingSisProof {
    pub r_hi: [Poly; SIG_S], // chamber indices of the commitment R = A·y
    pub z: [Poly; SIG_L],   // exact-integer response, ‖z‖∞ ≤ B - w
    pub tries: u32,          // rejection-sampling attempts (honest telemetry)
}

/// Cross-ring witness: exact integer `r_0` and quotient `k` so that
/// `T - (R_hi·α + r_0) - k·q = 0` over Z.
#[derive(Clone, Debug)]
pub struct CrossRingWitness {
    pub r_0: [Poly; SIG_S],
    pub k_quot: [[i128; D]; SIG_S],
}

/// A signer for one ring instance (v3 profile).
pub struct Signer {
    pub p: &'static RingParams,
    pub a_seed: [u8; 32],
    pub a: Matrix,
    pub fast_a: FastA,
    pub x: [Poly; SIG_L],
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

    /// Rejection-sampled signing: `‖z‖∞ ≤ B - w` with the branch-free box
    /// check; domain-separated Fiat–Shamir over
    /// `(DOMAIN_PROVE, A_seed, P, R_hi, context)`.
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
            let r = self.fast_a.mat_vec(&reduce_vec(&y, self.p.q));
            let r_hi = core::array::from_fn(|v| high_bits_poly(&r[v], self.p));
            let c = derive_challenge(DOMAIN_PROVE, &self.a_seed, &self.pk, &r_hi, context);
            let mut z = y;
            for u in 0..SIG_L {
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
    for v in 0..SIG_S {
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
/// `r_0 ∈ (-α/2, α/2]` and `|k| ≤ K_MAX` (v3 bounds).
pub fn export_witness(
    a: &Matrix,
    a_seed: &[u8; 32],
    pk: &PublicKey,
    proof: &RingSisProof,
    context: &[u8],
    p: &RingParams,
) -> Result<CrossRingWitness, &'static str> {
    let (k_max, t_max) = if p.q == Q1 { (SIG_K_MAX_1, SIG_T_MAX_1) } else { (SIG_K_MAX_2, SIG_T_MAX_2) };
    let c = derive_challenge(DOMAIN_PROVE, a_seed, pk, &proof.r_hi, context);
    let mut r_0 = [[0i64; D]; SIG_S];
    let mut k_quot = [[0i128; D]; SIG_S];
    for v in 0..SIG_S {
        // T = Σ_u a_vu·z_u - c·P_v  over Z (exact, i128)
        let mut t = [0i128; D];
        for u in 0..SIG_L {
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
/// `Q = q1·q2 ≈ 2^62` (v3 bounds): operands are range-checked
/// (`R_hi ∈ [0, M]`, `r_0 ∈ (-α/2, α/2]`, `|k| ≤ K_MAX`), and the single
/// check `T - (R_hi·α + r_0) - k·q ≡ 0 (mod Q)` certifies the same-ring
/// identity in BOTH rings simultaneously (CRT) — the zero-wrap coupling
/// law holds for Q with ×4.0 margin at v3 (executable check
/// `ecyc_ring::crt_zero_wrap_margin(SIG_L)`; Lean re-certification
/// pending after the workspace incident, see SECURITY_ESTIMATES.md §8).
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
    let k_max = if p.q == Q1 { SIG_K_MAX_1 } else { SIG_K_MAX_2 };
    // 1. range checks (the k bound is what makes this sound)
    if !response_in_box(&proof.z) {
        return false;
    }
    for v in 0..SIG_S {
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
    for v in 0..SIG_S {
        let mut t = [0i128; D];
        for u in 0..SIG_L {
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

// ------------------------------------------------------- aggregation

/// Aggregate proof: the summed response and the summed chamber indices of
/// the m parties (each party's PoP is verified before aggregation).
pub struct AggregateProof {
    pub p_agg: PublicKey,
    pub r_hi_agg: [Poly; SIG_S],
    pub z_agg: [Poly; SIG_L],
}

/// Verify a party's proof-of-possession over the aggregation context
/// (rogue-key defense).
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
/// `‖z_agg‖∞ ≤ m(B - w)`.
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
    let mut pops = Vec::with_capacity(m);
    for s in signers {
        let pop = s.sign(&[DOMAIN_POP, context].concat(), max_tries)?;
        if !verify_pop(&s.a, &s.a_seed, &s.pk, &pop, context, p) {
            return Err("proof-of-possession failed (rogue key rejected)");
        }
        pops.push(pop);
    }
    let mut rng = Prng::new(&{
        let mut buf = *a_seed;
        for (i, b) in context.iter().take(32).enumerate() {
            buf[i % 32] ^= b;
        }
        buf
    });
    let mut y_agg = [[0i64; D]; SIG_L];
    for _ in 0..m {
        let y = rng.mask();
        for u in 0..SIG_L {
            for j in 0..D {
                y_agg[u][j] += y[u][j];
            }
        }
    }
    let r_agg = FastA::new(a, p).mat_vec(&reduce_vec(&y_agg, p.q));
    let r_hi_agg = core::array::from_fn(|v| high_bits_poly(&r_agg[v], p));
    let mut p_agg = [[0i64; D]; SIG_S];
    for s in signers {
        for v in 0..SIG_S {
            for j in 0..D {
                p_agg[v][j] = (p_agg[v][j] + s.pk[v][j]).rem_euclid(p.q);
            }
        }
    }
    let c = derive_challenge(DOMAIN_AGGREGATE, a_seed, &p_agg, &r_hi_agg, context);
    let mut z_agg = y_agg;
    for s in signers {
        for u in 0..SIG_L {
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
    for v in 0..SIG_S {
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
            let s = Signer::new(p, a_seed(), seed32("v3 signer key roundtrip AAAAAA"));
            let proof = s.sign(b"ecyc-sis v3 roundtrip context", 200_000).unwrap();
            assert!(proof.tries > 0);
            assert!(s.verify(&proof, b"ecyc-sis v3 roundtrip context"));
            let mut bad = proof.clone();
            bad.z[0][0] += 1;
            assert!(!s.verify(&bad, b"ecyc-sis v3 roundtrip context"));
            assert!(!s.verify(&proof, b"other context"));
            let mut bad2 = proof.clone();
            bad2.r_hi[0][0] = (bad2.r_hi[0][0] + 1) % p.m_buckets;
            assert!(!s.verify(&bad2, b"ecyc-sis v3 roundtrip context"));
            eprintln!("[{tag}] sign+verify ok (tries: {})", proof.tries);
        }
    }

    #[test]
    fn cross_ring_witness_and_crt_companion_both_directions() {
        let s1 = Signer::new(&PARAMS_Q1, a_seed(), seed32("v3 witness lifter ring 1 key AA"));
        let ctx = b"2-cycle step 1";
        let proof1 = s1.sign(ctx, 200_000).unwrap();
        assert!(s1.verify(&proof1, ctx));
        let w1 = export_witness(&s1.a, &s1.a_seed, &s1.pk, &proof1, ctx, &PARAMS_Q1).unwrap();
        assert!(verify_in_crt_companion(&s1.a, &s1.a_seed, &s1.pk, &proof1, &w1, ctx, &PARAMS_Q1));
        let s2 = Signer::new(&PARAMS_Q2, a_seed(), seed32("v3 witness lifter ring 2 key BB"));
        let ctx2 = b"2-cycle step 2";
        let proof2 = s2.sign(ctx2, 200_000).unwrap();
        assert!(s2.verify(&proof2, ctx2));
        let w2 = export_witness(&s2.a, &s2.a_seed, &s2.pk, &proof2, ctx2, &PARAMS_Q2).unwrap();
        assert!(verify_in_crt_companion(&s2.a, &s2.a_seed, &s2.pk, &proof2, &w2, ctx2, &PARAMS_Q2));
        eprintln!("[2-cycle v3] q1→CRT and q2→CRT companion verification both passed");
    }

    #[test]
    fn aggregation_with_rogue_key_defense() {
        let p = &PARAMS_Q1;
        let seed = a_seed();
        let signers = [
            Signer::new(p, seed, seed32("v3 aggregate party 1 key DDDDDDDDD")),
            Signer::new(p, seed, seed32("v3 aggregate party 2 key EEEEEEEEEE")),
            Signer::new(p, seed, seed32("v3 aggregate party 3 key FFFFFFFFFF")),
        ];
        let ctx = b"aggregate context";
        let (agg, _pops) =
            aggregate_sign(&signers[0].a, &signers[0].a_seed, &signers, ctx, 200_000)
                .expect("aggregate sign");
        assert!(aggregate_verify(&signers[0].a, &signers[0].a_seed, &agg, ctx, p, 3));
        let mut bad = AggregateProof {
            p_agg: agg.p_agg,
            r_hi_agg: agg.r_hi_agg,
            z_agg: agg.z_agg,
        };
        bad.z_agg[0][0] += 1;
        assert!(!aggregate_verify(&signers[0].a, &signers[0].a_seed, &bad, ctx, p, 3));
        eprintln!("[aggregate v3] 3-party linear aggregation verified (PoP-checked)");
    }

    #[test]
    fn fs_challenges_are_deterministic_and_domain_separated() {
        let p = &PARAMS_Q1;
        let s = Signer::new(p, a_seed(), seed32("v3 fs determinism key GGGGGGGGGG"));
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

    /// Dynamic side-channel audit at v3: the per-attempt out-of-box count
    /// is key-independent.  Predicted mean at the v3 profile:
    /// Binomial(ℓ₃·d = 4096, 1 − 65489/65537) ≈ 3.00.
    #[test]
    fn side_channel_audit_rejection_uniformity_and_timing() {
        use std::time::Instant;
        let p = &PARAMS_Q1;

        fn signer_with_key(
            p: &'static ecyc_ring::RingParams,
            a_seed: [u8; 32],
            tag: &str,
            light: bool,
        ) -> Signer {
            let a = sample_matrix(&a_seed, p.q);
            let mut x = [[0i64; D]; SIG_L];
            let mut rng = Prng::new(tag.as_bytes());
            for col in x.iter_mut() {
                for c in col.iter_mut() {
                    *c = if light {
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
                let tag = format!("v3 sca k{}/{}", i, if light { "L" } else { "H" });
                let s = signer_with_key(p, a_seed(), &tag, light);
                let ctx = format!("v3 audit context {tag}");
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
                for u in 0..SIG_L {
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
        // predicted mean 4096 * (1 - 65489/65537) = 3.00
        assert!((3.00 - mh).abs() < 0.5 && (3.00 - ml).abs() < 0.5,
            "per-attempt out-of-box means must match Binomial prediction (got {mh:.2}/{ml:.2}, want ~3.00)");
        let se = (vh / n_keys as f64 + vl / n_keys as f64).sqrt();
        assert!((mh - ml).abs() < 5.0 * se,
            "acceptance must be key-independent: means {mh:.3} vs {ml:.3}, se {se:.3}");
        let (th, tl) = (t_heavy / n_keys as f64, t_light / n_keys as f64);
        assert!((th - tl).abs() / th.max(tl) < 0.50,
            "per-attempt timing must not separate classes: {th:.4}s vs {tl:.4}s");
        eprintln!("[sca v3] out-of-box/attempt: heavy {mh:.2}±{:.2}, light {ml:.2}±{:.2} (pred 3.00); per-attempt {th:.4}s/{tl:.4}s",
            vh.sqrt(), vl.sqrt());

        for light in [false, true] {
            let tag = format!("v3 full-sign {}", if light { "L" } else { "H" });
            let s = signer_with_key(p, a_seed(), &tag, light);
            let t0 = Instant::now();
            let proof = s.sign(b"v3 full-sign audit context", 400_000).unwrap();
            let dt = t0.elapsed().as_secs_f64();
            assert!(s.verify(&proof, b"v3 full-sign audit context"));
            eprintln!("[sca v3] full sign ({}): tries = {}, wall = {:.4}s", tag, proof.tries, dt);
        }
    }
}
