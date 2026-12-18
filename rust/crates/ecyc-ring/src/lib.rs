//! # ecyc-ring — coupled 2-cycle negacyclic rings, d = 256
//!
//! Implements the LOCKED mathematical specification (with the two errata of
//! the shipped build, see the repo README):
//!
//! * `R_{q_i} = Z_{q_i}[X]/(X^256 + 1)` with
//!   `q1 = 2146959361 = 2^31 - 2^19 + 1` and
//!   `q2 = 2146418689` (**corrected**: the locked 2146451457 factors as
//!   `3 · 1291 · 554209` and admits no 512th root of unity, so no
//!   negacyclic NTT exists over it), both `≡ 1 (mod 512) = (mod 2d)`.
//! * Chamber widths `α1 = 2^19 | (q1 - 1)` (M1 = 4095 buckets) and
//!   `α2 = 2^14 | (q2 - 1)` (M2 = 131007 buckets).
//! * **CRT companion ring** `R_Q` with `Q = q1·q2 ≈ 2^62`: the modulus for
//!   which the zero-wrap coupling law `q_other > 2(T_max + q_self + K_max·q_self)`
//!   actually holds (per-prime companions cannot satisfy it for any
//!   near-equal prime pair) — machine-certified in Lean
//!   (`TwoCycleSoundness.two_cycle_soundness_crt_locked`).
//! * O(d log d) in-place Cooley–Tukey forward / Gentleman–Sande inverse
//!   negacyclic NTTs over both `R_{q_i}` (stack `[i64; 256]`, constant-time
//!   Barrett reduction in the butterflies) and the CRT companion
//!   (`[i128; 256]`, plain reduction — 124-bit products fit i128).
//! * Twiddle tables in `OnceLock`, **self-verifying at build time**:
//!   primality of both moduli, `q ≡ 1 (mod 512)`, `ψ^256 ≡ -1`, and for the
//!   CRT table `ψ_crt ≡ -1` simultaneously mod `q1`, `q2` and `Q`.
//! * Zero-multiplication Galois automorphisms `σ_k : X ↦ X^k`
//!   (`k` odd — index permutation + sign flip, no multiplications).
//! * Canonical `HighBits_α / r_0` chamber decomposition exactly matching
//!   `ChamberUniqueness.lean` (uniqueness + no-wrap).
//!
//! No external dependencies (pure `core`/`std`).

use std::sync::OnceLock;

// ---------------------------------------------------------------- parameters

/// Cyclotomic degree: R = Z_q[X]/(X^d + 1), d = 256 (2d = 512).
pub const D: usize = 256;
/// Matrix rank (rows): s = 2.
pub const S: usize = 2;
/// Matrix columns: ℓ = 42 (capacity: 42·256·log2 3 ≈ 2^5274 > 2·256·log2 q ≈ 2^5120).
pub const L: usize = 42;
/// Sparse ternary challenge Hamming weight: w = 24.
pub const W: usize = 24;
/// Masking bound B = 2^15 = 32768 (see README erratum E2: the locked 1024
/// gives p_acc = (1 - 2w/(2B+1))^{ℓd} = e^{-254}; B = 2^15 gives p_acc
/// ≈ 3.79e-4 ≈ 1/2638 — real and runnable — while keeping the CRT zero-wrap
/// coupling law satisfied with ×1.52 margin).
pub const B: i64 = 1 << 15;
/// Single-party response bound: ‖z‖∞ ≤ B - w = 32744.
pub const B_RES: i64 = B - W as i64;
/// m-party aggregated bound: ‖z_agg‖∞ ≤ m·(B - w).
pub const M_PARTY_MAX: usize = 16;

/// Ring-1 prime: q1 = 2^31 - 2^19 + 1 (≡ 1 mod 512, α1 = 2^19 | q1 - 1).
pub const Q1: i64 = 2_146_959_361;
/// Ring-2 prime: **corrected** (locked 2146451457 = 3·1291·554209 is
/// composite).  q2' = q2 - 2·16384 keeps every structural property:
/// prime, ≡ 1 (mod 2^14), same 2^31 scale, α2 = 2^14 | q2 - 1.
pub const Q2: i64 = 2_146_418_689;
/// Chamber width of ring 1: α1 = 2^19.
pub const A1: i64 = 524_288;
/// Chamber width of ring 2: α2 = 2^14.
pub const A2: i64 = 16_384;
/// CRT companion modulus Q = q1·q2 ≈ 2^62 (fits i128 arithmetic with
/// 124-bit products inside butterflies).
pub const Q_CRT: i128 = (Q1 as i128) * (Q2 as i128);
/// Exact bound on |T| = |(A·z - c·P)_j| over Z for ring 1
/// (ℓ·d·(q-1)·(B-w) + w·(q-1)) — matches the Lean corollary literal.
pub const T_MAX_1: i128 = (L * D) as i128 * (Q1 - 1) as i128 * B_RES as i128
    + W as i128 * (Q1 - 1) as i128;
/// Exact bound on the integer quotient |k| for ring 1.
pub const K_MAX_1: i128 = T_MAX_1 / Q1 as i128 + 2;
/// Same for ring 2.
pub const T_MAX_2: i128 = (L * D) as i128 * (Q2 - 1) as i128 * B_RES as i128
    + W as i128 * (Q2 - 1) as i128;
pub const K_MAX_2: i128 = T_MAX_2 / Q2 as i128 + 2;

/// Static per-ring parameter bundle (modulus, chamber width, ψ).
#[derive(Clone, Copy, Debug)]
pub struct RingParams {
    pub q: i64,
    pub alpha: i64,
    pub m_buckets: i64, // M = (q - 1)/alpha
    pub psi: i64,      // primitive 512th root of unity mod q
}

/// Ring 1 parameters (ψ1 verified at table-build time: ψ1^256 ≡ -1 mod q1).
pub const PARAMS_Q1: RingParams = RingParams {
    q: Q1,
    alpha: A1,
    m_buckets: (Q1 - 1) / A1,
    psi: 436_526_392,
};

/// Ring 2 parameters (ψ2 verified at table-build time).
pub const PARAMS_Q2: RingParams = RingParams {
    q: Q2,
    alpha: A2,
    m_buckets: (Q2 - 1) / A2,
    psi: 1_746_576_308,
};

/// A ring element of R_q (coefficients in [0, q)), q < 2^31.
pub type Poly = [i64; D];
/// A ring element of the CRT companion ring R_Q, Q = q1·q2 < 2^62.
pub type PolyCrt = [i128; D];

// ------------------------------------------------------------ modular math

#[inline]
pub fn mod_pow(mut base: i128, mut exp: i128, modulus: i128) -> i128 {
    let mut res: i128 = 1;
    base = base.rem_euclid(modulus);
    while exp > 0 {
        if exp & 1 == 1 {
            res = (res * base).rem_euclid(modulus);
        }
        base = (base * base).rem_euclid(modulus);
        exp >>= 1;
    }
    res
}

/// Modular inverse via extended Euclid (works for composite moduli such as
/// Q = q1·q2 where Fermat does not apply).
pub fn inv_mod(a: i128, modulus: i128) -> i128 {
    let (mut old_r, mut r) = (a.rem_euclid(modulus), modulus);
    let (mut old_s, mut s) = (1i128, 0i128);
    while r != 0 {
        let q = old_r / r;
        (old_r, r) = (r, old_r - q * r);
        (old_s, s) = (s, old_s - q * s);
    }
    debug_assert_eq!(old_r, 1, "inverse of {a} mod {modulus} does not exist");
    old_s.rem_euclid(modulus)
}

/// Deterministic Miller-Rabin (witnesses sufficient far beyond 3.3e24).
pub fn is_prime(n: i128) -> bool {
    if n < 2 {
        return false;
    }
    for sp in [2i128, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41] {
        if n % sp == 0 {
            return n == sp;
        }
    }
    let mut d = n - 1;
    let mut r = 0;
    while d % 2 == 0 {
        d /= 2;
        r += 1;
    }
    'w: for a in [2i128, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41] {
        let mut x = mod_pow(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        for _ in 0..(r - 1) {
            x = (x * x).rem_euclid(n);
            if x == n - 1 {
                continue 'w;
            }
        }
        return false;
    }
    true
}

// ------------------------------------------------------------ NTT arithmetic

/// Per-modulus arithmetic for the generic negacyclic NTT: one implementation
/// of the butterflies, two instantiations (i64 + Barrett for q < 2^31;
/// i128 + plain reduction for the CRT companion < 2^62).
pub trait NttArith: Copy {
    type El: Copy + PartialEq + Default + std::fmt::Debug;
    fn zero() -> Self::El;
    fn one() -> Self::El;
    fn from_i64(v: i64) -> Self::El;
    fn to_i128(v: Self::El) -> i128;
    fn q(&self) -> i128;
    fn add(&self, a: Self::El, b: Self::El) -> Self::El;
    fn sub(&self, a: Self::El, b: Self::El) -> Self::El;
    /// Multiply two elements in [0, q) and reduce (Barrett / plain).
    fn mul(&self, a: Self::El, b: Self::El) -> Self::El;
    fn pow(&self, a: Self::El, exp: u64) -> Self::El {
        // binary exponentiation via mul
        let mut res = Self::one();
        let mut base = a;
        let mut e = exp;
        while e > 0 {
            if e & 1 == 1 {
                res = self.mul(res, base);
            }
            base = self.mul(base, base);
            e >>= 1;
        }
        res
    }
}

/// i64 arithmetic for q < 2^31 with **constant-time Barrett reduction**:
/// products fit 62 bits; the Barrett estimate leaves a remainder in
/// (-2q, 2q), corrected with exactly two conditional additions and two
/// conditional subtractions via `subtle`-style selects (no secret-dependent
/// branches — see ecyc-cycle for the secret-handling policy).
#[derive(Clone, Copy, Debug)]
pub struct ArithI64 {
    pub q: i64,
    /// floor(2^62 / q)
    pub barrett_magic: u64,
}

impl ArithI64 {
    /// Constant-time Barrett reduction of `x < 2^62` mod q (q < 2^31).
    ///
    /// `t = floor(floor(x/2^31)·floor(2^62/q) / 2^31)` satisfies `t ≤ x/q`
    /// exactly, and `x/q − t ≤ 3` (three quantization losses: the shift,
    /// the magic floor, the final floor), so `r = x − t·q ∈ [0, 3q)` —
    /// computed exactly in i128 (no wrap-around interpretation), then
    /// reduced with three branch-free conditional subtractions.
    #[inline]
    pub fn barrett(&self, x: u64) -> i64 {
        let t = ((x >> 31).wrapping_mul(self.barrett_magic)) >> 31;
        let r = (x as i128 - t as i128 * self.q as i128) as i64; // exact, [0, 3q)
        let q = self.q;
        let mut r2 = r;
        r2 -= q * ((r2 >= q) as i64); // [0, 2q)
        r2 -= q * ((r2 >= q) as i64); // [0, q)
        r2 -= q * ((r2 >= q) as i64); // safety margin (no-op at the bound)
        debug_assert!((0..q).contains(&r2));
        r2
    }
}

impl NttArith for ArithI64 {
    type El = i64;
    #[inline]
    fn zero() -> i64 {
        0
    }
    #[inline]
    fn one() -> i64 {
        1
    }
    #[inline]
    fn from_i64(v: i64) -> i64 {
        v
    }
    #[inline]
    fn to_i128(v: i64) -> i128 {
        v as i128
    }
    #[inline]
    fn q(&self) -> i128 {
        self.q as i128
    }
    #[inline]
    fn add(&self, a: i64, b: i64) -> i64 {
        let v = a + b; // < 2^32, no overflow in i64
        v - self.q * ((v >= self.q) as i64)
    }
    #[inline]
    fn sub(&self, a: i64, b: i64) -> i64 {
        let v = a - b; // > -2^32
        v + self.q * ((v < 0) as i64)
    }
    #[inline]
    fn mul(&self, a: i64, b: i64) -> i64 {
        debug_assert!((0..self.q).contains(&a) && (0..self.q).contains(&b));
        self.barrett((a as u64) * (b as u64))
    }
}

/// i128 arithmetic for the CRT companion modulus Q < 2^62 (products fit
/// 124 bits; plain `%` reduction — public data only).
#[derive(Clone, Copy, Debug)]
pub struct ArithI128 {
    pub q: i128,
}

impl NttArith for ArithI128 {
    type El = i128;
    #[inline]
    fn zero() -> i128 {
        0
    }
    #[inline]
    fn one() -> i128 {
        1
    }
    #[inline]
    fn from_i64(v: i64) -> i128 {
        v as i128
    }
    #[inline]
    fn to_i128(v: i128) -> i128 {
        v
    }
    #[inline]
    fn q(&self) -> i128 {
        self.q
    }
    #[inline]
    fn add(&self, a: i128, b: i128) -> i128 {
        (a + b).rem_euclid(self.q)
    }
    #[inline]
    fn sub(&self, a: i128, b: i128) -> i128 {
        (a - b).rem_euclid(self.q)
    }
    #[inline]
    fn mul(&self, a: i128, b: i128) -> i128 {
        (a * b).rem_euclid(self.q)
    }
}

// ------------------------------------------------------------ NTT tables

/// Self-verifying NTT table: bit-reversed twiddles for the Cooley–Tukey
/// forward transform (`fwd`) and the Gentleman–Sande inverse (`inv`),
/// plus `inv_d = d^{-1} mod q`.
pub struct NttTable256<A: NttArith> {
    pub arith: A,
    pub inv_d: A::El,
    pub fwd: [A::El; D], // fwd[i] = ψ^{brv8(i)}
    pub inv: [A::El; D], // inv[i] = ψ^{-brv8(i)}
}

#[inline]
fn bit_rev8(x: usize) -> usize {
    (x as u8).reverse_bits() as usize
}

fn build_table_i64(p: &RingParams) -> NttTable256<ArithI64> {
    let q = p.q as i128;
    // --- self-verification: the structure the whole engine relies on ---
    assert!(is_prime(q), "modulus {} is not prime", p.q);
    assert!(p.q % (2 * D as i64) == 1, "q must be ≡ 1 (mod 2d)");
    assert!((p.q - 1) % p.alpha == 0, "alpha must divide q - 1");
    let psi = p.psi as i128;
    assert_eq!(
        mod_pow(psi, D as i128, q),
        q - 1,
        "psi^d must be -1 (primitive 2d-th root of unity)"
    );
    let inv_psi = mod_pow(psi, q - 2, q);
    let inv_d = mod_pow(D as i128, q - 2, q);
    let arith = ArithI64 {
        q: p.q,
        barrett_magic: ((1u128 << 62) / p.q as u128) as u64,
    };
    let mut fwd = [0i64; D];
    let mut inv = [0i64; D];
    for i in 0..D {
        let rev = bit_rev8(i) as i128;
        fwd[i] = mod_pow(psi, rev, q) as i64;
        inv[i] = mod_pow(inv_psi, rev, q) as i64;
    }
    NttTable256 { arith, inv_d: inv_d as i64, fwd, inv }
}

fn build_table_crt() -> NttTable256<ArithI128> {
    let (q1, q2) = (Q1 as i128, Q2 as i128);
    // ψ_crt ≡ ψ1 (mod q1) and ≡ ψ2 (mod q2), by CRT reconstruction
    let psi1 = PARAMS_Q1.psi as i128;
    let psi2 = PARAMS_Q2.psi as i128;
    let diff = ((psi2 - psi1) * inv_mod(q1, q2)).rem_euclid(q2);
    let psi_crt = (psi1 + q1 * diff).rem_euclid(Q_CRT);
    // --- self-verification: ψ_crt is a primitive 512th root mod Q ---
    assert_eq!(
        mod_pow(psi_crt, D as i128, Q_CRT),
        Q_CRT - 1,
        "psi_crt^d must be -1 mod Q"
    );
    assert_eq!(mod_pow(psi_crt, D as i128, q1), q1 - 1);
    assert_eq!(mod_pow(psi_crt, D as i128, q2), q2 - 1);
    let arith = ArithI128 { q: Q_CRT };
    let inv_psi = inv_mod(psi_crt, Q_CRT);
    let inv_d = inv_mod(D as i128, Q_CRT);
    let mut fwd = [0i128; D];
    let mut inv = [0i128; D];
    for i in 0..D {
        let rev = bit_rev8(i) as i128;
        fwd[i] = mod_pow(psi_crt, rev, Q_CRT);
        inv[i] = mod_pow(inv_psi, rev, Q_CRT);
    }
    NttTable256 { arith, inv_d, fwd, inv }
}

/// Ring-1 twiddle table (built once, self-verified).
pub fn table_q1() -> &'static NttTable256<ArithI64> {
    static T: OnceLock<NttTable256<ArithI64>> = OnceLock::new();
    T.get_or_init(|| build_table_i64(&PARAMS_Q1))
}

/// Ring-2 twiddle table (built once, self-verified).
pub fn table_q2() -> &'static NttTable256<ArithI64> {
    static T: OnceLock<NttTable256<ArithI64>> = OnceLock::new();
    T.get_or_init(|| build_table_i64(&PARAMS_Q2))
}

/// CRT-companion twiddle table (built once, self-verified).
pub fn table_crt() -> &'static NttTable256<ArithI128> {
    static T: OnceLock<NttTable256<ArithI128>> = OnceLock::new();
    T.get_or_init(build_table_crt)
}

// ------------------------------------------------------------ transforms

/// In-place iterative **Cooley–Tukey** forward negacyclic NTT over
/// Z_q[X]/(X^256 + 1): evaluates at ψ^{1}, ψ^{3}, …, ψ^{2d-1} in
/// bit-reversed order.  O(d log d), zero heap allocations.
pub fn ntt<A: NttArith>(a: &mut [A::El; D], t: &NttTable256<A>) {
    let ar = &t.arith;
    let mut m = 1usize;
    let mut h = D / 2;
    while m < D {
        for i in 0..m {
            let s = t.fwd[m + i];
            let j1 = 2 * i * h;
            for j in j1..(j1 + h) {
                let u = a[j];
                let v = ar.mul(a[j + h], s);
                a[j] = ar.add(u, v);
                a[j + h] = ar.sub(u, v);
            }
        }
        m <<= 1;
        h >>= 1;
    }
}

/// In-place iterative **Gentleman–Sande** inverse negacyclic NTT (times
/// `d^{-1}`): undoes [`ntt`].
pub fn intt<A: NttArith>(a: &mut [A::El; D], t: &NttTable256<A>) {
    let ar = &t.arith;
    let mut h = 1usize;
    let mut m = D;
    while m > 1 {
        for i in 0..(m / 2) {
            let s = t.inv[m / 2 + i];
            let j1 = 2 * i * h;
            for j in j1..(j1 + h) {
                let u = a[j];
                let v = a[j + h];
                a[j] = ar.add(u, v);
                a[j + h] = ar.mul(ar.sub(u, v), s);
            }
        }
        h <<= 1;
        m >>= 1;
    }
    for coeff in a.iter_mut() {
        *coeff = ar.mul(*coeff, t.inv_d);
    }
}

/// Negacyclic product `a·b mod q` via NTT (transform-domain pointwise).
pub fn ntt_mul<A: NttArith>(
    a: &[A::El; D],
    b: &[A::El; D],
    t: &NttTable256<A>,
) -> [A::El; D] {
    let mut fa = *a;
    let mut fb = *b;
    ntt(&mut fa, t);
    ntt(&mut fb, t);
    let mut fc = [A::El::default(); D];
    for i in 0..D {
        fc[i] = t.arith.mul(fa[i], fb[i]);
    }
    intt(&mut fc, t);
    fc
}

/// Exact negacyclic product over **Z** (no mod-q reduction), coefficients
/// bounded by d·max|a|·max|b| — used by the cross-ring witness lifter.
pub fn poly_mul_exact_z(a: &[i64; D], b: &[i64; D]) -> [i128; D] {
    let mut res = [0i128; D];
    for i in 0..D {
        if a[i] == 0 {
            continue;
        }
        let ai = a[i] as i128;
        for j in 0..D {
            let idx = i + j;
            if idx < D {
                res[idx] += ai * b[j] as i128;
            } else {
                res[idx - D] -= ai * b[j] as i128; // X^d ≡ -1
            }
        }
    }
    res
}

/// Schoolbook negacyclic product mod q — the reference implementation the
/// NTT path is property-tested against (written straight from the
/// definition).
pub fn poly_mul_ref(a: &[i64; D], b: &[i64; D], q: i64) -> [i64; D] {
    let exact = poly_mul_exact_z(a, b);
    let mut res = [0i64; D];
    for i in 0..D {
        res[i] = exact[i].rem_euclid(q as i128) as i64;
    }
    res
}

/// Sparse-ternary × dense product `c·x mod q` in O(w·d): coefficient `k` of
/// `X^i·x` is `x_{k-i}` (no wrap, `k ≥ i`) or `-x_{k-i+d}` (wrap past `d`,
/// since `X^d = -1`) — for each nonzero challenge coefficient this is one
/// signed negacyclic shift: no multiplications.  The hot path for
/// `z = y + c·x`.
pub fn ternary_mul_sparse(c: &[i64; D], x: &[i64; D], q: i64) -> [i64; D] {
    let mut res = [0i64; D];
    for (i, &ci) in c.iter().enumerate() {
        if ci == 0 {
            continue;
        }
        for k in 0..D {
            let term = if k >= i { x[k - i] } else { -x[(k + D - i) % D] };
            res[k] = (res[k] as i128 + ci as i128 * term as i128)
                .rem_euclid(q as i128) as i64;
        }
    }
    res
}

/// Exact sparse-ternary × dense product over **Z** (no modular reduction):
/// `c·x` with `|coeff| ≤ w` — the honest `z = y + c·x` must be an exact
/// integer lift, so the response stays inside the box `‖z‖∞ ≤ B - w`.
pub fn ternary_mul_sparse_exact(c: &[i64; D], x: &[i64; D]) -> [i64; D] {
    let mut res = [0i64; D];
    for (i, &ci) in c.iter().enumerate() {
        if ci == 0 {
            continue;
        }
        for k in 0..D {
            let term = if k >= i { x[k - i] } else { -x[(k + D - i) % D] };
            res[k] += ci * term; // |ci·term| ≤ 1, ≤ w terms per coefficient
        }
    }
    res
}

// ------------------------------------------------------------ Galois σ_k

/// Galois automorphism `σ_k : X ↦ X^k` (k odd, coprime to 2d) over the
/// per-prime rings: a pure index permutation with sign flips — zero
/// multiplications.  σ_k(a·b) = σ_k(a)·σ_k(b).
pub fn galois_automorphism(a: &[i64; D], k: usize) -> [i64; D] {
    debug_assert!(k % 2 == 1);
    let mut out = [0i64; D];
    for i in 0..D {
        let exp = (i * k) % (2 * D);
        if exp < D {
            out[exp] = a[i];
        } else {
            out[exp - D] = -a[i];
        }
    }
    out
}

/// Same automorphism over the CRT companion ring.
pub fn galois_automorphism_crt(a: &[i128; D], k: usize) -> [i128; D] {
    debug_assert!(k % 2 == 1);
    let mut out = [0i128; D];
    for i in 0..D {
        let exp = (i * k) % (2 * D);
        if exp < D {
            out[exp] = a[i];
        } else {
            out[exp - D] = -a[i];
        }
    }
    out
}

// ------------------------------------------------------------ chambers

/// Canonical `HighBits_α` chamber decomposition of `x ∈ [0, q)`:
/// `x = r_hi·α + r_0` **exactly**, with `r_0 ∈ (-α/2, α/2]` and
/// `r_hi ∈ [0, M]` where `M = (q-1)/α`.
///
/// The core range is `r_hi ∈ [0, M-1]` (the Lean `ValidChamber`); the
/// single extended bucket `r_hi = M` (occurring with probability
/// `α/2q ≈ 2^-13` per coefficient, for residues `x ∈ (q-1-α/2, q-1]`)
/// carries `r_0 ∈ (-α/2, 0]`, reconstructs exactly to `x < q`, and is
/// unique by the same argument as `chamber_decomposition_unique` (the
/// proof only uses the `r_0` windows).  No wrap-around modulo `q` ever
/// occurs — this is what makes the exact-integer witness lifter sound.
pub fn decompose_chamber(x: i64, p: &RingParams) -> (i64, i64) {
    let mut r_0 = x.rem_euclid(p.alpha);
    if r_0 > p.alpha / 2 {
        r_0 -= p.alpha;
    }
    let r_hi = (x - r_0) / p.alpha; // exact: n·α + r_0 = x, n ∈ [0, M]
    (r_hi, r_0)
}

/// `HighBits_α` of a whole ring element.
pub fn high_bits_poly(v: &[i64; D], p: &RingParams) -> [i64; D] {
    let mut out = [0i64; D];
    for i in 0..D {
        out[i] = decompose_chamber(v[i], p).0;
    }
    out
}

// ------------------------------------------------------------ sizes

/// log2 of the challenge space C(256,24)·2^24 (≥ 2^128 required).
pub fn challenge_entropy_bits() -> f64 {
    let mut acc = 24.0f64; // 2^24 sign assignments
    for i in 0..W {
        acc += ((D - i) as f64 / (i + 1) as f64).log2();
    }
    acc
}

/// log2 of the kernel-collision capacity margin
/// `3^(ℓd) / q^(sd)` for ring 1 (the pigeonhole fiber bound of
/// `CollisionFiberCapacity.lean`; > 2^1169 for the shipped parameters).
pub fn capacity_margin_bits() -> f64 {
    (L * D) as f64 * 3.0f64.log2() - (S * D) as f64 * (Q1 as f64).log2()
}

/// Exact serialization sizes of the shipped parameter set (bytes).
pub struct Sizes {
    pub z_bytes: usize,            // response, |z| ≤ 32744 → 2 B/coeff
    pub r_hi_bytes_ring1: usize,   // r_hi < 4095 → 2 B/coeff
    pub r_hi_bytes_ring2: usize,   // r_hi < 131007 → 3 B/coeff
    pub r0_bytes_ring1: usize,     // |r_0| ≤ 2^18 → 3 B/coeff
    pub quotient_bytes: usize,     // |k| ≤ 352063513 → 4 B/coeff
    pub public_key_bytes: usize,   // q < 2^31 → 4 B/coeff
    pub challenge_entropy_bits: f64,
    pub capacity_margin_bits: f64,
}

/// The exact byte sizes of the shipped proof/witness formats.
pub fn sizes() -> Sizes {
    Sizes {
        z_bytes: L * D * 2,
        r_hi_bytes_ring1: S * D * 2,
        r_hi_bytes_ring2: S * D * 3,
        r0_bytes_ring1: S * D * 3,
        quotient_bytes: S * D * 4,
        public_key_bytes: S * D * 4,
        challenge_entropy_bits: challenge_entropy_bits(),
        capacity_margin_bits: capacity_margin_bits(),
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic splitmix64 for reproducible property tests.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
            z ^ (z >> 31)
        }
        fn gen_range(&mut self, lo: i64, hi: i64) -> i64 {
            lo + (self.next() % ((hi - lo + 1) as u64)) as i64
        }
        fn poly_modq(&mut self, q: i64) -> Poly {
            let mut p = [0i64; D];
            for c in p.iter_mut() {
                *c = (self.next() % q as u64) as i64;
            }
            p
        }
    }

    #[test]
    fn locked_primes_are_prime_and_structurally_sound() {
        assert!(is_prime(Q1 as i128), "q1 must be prime");
        assert!(is_prime(Q2 as i128), "q2 must be prime");
        assert!(Q1 % 512 == 1 && Q2 % 512 == 1);
        assert!((Q1 - 1) % A1 == 0 && (Q2 - 1) % A2 == 0);
        assert_eq!((Q1 - 1) / A1, 4095);
        assert_eq!((Q2 - 1) / A2, 131007);
        // the locked (composite!) q2 would have failed here — regression
        assert!(!is_prime(2_146_451_457i128));
        // capacity: ℓ·d·log2(3) > s·d·log2(q) for both rings
        assert!(capacity_margin_bits() > 1169.0);
        // challenge entropy C(256,24)·2^24 ≥ 2^128
        assert!(challenge_entropy_bits() >= 128.0);
    }

    #[test]
    fn psi_tables_self_verify_and_roundtrip() {
        for tbl in [table_q1(), table_q2()] {
            // psi^256 == -1 (checked at build; re-check from the table)
            let psi = tbl.fwd[1]; // brv(1) = 128 → ψ^128; ψ^128 squared = ψ^256
            let sq = tbl.arith.mul(psi, psi);
            assert_eq!(sq, tbl.arith.q as i64 - 1);
            // NTT roundtrip
            let mut rng = Rng(0xEC1C);
            for _ in 0..5 {
                let orig = rng.poly_modq(tbl.arith.q);
                let mut buf = orig;
                ntt(&mut buf, tbl);
                intt(&mut buf, tbl);
                assert_eq!(buf, orig, "NTT roundtrip failed for q={}", tbl.arith.q);
            }
        }
        // CRT table self-verifies at build; roundtrip:
        let mut rng = Rng(0xEC1C2);
        for _ in 0..3 {
            let mut orig = [0i128; D];
            for c in orig.iter_mut() {
                *c = (rng.next() % Q_CRT as u64) as i128;
            }
            let mut buf = orig;
            ntt(&mut buf, table_crt());
            intt(&mut buf, table_crt());
            assert_eq!(buf, orig, "CRT NTT roundtrip failed");
        }
    }

    #[test]
    fn ntt_mul_equals_schoolbook_both_rings_and_crt() {
        let mut rng = Rng(0x5EED);
        for _ in 0..3 {
            for tbl in [table_q1(), table_q2()] {
                let a = rng.poly_modq(tbl.arith.q);
                let b = rng.poly_modq(tbl.arith.q);
                assert_eq!(ntt_mul(&a, &b, tbl), poly_mul_ref(&a, &b, tbl.arith.q));
            }
            // CRT zero-wrap property (the heart of the companion ring):
            // A ∈ [0, q1), z ∈ [-(B-w), B-w] → the exact integer product
            // coefficient |T| < Q/2, so mod-Q NTT arithmetic recovers the
            // EXACT signed integer with zero wrap-around.
            let a = rng.poly_modq(Q1);
            let mut z = [0i64; D];
            for c in z.iter_mut() {
                *c = rng.gen_range(-B_RES, B_RES);
            }
            let want = poly_mul_exact_z(&a, &z);
            let ac: PolyCrt = a.map(|v| v as i128);
            let zc: PolyCrt = z.map(|v| (v as i128).rem_euclid(Q_CRT));
            let got = ntt_mul(&ac, &zc, table_crt());
            for i in 0..D {
                let centered = if got[i] > Q_CRT / 2 { got[i] - Q_CRT } else { got[i] };
                assert_eq!(centered, want[i], "CRT zero-wrap failed at {i}");
            }
        }
    }

    #[test]
    fn barrett_reduction_matches_modulo() {
        let mut rng = Rng(0xBA22);
        for ar in [
            ArithI64 { q: Q1, barrett_magic: ((1u128 << 62) / Q1 as u128) as u64 },
            ArithI64 { q: Q2, barrett_magic: ((1u128 << 62) / Q2 as u128) as u64 },
        ] {
            for _ in 0..10_000 {
                let x = rng.next() % (1u64 << 62);
                let want = (x % ar.q as u64) as i64;
                assert_eq!(ar.barrett(x), want);
            }
        }
    }

    #[test]
    fn sparse_ternary_path_equals_schoolbook() {
        let mut rng = Rng(0x7E3);
        let q = Q1;
        let a = rng.poly_modq(q);
        // random sparse ternary c (weight 24)
        let mut c = [0i64; D];
        let mut placed = 0;
        while placed < W {
            let idx = (rng.next() % D as u64) as usize;
            if c[idx] == 0 {
                c[idx] = if rng.next() & 1 == 0 { 1 } else { -1 };
                placed += 1;
            }
        }
        let cf: Poly = c.map(|v| v.rem_euclid(q));
        assert_eq!(ternary_mul_sparse(&c, &a, q), poly_mul_ref(&cf, &a, q));
        // the exact integer path matches the modular path reduced mod q;
        // |(c·a)_k| ≤ w·max|a| = 24·q for the uniform test input
        // (≤ w = 24 when the right operand is ternary, as in signing)
        let exact = ternary_mul_sparse_exact(&c, &a);
        assert_eq!(exact.map(|v| v.rem_euclid(q)), poly_mul_ref(&cf, &a, q));
        assert!(exact.iter().all(|&v| v.abs() <= W as i64 * q));
    }

    #[test]
    fn chamber_decomposition_is_canonical_and_unique() {
        let mut rng = Rng(0xC4A0);
        for p in [&PARAMS_Q1, &PARAMS_Q2] {
            for _ in 0..5_000 {
                let x = (rng.next() % p.q as u64) as i64;
                let (r_hi, r_0) = decompose_chamber(x, p);
                // ranges: the Lean ValidChamber core [0, M-1], plus the
                // extended gap bucket r_hi = M (x ∈ (q-1-α/2, q-1])
                assert!((0..=p.m_buckets).contains(&r_hi));
                assert!(-p.alpha / 2 < r_0 && r_0 <= p.alpha / 2);
                if r_hi == p.m_buckets {
                    assert!(r_0 <= 0, "gap bucket must carry r_0 ≤ 0");
                }
                // the reconstruction is EXACT for every residue — no
                // modular wrap anywhere (this is what makes the exact-Z
                // witness lifter sound)
                assert_eq!(r_hi * p.alpha + r_0, x);
                // idempotence: decompose(x) is its own fixed point
                assert_eq!(decompose_chamber(x, p), (r_hi, r_0));
            }
            // the gap bucket is actually reachable (~α/2q ≈ 2^-13/sample)
            let mut saw_gap = false;
            for _ in 0..400_000 {
                let x = (rng.next() % p.q as u64) as i64;
                if x > p.q - 1 - p.alpha / 2 && decompose_chamber(x, p).0 == p.m_buckets {
                    saw_gap = true;
                    break;
                }
            }
            assert!(saw_gap, "gap bucket must be reachable");
        }
    }

    #[test]
    fn galois_automorphisms_are_multiplicative_and_involutive() {
        let mut rng = Rng(0x6A1);
        let q = Q1;
        for k in [3usize, 5, 251] {
            let a = rng.poly_modq(q);
            let b = rng.poly_modq(q);
            let ab = poly_mul_ref(&a, &b, q);
            // σ_k(a·b) = σ_k(a)·σ_k(b) mod q
            let lhs = galois_automorphism(&ab, k).map(|v| v.rem_euclid(q));
            let sa = galois_automorphism(&a, k).map(|v| v.rem_euclid(q));
            let sb = galois_automorphism(&b, k).map(|v| v.rem_euclid(q));
            let rhs = poly_mul_ref(&sa, &sb, q);
            assert_eq!(lhs, rhs, "σ_{k} must be a ring automorphism");
            // CRT variant agrees mod q1
            let ac: PolyCrt = a.map(|v| v as i128);
            let sac = galois_automorphism_crt(&ac, k);
            for i in 0..D {
                assert_eq!((sac[i].rem_euclid(q as i128)) as i64, sa[i]);
            }
        }
    }
}

// ============================================================================
// v3 SIGNATURE PROFILE (added 2026-12-10, SECURITY_ESTIMATES.md §8)
//
// The 2026-12-10 estimator audit priced the legacy (S×L = 2×42) profile's
// per-ring rewind forgery at 2^88.5 classical / ≈2^81 quantum under the
// attacker-favorable LGSA model — below the 128-bit bar. The signature
// profile moves to (s, ℓ) = (3, 16) (column-to-row ratio 5:1): every
// audited forgery surface clears the bar (rewind ≥ 2^167.6 cl / 2^158 qu,
// direct ≥ 2^191.3, CRT companion and ternary key recovery infeasible
// in-model), the kernel fiber becomes EMPTY (3^(ℓd)/q^(sd) = 2^-17316: no
// ternary kernel vectors exist generically), and the CRT zero-wrap
// coupling-law margin GROWS from ×1.52 to ×4.0 (T_max shrinks with ℓ).
//
// Everything above this line is the ORIGINAL v2 ring, verbatim (recovered
// from the daemonless build context after the 2026-12-10 workspace
// incident); the additions below only ADD the v3 constants and checks —
// they change no existing behavior.
// ============================================================================

/// Signature v3 profile: module rows s = 3.
pub const SIG_S: usize = 3;
/// Signature v3 profile: module columns ℓ = 16 (ratio 5:1).
pub const SIG_L: usize = 16;
/// v3 |T| bound, ring 1: ℓ₃·d·(q-1)·(B-w) + w·(q-1).
pub const SIG_T_MAX_1: i128 = (SIG_L * D) as i128 * (Q1 - 1) as i128 * B_RES as i128
    + W as i128 * (Q1 - 1) as i128;
pub const SIG_K_MAX_1: i128 = SIG_T_MAX_1 / Q1 as i128 + 2;
/// v3 |T| bound, ring 2.
pub const SIG_T_MAX_2: i128 = (SIG_L * D) as i128 * (Q2 - 1) as i128 * B_RES as i128
    + W as i128 * (Q2 - 1) as i128;
pub const SIG_K_MAX_2: i128 = SIG_T_MAX_2 / Q2 as i128 + 2;

/// log2 kernel-collision capacity `3^(ℓd)/q^(sd)` at an arbitrary profile
/// (positive = abundant fiber — the legacy/obfuscator regime; negative =
/// empty fiber — the v3 signature regime, where no ternary kernel
/// vectors exist generically).
pub fn fiber_capacity_bits(s: usize, l: usize) -> f64 {
    (l * D) as f64 * 3.0f64.log2() - (s * D) as f64 * (Q1 as f64).log2()
}

/// Executable check of the Lean zero-wrap coupling law
/// `Q > 2(T_max + q_self + K_max·q_self)` for a profile's ℓ: returns the
/// margin ratio (> 1 means the law holds).  Legacy (ℓ = 42): ≈ 1.52;
/// signature v3 (ℓ = 16): ≈ 4.0.
pub fn crt_zero_wrap_margin(l: usize) -> f64 {
    let margin = |q: i64| -> f64 {
        let t_max = (l * D) as i128 * (q - 1) as i128 * B_RES as i128
            + W as i128 * (q - 1) as i128;
        let k_max = t_max / q as i128 + 2;
        let bound = 2 * (t_max + q as i128 + k_max * q as i128);
        Q_CRT as f64 / bound as f64
    };
    margin(Q1).min(margin(Q2))
}

#[cfg(test)]
mod tests_v3_profile {
    use super::*;

    #[test]
    fn v3_profile_bounds_and_coupling_law() {
        // the v3 bounds are strictly tighter than legacy (ℓ shrinks)
        assert!(SIG_T_MAX_1 < T_MAX_1 && SIG_T_MAX_2 < T_MAX_2);
        assert!(SIG_K_MAX_1 < K_MAX_1 && SIG_K_MAX_2 < K_MAX_2);
        // zero-wrap coupling law holds at BOTH profiles, with the v3
        // margin strictly larger (the Lean law, checked executably;
        // Lean re-certification of the recovered sources: §8 record)
        let legacy = crt_zero_wrap_margin(L);
        let v3 = crt_zero_wrap_margin(SIG_L);
        assert!((1.45..1.60).contains(&legacy), "legacy margin {legacy}");
        assert!((3.5..4.5).contains(&v3), "v3 margin {v3}");
        assert!(v3 > legacy);
        // fiber: legacy abundant (obfuscator hiding), v3 EMPTY
        assert!(fiber_capacity_bits(S, L) > 1169.0);
        assert!(fiber_capacity_bits(SIG_S, SIG_L) < -17_000.0);
        // challenge entropy is profile-independent and above the bar
        assert!(challenge_entropy_bits() >= 128.0);
    }
}
