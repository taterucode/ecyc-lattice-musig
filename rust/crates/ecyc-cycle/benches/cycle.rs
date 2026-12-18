use criterion::{black_box, criterion_group, criterion_main, Criterion};
use ecyc_cycle::*;
use ecyc_ring::*;

fn a_seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in b"ECycSIS bench matrix seed 32B!!".iter().enumerate() {
        s[i] = *b;
    }
    s
}

fn signer(p: &'static RingParams, tag: &str) -> Signer {
    let mut key_seed = [0u8; 32];
    for (i, b) in format!("ECycSIS bench {tag} key").bytes().take(32).enumerate() {
        key_seed[i] = b;
    }
    Signer::new(p, a_seed(), key_seed)
}

fn bench_rejection_attempt(c: &mut Criterion) {
    // One rejection-sampling attempt: R = A·y (precomputed NTT of A) +
    // z = y + c·x.  The full sign cost is this × (1/p_acc) ≈ ×2638
    // (p_acc = (1-2w/(2B+1))^{ℓd} ≈ 3.79e-4 for the shipped parameters).
    let s = signer(&PARAMS_Q1, "attempt");
    let mut rng = Prng::new(b"bench attempt rng");
    c.bench_function("sign_one_attempt (R=A·y + z=y+c·x)", |b| {
        b.iter(|| {
            let y = rng.mask();
            let r = s.fast_a.mat_vec(&reduce_vec(&y, Q1));
            let r_hi = core::array::from_fn(|v| high_bits_poly(&r[v], &PARAMS_Q1));
            let c = derive_challenge(DOMAIN_PROVE, &s.a_seed, &s.pk, &r_hi, b"bench");
            let mut z = y;
            for u in 0..L {
                let cx = ternary_mul_sparse_exact(&c, &s.x[u]);
                for k in 0..256 {
                    z[u][k] += cx[k];
                }
            }
            z[0][0]
        })
    });
}

fn bench_verify(c: &mut Criterion) {
    let s = signer(&PARAMS_Q1, "verify");
    let proof = s.sign(b"bench context", 500_000).expect("sign");
    c.bench_function("verify_same_ring (q1)", |b| {
        b.iter(|| s.verify(black_box(&proof), b"bench context"))
    });
    let w = export_witness(&s.a, &s.a_seed, &s.pk, &proof, b"bench context", &PARAMS_Q1).unwrap();
    c.bench_function("export_witness (exact-Z lifter)", |b| {
        b.iter(|| {
            export_witness(black_box(&s.a), &s.a_seed, &s.pk, black_box(&proof), b"bench context", &PARAMS_Q1)
                .map(|_| ())
                .unwrap()
        })
    });
    c.bench_function("verify_in_crt_companion (i128 NTT)", |b| {
        b.iter(|| {
            verify_in_crt_companion(
                black_box(&s.a), &s.a_seed, &s.pk, black_box(&proof), black_box(&w),
                b"bench context", &PARAMS_Q1,
            )
        })
    });
}

fn bench_full_sign(c: &mut Criterion) {
    // Full proof incl. rejection sampling (~1.5-3 s on a typical core):
    // small sample count.
    let mut group = c.benchmark_group("full-sign");
    group.sample_size(10);
    group.measurement_time(std::time::Duration::from_secs(30));
    let s = signer(&PARAMS_Q1, "full");
    group.bench_function("sign_full_q1 (rejection incl.)", |b| {
        b.iter(|| s.sign(b"bench full sign", 500_000).map(|p| p.tries).unwrap())
    });
    group.finish();
}

criterion_group!(benches, bench_rejection_attempt, bench_verify, bench_full_sign);
criterion_main!(benches);
