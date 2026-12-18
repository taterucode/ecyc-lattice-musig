use criterion::{black_box, criterion_group, criterion_main, Criterion};
use ecyc_ring::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
}

fn bench_ntt(c: &mut Criterion) {
    let mut rng = Rng(0xBEEF);
    let mut a: Poly = [0i64; 256];
    for v in a.iter_mut() {
        *v = (rng.next() % Q1 as u64) as i64;
    }
    c.bench_function("ntt_256_fwd_q1", |b| {
        b.iter(|| {
            let mut x = black_box(a);
            ntt(&mut x, table_q1());
            x[0]
        })
    });
    c.bench_function("ntt_256_fwd+intt_q1", |b| {
        b.iter(|| {
            let mut x = black_box(a);
            ntt(&mut x, table_q1());
            intt(&mut x, table_q1());
            x[0]
        })
    });
    c.bench_function("ntt_256_fwd+intt_q2", |b| {
        b.iter(|| {
            let mut x = black_box(a);
            ntt(&mut x, table_q2());
            intt(&mut x, table_q2());
            x[0]
        })
    });
    let mut ac: PolyCrt = [0i128; 256];
    for v in ac.iter_mut() {
        *v = (rng.next() % Q_CRT as u64) as i128;
    }
    c.bench_function("ntt_256_fwd+intt_crt_i128", |b| {
        b.iter(|| {
            let mut x = black_box(ac);
            ntt(&mut x, table_crt());
            intt(&mut x, table_crt());
            x[0]
        })
    });
    c.bench_function("ntt_mul_256_q1 (a·b)", |b| {
        b.iter(|| ntt_mul(black_box(&a), black_box(&a), table_q1())[0])
    });
}

fn bench_barrett(c: &mut Criterion) {
    let ar = ArithI64 { q: Q1, barrett_magic: ((1u128 << 62) / Q1 as u128) as u64 };
    let mut rng = Rng(0xB2);
    c.bench_function("barrett_reduce_u64", |b| {
        b.iter(|| {
            let x = (rng.next() % (1u64 << 62)) | 1;
            ar.barrett(black_box(x))
        })
    });
}

fn bench_galois(c: &mut Criterion) {
    let mut rng = Rng(0x6A1);
    let mut a: Poly = [0i64; 256];
    for v in a.iter_mut() {
        *v = (rng.next() % Q1 as u64) as i64;
    }
    c.bench_function("galois_sigma_5 (zero mults)", |b| {
        b.iter(|| galois_automorphism(black_box(&a), 5)[0])
    });
}

fn bench_chamber(c: &mut Criterion) {
    let mut rng = Rng(0xC4A0);
    let mut a: Poly = [0i64; 256];
    for v in a.iter_mut() {
        *v = (rng.next() % Q1 as u64) as i64;
    }
    c.bench_function("high_bits_poly_256 (ring1)", |b| {
        b.iter(|| high_bits_poly(black_box(&a), &PARAMS_Q1)[0])
    });
}

criterion_group!(benches, bench_ntt, bench_barrett, bench_galois, bench_chamber);
criterion_main!(benches);
