use criterion::{black_box, criterion_group, criterion_main, Criterion};
use ecyc_obf::ObfPolicy;
use ecyc_ring::D;

fn a_seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in b"ECycSIS obf bench seed 32B...".iter().enumerate() {
        s[i] = *b;
    }
    s
}

fn bench_obf(c: &mut Criterion) {
    let mut group = c.benchmark_group("obf");
    group.sample_size(10);
    group.measurement_time(std::time::Duration::from_secs(20));

    group.bench_function("compile_3gate_policy", |b| {
        b.iter(|| ObfPolicy::compile(a_seed(), b"bench policy", &[10, 10, 10], 2).policy_id)
    });

    let pol = ObfPolicy::compile(a_seed(), b"bench policy", &[10, 10, 10], 2);
    let mut input = [0i64; D];
    input[0] = 15;
    input[1] = 15;
    input[2] = 3;
    group.bench_function("evaluate+verify_depth2_3gates", |b| {
        b.iter(|| {
            let ev = pol.evaluate(black_box(&input), b"bench", 200_000).unwrap();
            pol.verify(&ev, black_box(&input), b"bench").unwrap()
        })
    });
    group.finish();
}

criterion_group!(benches, bench_obf);
criterion_main!(benches);
