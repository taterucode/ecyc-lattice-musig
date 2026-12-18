// dbg_range: v5.2 mask-range probe. Masks are uniform on the CLOSED
// interval [-(BOX+BETA), +(BOX+BETA)] (symmetric form, interval parity
// with SPEC/estimator/Lean); BETA = 24 (quorum mode).
fn main() {
    let a = lattice_musig::ModuleA::from_epoch(b"matrixA-epoch-2026");
    let seed = lattice_musig::hash32("dbg/secret", &[b"probe"]);
    let key = lattice_musig::quorum_keygen(&a, &seed, b"epoch-2026-seed");
    let mut mn = i64::MAX; let mut mx = i64::MIN;
    let mut out_lo = 0u64; let mut out_hi = 0u64;
    for m in &key.masks {
        for r in m { for &v in r {
            mn = mn.min(v); mx = mx.max(v);
            if v < -(320000 + 24) { out_lo += 1; }
            if v > (320000 + 24) { out_hi += 1; }
        } }
    }
    println!("min={mn} max={mx} n_lo={out_lo} n_hi={out_hi}");
    // expected: uniform over [-(BOX+BETA), +(BOX+BETA)] = [-320024, 320024]
    // (CLOSED symmetric interval, width 2*(BOX+BETA)+1 = 640049)
    println!("crate bound: [-(BOX+BETA), +(BOX+BETA)] = [-320024, 320024]");
    println!("crate BOX={} BETA={} SN_QUORUM={}",
        lattice_musig::BOX, lattice_musig::BETA, lattice_musig::SN_QUORUM);
    assert!(out_lo == 0 && out_hi == 0, "masks must stay in the closed interval");
    assert!(mn >= -(320000 + 24) && mx <= 320000 + 24);
    println!("OK: masks within [-(BOX+BETA), +(BOX+BETA)]");
}
