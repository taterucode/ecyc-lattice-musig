#![no_main]

/// lattice-musig v5.2 verification surface: an attacker-controlled
/// signature is 4096 z-coefficients + 1536 chamber words + a
/// challenge + a key image. `verify` must return a bool, never
/// panic — the bound check rejects, the chamber equation rejects,
/// and nothing in the decode path may overflow/underflow (debug
/// assertions + overflow checks are ON in cargo-fuzz builds).
use lattice_musig::*;
use libfuzzer_sys::fuzz_target;

/// Deterministic XOF from the fuzz input so every byte is used but
/// runs stay reproducible: BLAKE3 over the input, expanded to len.
fn stretch(data: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut ctr: u32 = 0;
    while out.len() < len {
        let mut h = blake3::Hasher::new();
        h.update(data);
        h.update(&ctr.to_le_bytes());
        let d = *h.finalize().as_bytes();
        let take = (len - out.len()).min(32);
        out.extend_from_slice(&d[..take]);
        ctr += 1;
    }
    out
}

fuzz_target!(|data: &[u8]| {
    // need at least a suite seed for the matrix
    if data.len() < 16 {
        return;
    }
    let a = ModuleA::from_epoch(&stretch(data, 32));

    // ---- attacker z: 4096 signed coefficients from the stream
    let zs = stretch(&data[1..], COEFS * 4);
    let mut z = [[0i64; D]; L];
    for idx in 0..COEFS {
        // wide signed values: exercise both the bound-reject path and
        // in-bound values (shift so ~half the range is inside ±M_FINAL)
        let raw = u32::from_le_bytes(zs[idx * 4..idx * 4 + 4].try_into().unwrap());
        z[idx / D][idx % D] = (raw as i64) % (4 * M_FINAL + 1) - 2 * M_FINAL;
    }

    // ---- attacker R_agg: 1536 chamber words
    let rs = stretch(&data[2..], S * D * 2);
    let mut r_agg = [[0u16; D]; S];
    for idx in 0..S * D {
        r_agg[idx / D][idx % D] = u16::from_le_bytes(
            rs[idx * 2..idx * 2 + 2].try_into().unwrap());
    }

    // ---- challenge from a random-weight ternary draw (attacker may
    // commit to any challenge the hash could produce)
    let cs = stretch(&data[3..], COEFS);
    let mut c = [0i64; D];
    let mut placed = 0usize;
    for (k, b) in cs.iter().enumerate() {
        if placed >= CHAL_WEIGHT { break; }
        if b % 3 != 0 {
            c[k % D] = if b % 2 == 0 { 1 } else { -1 };
            placed += 1;
        }
    }

    // ---- key image: attacker-chosen (the rogue-key surface)
    let ps = stretch(&data[4..], S * L * D);  // 4 B/coef, S*L*D/4 writes
    let mut p = [[0i64; D]; S];
    for r in 0..S {
        for idx in 0..L * D / 4 {
            let raw = u32::from_le_bytes(
                ps[(r * L * D / 4 + idx) * 4..(r * L * D / 4 + idx) * 4 + 4]
                    .try_into().unwrap());
            p[r][(idx * 7) % D] = (raw % (Q1 as u32)) as i64;
        }
    }

    // ---- THE assertion surface: verify must not panic
    let _ok = verify(&a, &z, &r_agg, &c, &p);

    // ---- subset aggregation over an arbitrary bitmap (rogue sets):
    // direct attacker-chosen images (keygen is NOT part of the
    // attacker-facing verify surface; skipping it keeps execs fast)
    let all_pks: Vec<Image> = (0..4)
        .map(|i| {
            let seed = stretch(&[data[i % data.len()], i as u8], 32);
            let k = masks_from_seed(&seed, 1, BETA);
            a.image(&k[0])
        })
        .collect();
    for bm in 0u8..=15u8 {
        let _p_s = subset_pk_from_bitmap(bm, &all_pks);
    }

    // ---- PoP verification with attacker transcript (must not panic)
    let p_i = &all_pks[0];
    let pt = stretch(&data[5..], 64);
    let c_pop = pop_challenge(b"fuzz-epoch", 0, p_i, &pt);
    // an all-zero z_pop with chambers of the zero image (the zeroed
    // PoP attack shape) and arbitrary derived pairs
    let z_pop = [[0i64; D]; L];
    let mut r_pop = [[0u16; D]; S];
    let img0 = a.image(&z_pop);
    let ch0 = chambers(&img0);
    for r in 0..S { r_pop[r] = ch0[r]; }
    let _ = pop_verify(&a, p_i, &pt, &r_pop, &z_pop, b"fuzz-epoch", 0);

    // ---- masks + HD derivation with arbitrary seeds (stream walkers)
    let mseed = stretch(&data[6..], 32);
    let _masks = masks_from_seed(&mseed, 2, BETA);
    let (p2, dx) = hd_derive(&a, p_i, &pt);
    // hd public consistency: image of (secret + dx) == derived P'
    let mut x2 = [[0i64; D]; L];
    for j in 0..L { for d in 0..D { x2[j][d] = 1; } }
    x2[0][0] = 0; // a ternary-ish key for the consistency check
    let img_x = a.image(&x2);
    let (p_hd, dx_hd) = hd_derive(&a, &img_x, &pt);
    let mut x_plus = x2;
    for j in 0..L { for d in 0..D { x_plus[j][d] += dx_hd[j][d]; } }
    let img_hd = a.image(&x_plus);
    for r in 0..S {
        for d in 0..D {
            assert_eq!(img_hd[r][d] % Q1, p_hd[r][d] % Q1,
                "HD public derivation must be consistent");
        }
    }
    let _ = (p2, c_pop);
});
