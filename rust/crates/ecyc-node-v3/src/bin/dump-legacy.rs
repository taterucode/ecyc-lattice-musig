//! Reconstruction certificate dumper: signs at the LEGACY (s=2, ℓ=42)
//! profile with the reconstructed ring + the surviving cycle engine,
//! emitting the same transcript schema the v2 node used. The pre-loss
//! C++ port (btc-port, compiled against the v2 parameters) must ACCEPT
//! these transcripts — certifying the ring reconstruction bit-exact
//! against the original implementation's outputs.

use std::time::Instant;

use ecyc_cycle::{Signer as LegacySigner};
use ecyc_ring::{PARAMS_Q1, PARAMS_Q2, D, L, S};
use serde::Serialize;

#[derive(Serialize)]
struct Transcript {
    ok: bool,
    context: String,
    ring: u8,
    q: i64,
    a_seed: String,
    pk: Vec<Vec<i64>>,
    r_hi: Vec<Vec<i64>>,
    z: Vec<Vec<i64>>,
    sign_us: u64,
    sign_tries: u32,
    z_bytes: usize,
    self_verify_ok: bool,
}

fn seed32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in s.bytes().take(32).enumerate() {
        out[i] = b;
    }
    out
}

fn to_rows<const N: usize>(a: &[[i64; D]; N]) -> Vec<Vec<i64>> {
    a.iter().map(|p| p.to_vec()).collect()
}

fn main() {
    let ring: u8 = std::env::args().nth(1).and_then(|r| r.parse().ok()).unwrap_or(1);
    let context = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "reconstruction certificate legacy (2x42)".to_string());
    let p = if ring == 2 { &PARAMS_Q2 } else { &PARAMS_Q1 };
    let s = LegacySigner::new(
        p,
        seed32("ECycSIS test matrix seed 32B!"),
        seed32("legacy reconstruction cert key AAAAAAAA"),
    );
    let t0 = Instant::now();
    let proof = s.sign(context.as_bytes(), 400_000).expect("legacy sign");
    let sign_us = t0.elapsed().as_micros() as u64;
    let self_verify_ok = s.verify(&proof, context.as_bytes());
    let tr = Transcript {
        ok: true,
        context,
        ring,
        q: p.q,
        a_seed: s.a_seed.iter().map(|b| format!("{:02x}", b)).collect(),
        pk: to_rows(&s.pk),
        r_hi: to_rows(&proof.r_hi),
        z: to_rows(&proof.z),
        sign_us,
        sign_tries: proof.tries,
        z_bytes: L * D * 16 / 8,
        self_verify_ok,
    };
    let _ = S; // legacy profile marker for the reader
    println!("{}", serde_json::to_string_pretty(&tr).expect("serialize"));
}
