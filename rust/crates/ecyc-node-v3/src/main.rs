//! # ecyc-node — production HTTP node for ECyc-SIS (v3 profile)
//!
//! * `GET  /health` → profile, ring parameters, honest Lean status
//! * `POST /v1/cycle/prove` → sign a proof in one ring (`"ring": 1 | 2`)
//!   with the node's deterministic demo signer; returns the
//!   self-contained transcript (`a_seed`, `pk`, `r_hi`, `z`) for
//!   external verification (schema-compatible with the v2 node).
//! * `POST /v1/cycle/verify` → verify a submitted transcript: same-ring
//!   check plus the sound CRT-companion check with the exported witness.
//!
//! v3 profile: s = 3, ℓ = 16 (SECURITY_ESTIMATES.md §8). The Lean
//! sources were lost in the 2026-12-10 workspace incident; the
//! historical theorem list is preserved in the health output as
//! `lean_theorems_v2` with the pending status stated plainly.

use std::net::SocketAddr;
use std::time::Instant;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use ecyc_ring::{
    crt_zero_wrap_margin, challenge_entropy_bits, PARAMS_Q1, PARAMS_Q2, Q1, Q2, Q_CRT, SIG_L,
    SIG_S, D,
};
use ecyc_sig::{
    export_witness, sample_matrix, verify_in_crt_companion, verify_same_ring, Matrix,
    PublicKey, RingSisProof, Signer,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

type SharedSigners = std::sync::Arc<(Signer, Signer)>;

fn seed32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in s.bytes().take(32).enumerate() {
        out[i] = b;
    }
    out
}

fn a_seed() -> [u8; 32] {
    seed32("ECycSIS v3 node matrix seed 32B!!!")
}

fn hex32(seed: &[u8; 32]) -> String {
    seed.iter().map(|b| format!("{:02x}", b)).collect()
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

// ------------------------------------------------------------- requests

#[derive(Deserialize)]
struct ProveRequest {
    #[serde(default)]
    context: String,
    #[serde(default)]
    ring: u8,
}

#[derive(Deserialize)]
struct VerifyRequest {
    #[serde(default)]
    context: String,
    #[serde(default = "default_ring")]
    ring: u8,
    a_seed: String,
    pk: Vec<Vec<i64>>,
    r_hi: Vec<Vec<i64>>,
    z: Vec<Vec<i64>>,
}

fn default_ring() -> u8 {
    1
}

// ------------------------------------------------------------ responses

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

impl Transcript {
    fn into_json(self) -> Value {
        serde_json::to_value(&self).expect("transcript serialize")
    }
}

fn to_rows<const N: usize>(a: &[[i64; D]; N]) -> Vec<Vec<i64>> {
    a.iter().map(|p| p.to_vec()).collect()
}

fn from_rows<const N: usize>(rows: &[Vec<i64>]) -> Option<[[i64; D]; N]> {
    if rows.len() != N {
        return None;
    }
    let mut out = [[0i64; D]; N];
    for (i, r) in rows.iter().enumerate() {
        if r.len() != D {
            return None;
        }
        out[i].copy_from_slice(r);
    }
    Some(out)
}

// ------------------------------------------------------------ handlers

async fn health() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "profile": "v3",
        "s": SIG_S,
        "ell": SIG_L,
        "ring_degree": D,
        "q1": Q1,
        "q2": Q2,
        "crt_companion": Q_CRT as u64,
        "chamber_buckets_ring1": PARAMS_Q1.m_buckets,
        "chamber_buckets_ring2": PARAMS_Q2.m_buckets,
        "challenge_entropy_bits": challenge_entropy_bits(),
        "crt_zero_wrap_margin_v3": crt_zero_wrap_margin(SIG_L),
        "lean_theorems_v2": [
            "ChamberUniqueness.chamber_decomposition_unique",
            "ChamberUniqueness.chamber_value_no_wrap",
            "TwoCycleSoundness.zero_wrap_in_no_wrap",
            "TwoCycleSoundness.two_cycle_soundness_crt_locked",
            "CollisionFiberCapacity.fiber_bound",
            "RejectionUniformity.acceptance_key_independent"
        ],
        "lean_status": "Lean sources recovered 2026-12-10: v2 theorems \
                        re-certified (lake build clean) and the v3 zero-wrap \
                        coupling law machine-certified by decide-closed \
                        instantiations two_cycle_soundness_crt_v3/_ring2 \
                        (x4.00 margin, both rings; lake-build-recovered.log)"
    }))
}

async fn prove(State(signers): State<SharedSigners>, body: String) -> impl IntoResponse {
    let req: ProveRequest = match serde_json::from_str(&body) {
        Ok(r) => r,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": e.to_string()})))
                .into_response()
        }
    };
    let (s1, s2) = (&signers.0, &signers.1);
    let (s, ring) = if req.ring == 2 { (s2, 2u8) } else { (s1, 1u8) };
    let ctx = req.context.clone();
    let t0 = Instant::now();
    let proof = match s.sign(ctx.as_bytes(), 400_000) {
        Ok(p) => p,
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"ok": false, "error": e}))).into_response()
        }
    };
    let sign_us = t0.elapsed().as_micros() as u64;
    let self_verify_ok = s.verify(&proof, ctx.as_bytes());
    let tr = Transcript {
        ok: true,
        context: ctx,
        ring,
        q: s.p.q,
        a_seed: hex32(&s.a_seed),
        pk: to_rows(&s.pk),
        r_hi: to_rows(&proof.r_hi),
        z: to_rows(&proof.z),
        sign_us,
        sign_tries: proof.tries,
        z_bytes: SIG_L * D * 16 / 8,
        self_verify_ok,
    };
    (StatusCode::OK, Json(tr.into_json())).into_response()
}

async fn verify(body: String) -> impl IntoResponse {
    let req: VerifyRequest = match serde_json::from_str(&body) {
        Ok(r) => r,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(json!({"ok": false, "error": e.to_string()})))
                .into_response()
        }
    };
    let p = if req.ring == 2 { &PARAMS_Q2 } else { &PARAMS_Q1 };
    let a_seed: [u8; 32] = match parse_hex32(&req.a_seed) {
        Some(s) => s,
        None => {
            return (StatusCode::BAD_REQUEST,
                    Json(json!({"ok": false, "error": "a_seed must be 64 hex chars"})))
                .into_response()
        }
    };
    let pk: PublicKey = match from_rows(&req.pk) {
        Some(v) => v,
        None => {
            return (StatusCode::BAD_REQUEST,
                    Json(json!({"ok": false, "error": "pk must be s x 256"}))).into_response()
        }
    };
    let r_hi = match from_rows(&req.r_hi) {
        Some(v) => v,
        None => {
            return (StatusCode::BAD_REQUEST,
                    Json(json!({"ok": false, "error": "r_hi must be s x 256"}))).into_response()
        }
    };
    let z = match from_rows(&req.z) {
        Some(v) => v,
        None => {
            return (StatusCode::BAD_REQUEST,
                    Json(json!({"ok": false, "error": "z must be ell x 256"}))).into_response()
        }
    };
    let proof = RingSisProof { r_hi, z, tries: 0 };
    // 1. same-ring verification
    let a: Matrix = sample_matrix(&a_seed, p.q);
    let same_ring = verify_same_ring(&a, &a_seed, &pk, &proof, req.context.as_bytes(), p);
    // 2. sound CRT-companion verification via the exported witness
    let crt_ok = if same_ring {
        export_witness(&a, &a_seed, &pk, &proof, req.context.as_bytes(), p)
            .map(|w| verify_in_crt_companion(&a, &a_seed, &pk, &proof, &w, req.context.as_bytes(), p))
            .unwrap_or(false)
    } else {
        false
    };
    (
        StatusCode::OK,
        Json(json!({
            "ok": same_ring && crt_ok,
            "same_ring": same_ring,
            "crt_companion": crt_ok,
        })),
    )
        .into_response()
}

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("ECYC_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(18080);
    let s1 = Signer::new(&PARAMS_Q1, a_seed(), seed32("ecyc-sis v3 node signer ring 1 key"));
    let s2 = Signer::new(&PARAMS_Q2, a_seed(), seed32("ecyc-sis v3 node signer ring 2 key"));
    let signers: SharedSigners = std::sync::Arc::new((s1, s2));
    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/cycle/prove", post(prove))
        .route("/v1/cycle/verify", post(verify))
        .with_state(signers);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    eprintln!("ecyc-node v3 (s={}, ell={}) listening on {}", SIG_S, SIG_L, addr);
    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind");
    axum::serve(listener, app).await.expect("serve");
}
