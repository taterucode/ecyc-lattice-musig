//! # ecyc-node — production HTTP node for ECyc-SIS
//!
//! * `GET  /health` → `{"status":"ok","ring_degree":256,"q1":...,"q2":...}`
//! * `POST /v1/cycle/prove` → sign a proof in one ring (`"ring": 1 | 2`) with
//!   the node's deterministic demo signer; returns the self-contained
//!   transcript (`a_seed`, `pk`, `r_hi`, `z`) for external verification.
//! * `POST /v1/cycle/verify` → verify a submitted transcript: same-ring
//!   chamber check + the sound CRT-companion check (exact-Z witness lift).
//! * `POST /v1/cycle/prove-and-verify` → a full `R_{q1} → R_{q2} → R_{q1}`
//!   2-cycle round trip (prove in each ring, verify same-ring AND in the
//!   sound CRT companion), with per-step microsecond timings and exact
//!   proof/witness byte sizes.
//! * `POST /v1/obf/compile` → compile a depth-2 threshold policy (hidden
//!   gates, frozen public key) and return its id/fingerprint.
//! * `POST /v1/obf/eval` → evaluate + verify an input against a compiled
//!   policy (fires the top gate or not).
//! * `GET  /metrics` → Prometheus text exposition.
//! * `GET  /` → the interactive web demo; `GET /pkg/*` serves the WASM
//!   package built by gate 4 (`wasm-pack`), if present.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use ecyc_cycle::{
    export_witness, sample_matrix, verify_in_crt_companion, verify_same_ring, RingSisProof, Signer,
};
use ecyc_obf::ObfPolicy;
use ecyc_ring::{sizes, B, D, L, S, W, PARAMS_Q1, PARAMS_Q2, Q1, Q2};

// ---------------------------------------------------------------- metrics

#[derive(Default)]
struct Metrics {
    health_checks: AtomicU64,
    cycle_roundtrips: AtomicU64,
    cycle_proofs: AtomicU64,
    cycle_verifies: AtomicU64,
    obf_compiles: AtomicU64,
    obf_evals: AtomicU64,
    http_requests: AtomicU64,
    cycle_micros_total: AtomicU64,
    obf_eval_micros_total: AtomicU64,
}

impl Metrics {
    fn expose(&self) -> String {
        let mut s = String::new();
        s.push_str("# HELP ecyc_http_requests_total Total HTTP requests.\n");
        s.push_str("# TYPE ecyc_http_requests_total counter\n");
        s.push_str(&format!(
            "ecyc_http_requests_total {}\n",
            self.http_requests.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP ecyc_cycle_roundtrips_total Full 2-cycle round trips executed.\n");
        s.push_str("# TYPE ecyc_cycle_roundtrips_total counter\n");
        s.push_str(&format!(
            "ecyc_cycle_roundtrips_total {}\n",
            self.cycle_roundtrips.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP ecyc_cycle_proofs_total Proofs produced by POST /v1/cycle/prove.\n");
        s.push_str("# TYPE ecyc_cycle_proofs_total counter\n");
        s.push_str(&format!(
            "ecyc_cycle_proofs_total {}\n",
            self.cycle_proofs.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP ecyc_cycle_verifies_total Transcript verifications by POST /v1/cycle/verify.\n");
        s.push_str("# TYPE ecyc_cycle_verifies_total counter\n");
        s.push_str(&format!(
            "ecyc_cycle_verifies_total {}\n",
            self.cycle_verifies.load(Ordering::Relaxed)
        ));
        s.push_str(
            "# HELP ecyc_cycle_microseconds_total Cumulative 2-cycle CPU time in microseconds.\n",
        );
        s.push_str("# TYPE ecyc_cycle_microseconds_total counter\n");
        s.push_str(&format!(
            "ecyc_cycle_microseconds_total {}\n",
            self.cycle_micros_total.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP ecyc_obf_compiles_total Obfuscated policies compiled.\n");
        s.push_str("# TYPE ecyc_obf_compiles_total counter\n");
        s.push_str(&format!(
            "ecyc_obf_compiles_total {}\n",
            self.obf_compiles.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP ecyc_obf_evals_total Depth-2 evaluations served.\n");
        s.push_str("# TYPE ecyc_obf_evals_total counter\n");
        s.push_str(&format!(
            "ecyc_obf_evals_total {}\n",
            self.obf_evals.load(Ordering::Relaxed)
        ));
        s.push_str("# HELP ecyc_obf_eval_microseconds_total Depth-2 evaluation CPU time.\n");
        s.push_str("# TYPE ecyc_obf_eval_microseconds_total counter\n");
        s.push_str(&format!(
            "ecyc_obf_eval_microseconds_total {}\n",
            self.obf_eval_micros_total.load(Ordering::Relaxed)
        ));
        s
    }
}

#[derive(Clone)]
struct AppState {
    policies: Arc<Mutex<HashMap<String, Arc<ObfPolicy>>>>,
    metrics: Arc<Metrics>,
}

// ---------------------------------------------------------------- types

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    ring_degree: usize,
    q1: i64,
    q2: i64,
    crt_companion: i128,
    chamber_buckets_ring1: i64,
    chamber_buckets_ring2: i64,
    lean_theorems: [&'static str; 5],
}

#[derive(Deserialize, Default)]
struct CycleRequest {
    #[serde(default)]
    context: Option<String>,
}

/// `POST /v1/cycle/prove` — sign in one ring with the node's deterministic
/// demo signer and return the full self-contained transcript. The transcript
/// carries no secret: `a_seed` defines the public matrix, `pk` the public
/// key, `r_hi` the chamber commitment, `z` the response.
#[derive(Deserialize, Default)]
struct ProveRequest {
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    ring: Option<u8>,
    #[serde(default)]
    max_tries: Option<u32>,
}

#[derive(Serialize)]
struct ProveResponse {
    ok: bool,
    context: String,
    ring: u8,
    q: i64,
    a_seed: String,
    pk: Vec<Vec<i64>>,
    r_hi: Vec<Vec<i64>>,
    z: Vec<Vec<i64>>,
    sign_us: u128,
    sign_tries: u32,
    z_bytes: usize,
    self_verify_ok: bool,
}

/// `POST /v1/cycle/verify` — verify a transcript produced by
/// `/v1/cycle/prove` (or any compatible client): strict shape/range
/// validation (400 on malformed input), then the same-ring chamber check
/// and the sound CRT-companion check.
#[derive(Deserialize)]
struct VerifyRequest {
    context: String,
    ring: u8,
    a_seed: String,
    pk: Vec<Vec<i64>>,
    r_hi: Vec<Vec<i64>>,
    z: Vec<Vec<i64>>,
}

#[derive(Serialize)]
struct VerifyResponse {
    ok: bool,
    ring: u8,
    q: i64,
    same_ring_ok: bool,
    witness_exported: bool,
    crt_companion_ok: bool,
    verify_us: u128,
    crt_companion_us: u128,
}

#[derive(Serialize)]
struct RingStepReport {
    ring: &'static str,
    q: i64,
    sign_us: u128,
    sign_tries: u32,
    verify_same_ring_us: u128,
    same_ring_ok: bool,
    export_witness_us: u128,
    verify_crt_companion_us: u128,
    crt_companion_ok: bool,
}

#[derive(Serialize)]
struct CycleResponse {
    ok: bool,
    context: String,
    steps: Vec<RingStepReport>,
    total_us: u128,
    proof_z_bytes: usize,
    r_hi_bytes_ring1: usize,
    r_hi_bytes_ring2: usize,
    r0_bytes_ring1: usize,
    quotient_bytes: usize,
    public_key_bytes: usize,
    challenge_entropy_bits: f64,
    capacity_margin_bits: f64,
}

#[derive(Deserialize)]
struct CompileRequest {
    gate_thresholds: Vec<i64>,
    top_threshold: i64,
    #[serde(default)]
    seed: Option<String>,
}

#[derive(Serialize)]
struct CompileResponse {
    policy_id: String,
    num_gates: usize,
    top_threshold: i64,
    compile_ms: u128,
}

#[derive(Deserialize)]
struct EvalRequest {
    policy_id: String,
    input: Vec<i64>,
    #[serde(default)]
    context: Option<String>,
}

#[derive(Serialize)]
struct EvalResponse {
    policy_id: String,
    top_gate: bool,
    fired_count: i64,
    num_gates: usize,
    evaluate_us: u128,
    verify_us: u128,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorResponse { error: msg.into() })).into_response()
}

// ------------------------------------------------------------- handlers

async fn health(State(st): State<AppState>) -> Response {
    st.metrics.http_requests.fetch_add(1, Ordering::Relaxed);
    st.metrics.health_checks.fetch_add(1, Ordering::Relaxed);
    Json(HealthResponse {
        status: "ok",
        ring_degree: D,
        q1: Q1,
        q2: Q2,
        crt_companion: (Q1 as i128) * (Q2 as i128),
        chamber_buckets_ring1: (Q1 - 1) / (1 << 19),
        chamber_buckets_ring2: (Q2 - 1) / (1 << 14),
        lean_theorems: [
            "ChamberUniqueness.chamber_decomposition_unique",
            "ChamberUniqueness.chamber_value_no_wrap",
            "TwoCycleSoundness.zero_wrap_integer_lift",
            "TwoCycleSoundness.two_cycle_soundness_1_to_2",
            "TwoCycleSoundness.two_cycle_soundness_crt_locked",
        ],
    })
    .into_response()
}

fn run_cycle_roundtrip(context: &str) -> Result<CycleResponse, String> {
    let t_total = Instant::now();
    let ctx = context.as_bytes();
    let mut steps = Vec::new();
    let sz = sizes();
    for (p, ring) in [(&PARAMS_Q1, "ring1"), (&PARAMS_Q2, "ring2")] {
        let mut key_seed = [0u8; 32];
        for (i, b) in format!("ECycSIS node {ring} signer key").bytes().take(32).enumerate() {
            key_seed[i] = b;
        }
        let signer = Signer::new(
            p,
            {
                let mut s = [0u8; 32];
                for (i, b) in b"ECycSIS node 2-cycle matrix seed".iter().enumerate() {
                    s[i] = *b;
                }
                s
            },
            key_seed,
        );
        let t = Instant::now();
        let proof = signer.sign(ctx, 500_000).map_err(|e| e.to_string())?;
        let sign_us = t.elapsed().as_micros();
        let t = Instant::now();
        let same_ok = signer.verify(&proof, ctx);
        let verify_us = t.elapsed().as_micros();
        let t = Instant::now();
        let w = export_witness(&signer.a, &signer.a_seed, &signer.pk, &proof, ctx, p)
            .map_err(|e| e.to_string())?;
        let export_us = t.elapsed().as_micros();
        let t = Instant::now();
        let crt_ok = verify_in_crt_companion(
            &signer.a, &signer.a_seed, &signer.pk, &proof, &w, ctx, p,
        );
        let crt_us = t.elapsed().as_micros();
        steps.push(RingStepReport {
            ring,
            q: p.q,
            sign_us,
            sign_tries: proof.tries,
            verify_same_ring_us: verify_us,
            same_ring_ok: same_ok,
            export_witness_us: export_us,
            verify_crt_companion_us: crt_us,
            crt_companion_ok: crt_ok,
        });
    }
    let ok = steps.iter().all(|s| s.same_ring_ok && s.crt_companion_ok);
    Ok(CycleResponse {
        ok,
        context: context.to_string(),
        steps,
        total_us: t_total.elapsed().as_micros(),
        proof_z_bytes: sz.z_bytes,
        r_hi_bytes_ring1: sz.r_hi_bytes_ring1,
        r_hi_bytes_ring2: sz.r_hi_bytes_ring2,
        r0_bytes_ring1: sz.r0_bytes_ring1,
        quotient_bytes: sz.quotient_bytes,
        public_key_bytes: sz.public_key_bytes,
        challenge_entropy_bits: sz.challenge_entropy_bits,
        capacity_margin_bits: sz.capacity_margin_bits,
    })
}

async fn cycle_prove_and_verify(
    State(st): State<AppState>,
    body: Option<Json<CycleRequest>>,
) -> Response {
    st.metrics.http_requests.fetch_add(1, Ordering::Relaxed);
    let context = body
        .and_then(|Json(r)| r.context)
        .unwrap_or_else(|| "ecyc-sis live 2-cycle round trip".to_string());
    let metrics = st.metrics.clone();
    let res = tokio::task::spawn_blocking(move || {
        let t = Instant::now();
        let out = run_cycle_roundtrip(&context);
        metrics
            .cycle_micros_total
            .fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
        out
    })
    .await;
    match res {
        Ok(Ok(cycle)) => {
            st.metrics.cycle_roundtrips.fetch_add(1, Ordering::Relaxed);
            Json(cycle).into_response()
        }
        Ok(Err(e)) => err(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "worker panicked"),
    }
}

// ------------------------------------------------- prove / verify (v1)

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex_decode32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (b[2 * i] as char).to_digit(16)?;
        let lo = (b[2 * i + 1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Deterministic demo signer for one ring (ring 1 or 2). The key is public
/// knowledge by construction — this endpoint exists to hand clients a
/// well-formed transcript to verify, not to hold secrets.
fn node_signer(ring: u8) -> Result<(&'static ecyc_ring::RingParams, Signer), String> {
    let p = match ring {
        1 => &PARAMS_Q1,
        2 => &PARAMS_Q2,
        _ => return Err("ring must be 1 or 2".to_string()),
    };
    let mut key_seed = [0u8; 32];
    for (i, b) in format!("ECycSIS node ring{ring} prove key").bytes().take(32).enumerate() {
        key_seed[i] = b;
    }
    let mut a_seed = [0u8; 32];
    for (i, b) in b"ECycSIS node 2-cycle matrix seed".iter().enumerate() {
        a_seed[i] = *b;
    }
    Ok((p, Signer::new(p, a_seed, key_seed)))
}

async fn cycle_prove(State(st): State<AppState>, body: Option<Json<ProveRequest>>) -> Response {
    st.metrics.http_requests.fetch_add(1, Ordering::Relaxed);
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let ring = req.ring.unwrap_or(1);
    let context = req
        .context
        .unwrap_or_else(|| "ecyc-sis live proof".to_string());
    let (p, signer) = match node_signer(ring) {
        Ok(x) => x,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };
    let max_tries = req.max_tries.unwrap_or(500_000).clamp(1, 2_000_000);
    let metrics = st.metrics.clone();
    let ctx = context.clone();
    let res = tokio::task::spawn_blocking(move || {
        let t = Instant::now();
        let proof = signer.sign(ctx.as_bytes(), max_tries)?;
        let sign_us = t.elapsed().as_micros();
        metrics
            .cycle_micros_total
            .fetch_add(sign_us as u64, Ordering::Relaxed);
        let self_verify_ok = signer.verify(&proof, ctx.as_bytes());
        Ok::<_, &'static str>((signer, proof, self_verify_ok, sign_us))
    })
    .await;
    let (signer, proof, self_verify_ok, sign_us) = match res {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "worker panicked"),
    };
    st.metrics.cycle_proofs.fetch_add(1, Ordering::Relaxed);
    let sz = sizes();
    Json(ProveResponse {
        ok: self_verify_ok,
        context,
        ring,
        q: p.q,
        a_seed: hex_encode(&signer.a_seed),
        pk: signer.pk.iter().map(|poly| poly.to_vec()).collect(),
        r_hi: proof.r_hi.iter().map(|poly| poly.to_vec()).collect(),
        z: proof.z.iter().map(|poly| poly.to_vec()).collect(),
        sign_us,
        sign_tries: proof.tries,
        z_bytes: sz.z_bytes,
        self_verify_ok,
    })
    .into_response()
}

async fn cycle_verify(State(st): State<AppState>, Json(req): Json<VerifyRequest>) -> Response {
    st.metrics.http_requests.fetch_add(1, Ordering::Relaxed);
    if req.ring != 1 && req.ring != 2 {
        return err(StatusCode::BAD_REQUEST, "ring must be 1 or 2");
    }
    let p = if req.ring == 1 { &PARAMS_Q1 } else { &PARAMS_Q2 };
    // Strict shape + range validation before any lattice arithmetic.
    if req.pk.len() != S || req.r_hi.len() != S || req.z.len() != L {
        return err(
            StatusCode::BAD_REQUEST,
            format!("shape: pk/r_hi need {S} polys, z needs {L} polys (got {}/{}/{})", req.pk.len(), req.r_hi.len(), req.z.len()),
        );
    }
    for poly in req.pk.iter().chain(req.r_hi.iter()) {
        if poly.len() != D {
            return err(StatusCode::BAD_REQUEST, format!("shape: every polynomial needs exactly {D} coefficients"));
        }
    }
    for poly in &req.z {
        if poly.len() != D {
            return err(StatusCode::BAD_REQUEST, format!("shape: every polynomial needs exactly {D} coefficients"));
        }
    }
    let box_bound = B - W as i64;
    for (i, poly) in req.pk.iter().enumerate() {
        for (j, &v) in poly.iter().enumerate() {
            if !(0..p.q).contains(&v) {
                return err(StatusCode::BAD_REQUEST, format!("pk[{i}][{j}]={v} outside [0, q)"));
            }
        }
    }
    // R_hi lives in [0, M] — the E4 gap bucket M is legitimate.
    let m_max = p.m_buckets as i64;
    for (i, poly) in req.r_hi.iter().enumerate() {
        for (j, &v) in poly.iter().enumerate() {
            if !(0..=m_max).contains(&v) {
                return err(StatusCode::BAD_REQUEST, format!("r_hi[{i}][{j}]={v} outside [0, {m_max}]"));
            }
        }
    }
    for (i, poly) in req.z.iter().enumerate() {
        for (j, &v) in poly.iter().enumerate() {
            if v.abs() > box_bound {
                return err(StatusCode::BAD_REQUEST, format!("z[{i}][{j}]={v} violates ||z||_inf <= B-W = {box_bound}"));
            }
        }
    }
    let Some(a_seed) = hex_decode32(&req.a_seed) else {
        return err(StatusCode::BAD_REQUEST, "a_seed must be 64 hex characters");
    };

    // Reconstruct the public matrix, transcript and run both verifiers.
    let mut pk = [[0i64; D]; S];
    for (dst, src) in pk.iter_mut().zip(req.pk.iter()) {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d = *s;
        }
    }
    let mut r_hi = [[0i64; D]; S];
    for (dst, src) in r_hi.iter_mut().zip(req.r_hi.iter()) {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d = *s;
        }
    }
    let mut z = [[0i64; D]; L];
    for (dst, src) in z.iter_mut().zip(req.z.iter()) {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d = *s;
        }
    }
    let proof = RingSisProof { r_hi, z, tries: 0 };
    let a = sample_matrix(&a_seed, p.q);
    let ctx = req.context.clone();
    let metrics = st.metrics.clone();
    let res = tokio::task::spawn_blocking(move || {
        let t = Instant::now();
        let same_ring_ok = verify_same_ring(&a, &a_seed, &pk, &proof, ctx.as_bytes(), p);
        let verify_us = t.elapsed().as_micros();
        let t = Instant::now();
        let w = export_witness(&a, &a_seed, &pk, &proof, ctx.as_bytes(), p);
        let crt_companion_ok = match &w {
            Ok(w) => verify_in_crt_companion(&a, &a_seed, &pk, &proof, w, ctx.as_bytes(), p),
            Err(_) => false,
        };
        let crt_us = t.elapsed().as_micros();
        metrics.cycle_micros_total.fetch_add(verify_us as u64, Ordering::Relaxed);
        (same_ring_ok, w.is_ok(), crt_companion_ok, verify_us, crt_us)
    })
    .await;
    match res {
        Ok((same_ring_ok, witness_exported, crt_companion_ok, verify_us, crt_companion_us)) => {
            st.metrics.cycle_verifies.fetch_add(1, Ordering::Relaxed);
            Json(VerifyResponse {
                ok: same_ring_ok && crt_companion_ok,
                ring: req.ring,
                q: p.q,
                same_ring_ok,
                witness_exported,
                crt_companion_ok,
                verify_us,
                crt_companion_us,
            })
            .into_response()
        }
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "worker panicked"),
    }
}

async fn obf_compile(
    State(st): State<AppState>,
    Json(req): Json<CompileRequest>,
) -> Response {
    st.metrics.http_requests.fetch_add(1, Ordering::Relaxed);
    if req.gate_thresholds.is_empty() || req.gate_thresholds.len() > 16 {
        return err(StatusCode::BAD_REQUEST, "gate_thresholds must contain 1..=16 entries");
    }
    let t = Instant::now();
    let policy = ObfPolicy::compile(
        {
            let mut s = [0u8; 32];
            for (i, b) in b"ECycSIS obf node matrix seed".iter().enumerate() {
                s[i] = *b;
            }
            s
        },
        req.seed.as_deref().unwrap_or("ecyc-sis default policy seed").as_bytes(),
        &req.gate_thresholds,
        req.top_threshold,
    );
    let compile_ms = t.elapsed().as_millis();
    let (id, num_gates, top) = (policy.policy_id.clone(), policy.gates.len(), policy.top_threshold);
    st.policies
        .lock()
        .expect("policy map")
        .insert(id.clone(), Arc::new(policy));
    st.metrics.obf_compiles.fetch_add(1, Ordering::Relaxed);
    Json(CompileResponse { policy_id: id, num_gates, top_threshold: top, compile_ms }).into_response()
}

async fn obf_eval(State(st): State<AppState>, Json(req): Json<EvalRequest>) -> Response {
    st.metrics.http_requests.fetch_add(1, Ordering::Relaxed);
    if req.input.len() != D {
        return err(
            StatusCode::BAD_REQUEST,
            format!("input must have exactly {D} coefficients (got {})", req.input.len()),
        );
    }
    let mut input = [0i64; D];
    input.copy_from_slice(&req.input);
    let policy = st
        .policies
        .lock()
        .expect("policy map")
        .get(&req.policy_id)
        .cloned();
    let policy = match policy {
        Some(p) => p,
        None => return err(StatusCode::NOT_FOUND, "unknown policy_id (compile first)"),
    };
    let context = req.context.unwrap_or_default();
    let metrics = st.metrics.clone();
    let res = tokio::task::spawn_blocking(move || {
        let t = Instant::now();
        let ev = policy
            .evaluate(&input, context.as_bytes(), 200_000)
            .map_err(|e| e.to_string())?;
        let evaluate_us = t.elapsed().as_micros();
        let t = Instant::now();
        let (top_gate, fired_count) = policy
            .verify(&ev, &input, context.as_bytes())
            .map_err(|e| e.to_string())?;
        let verify_us = t.elapsed().as_micros();
        Ok::<_, String>((
            EvalResponse {
                policy_id: policy.policy_id.clone(),
                top_gate,
                fired_count,
                num_gates: policy.gates.len(),
                evaluate_us,
                verify_us,
            },
            evaluate_us + verify_us,
        ))
    })
    .await;
    match res {
        Ok(Ok((resp, micros))) => {
            metrics
                .obf_eval_micros_total
                .fetch_add(micros as u64, Ordering::Relaxed);
            metrics.obf_evals.fetch_add(1, Ordering::Relaxed);
            Json(resp).into_response()
        }
        Ok(Err(e)) => err(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "worker panicked"),
    }
}

async fn metrics(State(st): State<AppState>) -> Response {
    st.metrics.http_requests.fetch_add(1, Ordering::Relaxed);
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], st.metrics.expose()).into_response()
}

async fn index() -> Html<&'static str> {
    Html(include_str!("../../../../deploy/web-demo/index.html"))
}

/// Serve the WASM package (built by gate 4) from the web-demo directory at
/// runtime; graceful 404 with instructions if it has not been built.
async fn pkg(Path(rest): Path<String>) -> Response {
    // Default to the repo's web-demo resolved at build time (absolute, so
    // the route works no matter the launch directory); ECYC_WEB_DIR
    // overrides — e.g. /var/www/web-demo inside the Docker image.
    let web_dir = std::env::var("ECYC_WEB_DIR").unwrap_or_else(|_| {
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../../deploy/web-demo").to_string()
    });
    let safe: String = rest
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .collect();
    if safe.is_empty() {
        return err(StatusCode::NOT_FOUND, "not found");
    }
    let path = std::path::Path::new(&web_dir).join("pkg").join(&safe);
    match std::fs::read(&path) {
        Ok(bytes) => {
            let ct = if safe.ends_with(".js") {
                "application/javascript"
            } else if safe.ends_with(".wasm") {
                "application/wasm"
            } else if safe.ends_with(".json") {
                "application/json"
            } else {
                "application/octet-stream"
            };
            ([(header::CONTENT_TYPE, ct)], bytes).into_response()
        }
        Err(_) => err(
            StatusCode::NOT_FOUND,
            "WASM package not built — run gate 4: wasm-pack build --target web",
        ),
    }
}

// ---------------------------------------------------------------- app

fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/v1/cycle/prove-and-verify", post(cycle_prove_and_verify))
        .route("/v1/cycle/prove", post(cycle_prove))
        .route("/v1/cycle/verify", post(cycle_verify))
        .route("/v1/obf/compile", post(obf_compile))
        .route("/v1/obf/eval", post(obf_eval))
        .route("/pkg/{*rest}", get(pkg))
        .with_state(state)
}

fn main() {
    // `--healthcheck`: probe GET /health on the configured port and exit
    // 0 on HTTP 200, 1 otherwise (used by the Docker HEALTHCHECK and by
    // deploy/go-live.sh). Raw TCP — no HTTP client dependency.
    if std::env::args().any(|a| a == "--healthcheck") {
        let port: u16 = std::env::var("ECYC_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(8080);
        std::process::exit(healthcheck(port));
    }
    // Stack-hardened runtime: ring elements are [i64; 256] arrays and a
    // Signer carries ~0.5 MB of them, so blocking workers get 16 MiB stacks.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(16 * 1024 * 1024)
        .build()
        .expect("runtime");
    runtime.block_on(async_main());
}

/// Returns 0 iff `GET http://127.0.0.1:port/health` answers HTTP 200.
fn healthcheck(port: u16) -> i32 {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    if rt.block_on(healthcheck_ok(port)) {
        0
    } else {
        1
    }
}

async fn healthcheck_ok(port: u16) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
        return false;
    };
    let req =
        format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if s.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    let mut buf = Vec::new();
    if s.read_to_end(&mut buf).await.is_err() {
        return false;
    }
    let head = String::from_utf8_lossy(&buf);
    head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200")
}

async fn async_main() {
    let state = AppState {
        policies: Arc::new(Mutex::new(HashMap::new())),
        metrics: Arc::new(Metrics::default()),
    };
    let port: u16 = std::env::var("ECYC_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port))
        .await
        .expect("bind");
    eprintln!("ecyc-node listening on http://0.0.0.0:{port} (web demo at /)");
    axum::serve(listener, router(state)).await.expect("serve");
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_returns_200_with_locked_params() {
        let state = AppState {
            policies: Arc::new(Mutex::new(HashMap::new())),
            metrics: Arc::new(Metrics::default()),
        };
        let response = router(state)
            .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["status"], "ok");
        assert_eq!(v["ring_degree"], 256);
        assert_eq!(v["q1"], 2146959361);
        assert_eq!(v["q2"], 2146418689);
    }

    #[tokio::test]
    async fn full_2cycle_roundtrip_endpoint() {
        let state = AppState {
            policies: Arc::new(Mutex::new(HashMap::new())),
            metrics: Arc::new(Metrics::default()),
        };
        let response = router(state)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/cycle/prove-and-verify")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"context":"node test"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["ok"], true, "both ring steps must verify");
        assert_eq!(v["steps"].as_array().unwrap().len(), 2);
        eprintln!("2-cycle endpoint: {} µs total", v["total_us"]);
    }

    async fn post_json(
        app: axum::Router,
        uri: &str,
        body: String,
    ) -> (StatusCode, serde_json::Value) {
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, v)
    }

    #[tokio::test]
    async fn prove_then_verify_endpoint_roundtrip() {
        let state = AppState {
            policies: Arc::new(Mutex::new(HashMap::new())),
            metrics: Arc::new(Metrics::default()),
        };
        let app = router(state);
        // 1. prove in ring 1
        let (status, prove) = post_json(
            app.clone(),
            "/v1/cycle/prove",
            r#"{"context":"separate prove/verify endpoints","ring":1}"#.to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(prove["ok"], true, "proof must self-verify before serving");
        assert_eq!(prove["q"], 2146959361);
        assert_eq!(prove["a_seed"].as_str().unwrap().len(), 64);
        assert_eq!(prove["pk"].as_array().unwrap().len(), 2);
        assert_eq!(prove["z"].as_array().unwrap().len(), 42);
        // 2. feed the transcript straight back to /v1/cycle/verify
        let (status, verify) = post_json(app, "/v1/cycle/verify", prove.to_string()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(verify["same_ring_ok"], true, "same-ring chambers must match");
        assert_eq!(verify["witness_exported"], true);
        assert_eq!(verify["crt_companion_ok"], true, "CRT companion must certify");
        assert_eq!(verify["ok"], true);
        eprintln!("prove/verify: sign {} µs, verify {} µs", prove["sign_us"], verify["verify_us"]);
    }

    #[tokio::test]
    async fn verify_rejects_tampered_and_malformed_transcripts() {
        let state = AppState {
            policies: Arc::new(Mutex::new(HashMap::new())),
            metrics: Arc::new(Metrics::default()),
        };
        let app = router(state);
        // one honest transcript, tampered in three different ways
        let (_, base) = post_json(
            app.clone(),
            "/v1/cycle/prove",
            r#"{"context":"tamper test","ring":1}"#.to_string(),
        )
        .await;

        // tamper 1: bump one chamber index (stays in [0, M], so the FS
        // challenge changes → the chamber check must fail)
        let mut prove = base.clone();
        let old = prove["r_hi"][0][0].as_i64().unwrap();
        let m_max = (2146959361i64 - 1) / (1 << 19);
        prove["r_hi"][0][0] = serde_json::json!((old + 1) % (m_max + 1));
        let (status, verify) = post_json(app.clone(), "/v1/cycle/verify", prove.to_string()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(verify["ok"], false, "tampered transcript must not verify");
        assert_eq!(verify["same_ring_ok"], false);

        // tamper 2: bad ring
        let mut bad = base.clone();
        bad["ring"] = serde_json::json!(7);
        let (status, _) = post_json(app.clone(), "/v1/cycle/verify", bad.to_string()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // tamper 3: out-of-box z
        let mut bad2 = base;
        bad2["z"][0][0] = serde_json::json!(40000); // > B - W = 32744
        let (status, _) = post_json(app, "/v1/cycle/verify", bad2.to_string()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn healthcheck_probe_reports_200() {
        // serve the router on an ephemeral port and probe it exactly the
        // way the Docker HEALTHCHECK / go-live.sh does
        let state = AppState {
            policies: Arc::new(Mutex::new(HashMap::new())),
            metrics: Arc::new(Metrics::default()),
        };
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            axum::serve(listener, router(state)).await.unwrap();
        });
        // tiny settle window so the listener is accepting
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(healthcheck_ok(port).await, "probe must see HTTP 200 on /health");
        assert!(!healthcheck_ok(port + 1).await, "dead port must be reported as failure");
        server.abort();
    }

    #[tokio::test]
    async fn obf_compile_and_eval_endpoint() {
        let state = AppState {
            policies: Arc::new(Mutex::new(HashMap::new())),
            metrics: Arc::new(Metrics::default()),
        };
        let app = router(state.clone());
        let compile: serde_json::Value = {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/obf/compile")
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"gate_thresholds":[10,10,10],"top_threshold":2}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice(&bytes).unwrap()
        };
        let id = compile["policy_id"].as_str().unwrap().to_string();
        assert!(!id.is_empty());
        // input with two large coordinates → majority fires
        let input: Vec<i64> = (0..256)
            .map(|i| match i {
                0 | 1 => 15,
                2 => 3,
                _ => 0,
            })
            .collect();
        let body = serde_json::json!({"policy_id": id, "input": input}).to_string();
        let eval: serde_json::Value = {
            let resp = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/obf/eval")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice(&bytes).unwrap()
        };
        assert_eq!(eval["top_gate"], true, "2/3 majority must fire");
        assert_eq!(eval["fired_count"], 2);
        // bad input length → 400
        let state2 = state.clone();
        let bad = router(state2)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/obf/eval")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"policy_id":"x","input":[1,2,3]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn metrics_expose_and_index() {
        let state = AppState {
            policies: Arc::new(Mutex::new(HashMap::new())),
            metrics: Arc::new(Metrics::default()),
        };
        let app = router(state);
        let m = app
            .clone()
            .oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(m.status(), StatusCode::OK);
        let body = m.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("ecyc_cycle_roundtrips_total"));
        let i = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(i.status(), StatusCode::OK);
    }
}
