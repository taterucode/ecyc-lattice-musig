//! # ecyc-wasm — browser/mobile bindings for ECyc-SIS
//!
//! Exposes the same functionality as the HTTP node with a JSON-string API
//! (parse with `JSON.parse` on the JS side — keeps the wasm dependency
//! surface minimal):
//!
//! * [`health_json`] — the locked parameter set.
//! * [`cycle_prove_and_verify`] — the full `R_{q1} → R_{q2} → R_{q1}`
//!   2-cycle round trip inside the browser (rejection sampling is real:
//!   expect a few seconds).
//! * [`obf_compile`] / [`obf_eval`] — depth-2 threshold policy compile +
//!   evaluate/verify (the compiled policy lives in a thread-local).
//! * [`proof_sizes_json`] — exact byte sizes of every serialized object.
//!
//! Note: `cargo build` of this crate for the host is only used to typecheck
//! it; the shipped artifact is built by
//! `wasm-pack build --target web --out-dir ../../../deploy/web-demo/pkg`.

use std::cell::RefCell;
use std::time::Instant;
use wasm_bindgen::prelude::*;

use ecyc_cycle::{export_witness, verify_in_crt_companion, Signer};
use ecyc_obf::ObfPolicy;
use ecyc_ring::{D, PARAMS_Q1, PARAMS_Q2, Q1, Q2, sizes};

fn a_seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in b"ECycSIS wasm 2-cycle matrix see".iter().enumerate() {
        s[i] = *b;
    }
    s
}

#[wasm_bindgen]
pub fn health_json() -> String {
    serde_json::json!({
        "status": "ok",
        "ring_degree": D,
        "q1": Q1,
        "q2": Q2,
        "crt_companion": (Q1 as i128) * (Q2 as i128),
        "lean_theorems": [
            "ChamberUniqueness.chamber_decomposition_unique",
            "TwoCycleSoundness.two_cycle_soundness_crt_locked",
            "CollisionFiberCapacity.capacity_pigeonhole_collision",
            "SliceLowerBound.obfuscated_slice_lower_bound"
        ]
    })
    .to_string()
}

#[wasm_bindgen]
pub fn proof_sizes_json() -> String {
    let s = sizes();
    serde_json::json!({
        "z_bytes": s.z_bytes,
        "r_hi_bytes_ring1": s.r_hi_bytes_ring1,
        "r_hi_bytes_ring2": s.r_hi_bytes_ring2,
        "r0_bytes_ring1": s.r0_bytes_ring1,
        "quotient_bytes": s.quotient_bytes,
        "public_key_bytes": s.public_key_bytes,
        "challenge_entropy_bits": s.challenge_entropy_bits,
        "capacity_margin_bits": s.capacity_margin_bits
    })
    .to_string()
}

/// Full 2-cycle round trip: prove in both rings, verify same-ring and in
/// the sound CRT companion.  Runs entirely inside the browser.
#[wasm_bindgen]
pub fn cycle_prove_and_verify() -> Result<String, JsError> {
    let t_total = Instant::now();
    let ctx = b"wasm 2-cycle";
    let mut steps = Vec::new();
    for (p, ring) in [(&PARAMS_Q1, "ring1"), (&PARAMS_Q2, "ring2")] {
        let mut key_seed = [0u8; 32];
        for (i, b) in format!("ECycSIS wasm {ring} signer key").bytes().take(32).enumerate() {
            key_seed[i] = b;
        }
        let signer = Signer::new(p, a_seed(), key_seed);
        let t = Instant::now();
        let proof = signer.sign(ctx, 500_000).map_err(|e| JsError::new(e))?;
        let sign_us = t.elapsed().as_micros();
        let t = Instant::now();
        let same_ok = signer.verify(&proof, ctx);
        let verify_us = t.elapsed().as_micros();
        let t = Instant::now();
        let w = export_witness(&signer.a, &signer.a_seed, &signer.pk, &proof, ctx, p)
            .map_err(JsError::new)?;
        let export_us = t.elapsed().as_micros();
        let t = Instant::now();
        let crt_ok =
            verify_in_crt_companion(&signer.a, &signer.a_seed, &signer.pk, &proof, &w, ctx, p);
        let crt_us = t.elapsed().as_micros();
        steps.push(serde_json::json!({
            "ring": ring,
            "q": p.q,
            "sign_us": sign_us,
            "sign_tries": proof.tries,
            "verify_same_ring_us": verify_us,
            "same_ring_ok": same_ok,
            "export_witness_us": export_us,
            "verify_crt_companion_us": crt_us,
            "crt_companion_ok": crt_ok,
        }));
    }
    let ok = steps.iter().all(|s| s["same_ring_ok"] == true && s["crt_companion_ok"] == true);
    Ok(serde_json::json!({
        "ok": ok,
        "steps": steps,
        "total_us": t_total.elapsed().as_micros()
    })
    .to_string())
}

thread_local! {
    static POLICY: RefCell<Option<std::rc::Rc<ObfPolicy>>> = const { RefCell::new(None) };
}

/// Compile a depth-2 majority policy (3 hidden gates) in the browser.
#[wasm_bindgen]
pub fn obf_compile() -> Result<String, JsError> {
    let t = Instant::now();
    let policy = ObfPolicy::compile(
        {
            let mut s = [0u8; 32];
            for (i, b) in b"ECycSIS wasm obf matrix seed".iter().enumerate() {
                s[i] = *b;
            }
            s
        },
        b"wasm default policy seed",
        &[10, 10, 10],
        2,
    );
    let out = serde_json::json!({
        "policy_id": policy.policy_id,
        "num_gates": policy.gates.len(),
        "top_threshold": policy.top_threshold,
        "compile_ms": t.elapsed().as_millis()
    })
    .to_string();
    POLICY.with(|c| *c.borrow_mut() = Some(std::rc::Rc::new(policy)));
    Ok(out)
}

/// Evaluate (and verify) an input against the compiled policy.
/// `input_json` is a JSON array of 256 integers.
#[wasm_bindgen]
pub fn obf_eval(input_json: String) -> Result<String, JsError> {
    let parsed: serde_json::Value =
        serde_json::from_str(&input_json).map_err(|e| JsError::new(e.to_string().as_str()))?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| JsError::new("input must be a JSON array"))?;
    if arr.len() != D {
        return Err(JsError::new(&format!("input must have {D} entries")));
    }
    let mut input = [0i64; D];
    for (i, v) in arr.iter().enumerate() {
        input[i] = v
            .as_i64()
            .ok_or_else(|| JsError::new("input entries must be integers"))?;
    }
    POLICY.with(|c| {
        let policy = c.borrow().as_ref().map(std::rc::Rc::clone);
        let policy = policy.ok_or_else(|| JsError::new("compile first (obf_compile)"))?;
        let t = Instant::now();
        let ev = policy
            .evaluate(&input, b"wasm", 200_000)
            .map_err(JsError::new)?;
        let evaluate_us = t.elapsed().as_micros();
        let t = Instant::now();
        let (top_gate, fired_count) = policy.verify(&ev, &input, b"wasm").map_err(JsError::new)?;
        let verify_us = t.elapsed().as_micros();
        Ok(serde_json::json!({
            "policy_id": policy.policy_id,
            "top_gate": top_gate,
            "fired_count": fired_count,
            "num_gates": policy.gates.len(),
            "evaluate_us": evaluate_us,
            "verify_us": verify_us
        })
        .to_string())
    })
}
