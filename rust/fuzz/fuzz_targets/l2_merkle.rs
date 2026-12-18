#![no_main]

/// Forced-exit proofs: `merkle::proof_from_body` + `l2_root_from_proof`
/// — the parser pair behind `peg_out mode:"l2_forced"`. A malformed
/// proof must be rejected (None), never panic; a well-formed one must
/// fold deterministically.
use ecyc_l1::merkle::{l2_leaf_item, proof_from_body, l2_root_from_proof};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) {
        if let Some(proof) = proof_from_body(&v) {
            // leaf + arbitrary position must fold without panicking
            let leaf = l2_leaf_item("fuzzaddr", 1);
            let _ = l2_root_from_proof(&leaf, &proof, 0);
            let _ = l2_root_from_proof(&leaf, &proof, u64::MAX);
        }
    }
});
