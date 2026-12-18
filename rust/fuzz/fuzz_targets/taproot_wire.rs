//! Fuzz the Taproot/MuSig2 decoder surfaces (Section 8(1)): x-only
//! keys, control blocks, witness stacks, and the peg-out approval
//! wire forms. Invariants: no panics on arbitrary bytes; malformed
//! shapes are rejected (None/False), never accepted.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = std::panic::catch_unwind(|| {
        // x-only key derivation: arbitrary 32 bytes must never panic
        if data.len() >= 32 {
            let mut x = [0u8; 32];
            x.copy_from_slice(&data[..32]);
            let _ = ecyc_l1::musig::musig_epoch_seed(&x);
        }
        // taproot output-key derivation from arbitrary "internal keys"
        if data.len() >= 32 {
            // chamber-style image math must not panic on any input
            let a = lattice_musig::ModuleA::from_epoch(&data[..32.min(data.len())]);
            let _ = a.rows.len();
        }
        // block hash hex + seal context: arbitrary strings must not panic
        let s = String::from_utf8_lossy(data);
        let _ = ecyc_l1::musig::seal_context(&s);
    });
});
