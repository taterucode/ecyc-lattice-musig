#![no_main]

/// The submit path's JSON dispatch: `Tx::from_value`,
/// `SigJson::from_value`, `Block` serde, txid computation and the
/// full ECyc-SIS author verification over attacker-controlled
/// shapes. This is what `submit_tx` / `push_block` run on every
/// peer-supplied object BEFORE any semantic check.
use ecyc_l1::chain::Block;
use ecyc_l1::tx::{SigJson, Tx, Verifier};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn verifier() -> &'static Verifier {
    static V: OnceLock<Verifier> = OnceLock::new();
    V.get_or_init(|| {
        let mut seed = [0u8; 32];
        let lbl = b"ecyc-l1 fuzz verifier seed";
        seed[..lbl.len()].copy_from_slice(lbl);
        Verifier::new(seed)
    })
}

fuzz_target!(|data: &[u8]| {
    // must be UTF-8 to be a JSON document; anything else is rejected
    // by the RPC layer before this code runs — we only explore past it
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) {
        if let Some(tx) = Tx::from_value(&v) {
            // txid over the canonical body must be total
            let id = tx.txid();
            assert_eq!(id.len(), 64);
            // the author check must never panic on any sig shape
            let _ = tx.verify_author(verifier());
        }
        if let Some(sig) = v.get("sig").and_then(SigJson::from_value) {
            // address derivation from arbitrary pk rows
            let _ = sig.address(&verifier().a_seed);
            let _ = sig.pk_rows();
        }
        if let Ok(_b) = serde_json::from_value::<Block>(v.clone()) {
            // Block serde is total on its own output shape
        }
    }
});
