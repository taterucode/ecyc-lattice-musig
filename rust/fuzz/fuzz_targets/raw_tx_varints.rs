#![no_main]

/// Bitcoin varints and raw-transaction parsing: `spv::parse_raw_tx` —
/// the varint/length walker behind pegin_claim. Bounds must hold for
/// every attacker-supplied byte sequence: no panic, no slice
/// misindex, no overflow (the fuzz profile enables overflow checks).
use ecyc_l1::spv::parse_raw_tx;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = parse_raw_tx(data) {
        // a successful parse consumed the whole input, by construction
        assert_eq!(tx.txid_display.len(), 64);
    }
});
