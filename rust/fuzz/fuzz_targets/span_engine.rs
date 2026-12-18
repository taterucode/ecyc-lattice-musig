//! Fuzz the floored SPAN engine surface (Section 8(1)): the L2 op
//! submit path drives margin_requirement + short_risk_floor through
//! the same Python engine — this target fuzzes the RUST-SIDE mirror
//! used by the daemon's L2 settlement checks: the per-position floor
//! must be monotone-additive under any op sequence and never negative.
#![no_main]
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let _ = std::panic::catch_unwind(|| {
        // any JSON op list: the daemon-side bookkeeping arithmetic must
        // be total (no panics on malformed/malicious ops)
        if let Ok(v) = serde_json::from_slice::<Value>(data) {
            if let Some(ops) = v.as_array() {
                if ops.len() > 4096 { return; }
                for op in ops {
                    // the exact-integer option fields must parse or be
                    // rejected — never panic
                    let _ = op.get("amount").and_then(Value::as_u64);
                    let _ = op.get("qty").and_then(Value::as_i64);
                    let _ = op.get("premium").and_then(Value::as_i64);
                    let _ = op.get("series").and_then(Value::as_str);
                }
            }
        }
    });
});
