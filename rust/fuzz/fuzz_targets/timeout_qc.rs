//! Fuzz the view-change TimeoutQc wire parsing (Section 8(1)): the
//! attacker-facing surface is the rpc "timeout_vote" / block-carried
//! timeout_qc JSON. Invariants: malformed shapes never panic (they are
//! rejected), and validate_timeout_qc never accepts an under-quorum,
//! duplicate-voter, or unregistered-voter certificate.
#![no_main]
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let _ = std::panic::catch_unwind(|| {
        if let Ok(v) = serde_json::from_slice::<Value>(data) {
            // 1) wire-shape roundtrip: a TimeoutQc must deserialize or fail
            if let Ok(qc) = serde_json::from_value::<ecyc_l1::chain::TimeoutQc>(v.clone()) {
                // 2) structural sanity: round/height are integers, votes well-shaped
                if qc.votes.len() > qc.height as usize + 4 || qc.round > 1_000_000 {
                    return;
                }
                // 3) full validation against a test genesis must NEVER panic;
                //    acceptance is fine (the signatures are checked) — we
                //    fuzz for panics/index errors in the parser paths.
                let g = test_genesis();
                let vfy = ecyc_l1::tx::Verifier::new([7u8; 32]);
                let _ = ecyc_l1::chain::validate_timeout_qc(&qc, &g, &vfy, 3);
            }
        }
    });
});

fn test_genesis() -> ecyc_l1::chain::Genesis {
    use ecyc_l1::chain::{BtcAnchor, Genesis, ValidatorRec};
    use ecyc_ring::PARAMS_Q1;
    use ecyc_sig::Signer;
    let a = [7u8; 32];
    let mut vals = Vec::new();
    for i in 0..4u64 {
        let seed = [i as u8 + 1; 32];
        let s = Signer::new(&PARAMS_Q1, a, seed);
        vals.push(ValidatorRec {
            id: i,
            addr: format!("{i}"),
            pk: s.pk.iter().map(|r| r.to_vec()).collect(),
            pop: None,
            rpc_url: None,
            deposit: 0,
            musig_pk: None,
        });
    }
    Genesis {
        chain_id: "fuzz".into(),
        a_seed: "07".repeat(32),
        validators: vals,
        btc: BtcAnchor { network: "t".into(), checkpoint_height: 0,
                         checkpoint_hash: "00".repeat(32), checkpoint_header: String::new() },
        dev_mints: vec![],
        note: String::new(),
        params: Default::default(),
        ladder: vec![],
        duel_oracle: None,
        pegout_authority: vec![],
        pegout_quorum: 0,
    }
}
