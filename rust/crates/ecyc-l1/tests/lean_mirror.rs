//! The Rust mirror of `lean/Ecyc/Tests.lean` — the executable half of
//! the Lean↔Rust correspondence for the three §6 first lemmas.
//!
//! Same scenario, same numbers, same assertions as the Lean file:
//! settle an attested L2 supply, transfer, forced exit, replay
//! attempts, an over-backing settle, and a checkpoint at the wrong
//! height. Every assertion here has a `decide`-checked twin in Lean
//! (the states) or matches one of the three proven lemmas (the
//! invariants).

use ecyc_l1::chain::{self, l1_params, BtcAnchor, Genesis, ValidatorRec, POP_DOMAIN};
use ecyc_l1::merkle::{l2_leaf_item, l2_merkle_root};
use ecyc_l1::sha256d::{hex, unhex};
use ecyc_l1::spv::{T4_GENESIS_HEADER, TESTNET4_GENESIS_HASH};
use ecyc_l1::tx::{addr_of_pk, l2_context, sign_body, SigJson, Verifier};
use ecyc_ring::PARAMS_Q1;
use ecyc_sig::Signer;
use serde_json::json;

fn seed32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in s.bytes().take(32).enumerate() {
        out[i] = b;
    }
    out
}

fn make_signers(a_seed: [u8; 32], n: usize) -> Vec<Signer> {
    (0..n)
        .map(|i| {
            Signer::new(
                &PARAMS_Q1,
                a_seed,
                seed32(&format!("lean mirror val {i} key seed ...")),
            )
        })
        .collect()
}

fn test_genesis(a_seed: [u8; 32], vals: &[Signer], mints: Vec<(String, u64)>, custody: &str) -> Genesis {
    let mut validators = Vec::new();
    for (i, s) in vals.iter().enumerate() {
        let addr = addr_of_pk(&a_seed, &s.pk);
        let mut ctx = Vec::with_capacity(53);
        ctx.extend_from_slice(POP_DOMAIN);
        ctx.extend_from_slice(&unhex(&addr).unwrap());
        let pop = SigJson::sign(s, &ctx).unwrap();
        validators.push(ValidatorRec {
            id: i as u64,
            addr,
            pk: s.pk.iter().map(|r| r.to_vec()).collect(),
            pop: Some(pop),
            rpc_url: None,
            deposit: 1_000_000,
        musig_pk: None,
        });
    }
    Genesis {
        chain_id: "ecycl1-mirror".into(),
        a_seed: hex(&a_seed),
        validators,
        btc: BtcAnchor {
            network: "testnet4".into(),
            checkpoint_height: 0,
            checkpoint_hash: TESTNET4_GENESIS_HASH.into(),
            checkpoint_header: T4_GENESIS_HEADER.into(),
        },
        dev_mints: mints,
        note: "lean mirror".into(),
        ladder: vec![],
        duel_oracle: None,
        pegout_authority: vec![],
        pegout_quorum: 0,
        // live-profile fee (500 sat) and finality_k (3), matching the
        // Lean model's TxFee and the scenario's height arithmetic
        params: l1_params("ecycl1-mirror".into(), 60, 3, 3, 128, 500, false, 1, custody.into()),
    }
}

/// The §6 mirror scenario. Height arithmetic mirrors Lean: settle at
/// L1 height 1, forced exit at height 3 (= settle + finality_k - 1).
#[test]
fn lean_mirror_scenario() {
    let a_seed = seed32("lean mirror chain a seed 32B!!!!");
    let vals = make_signers(a_seed, 3);
    let alice = Signer::new(&PARAMS_Q1, a_seed, seed32("lean mirror alice wallet key 32B"));
    let alice_addr = addr_of_pk(&a_seed, &alice.pk);
    let bob_addr = "bb".repeat(20);
    let custody_addr = "00".repeat(20);
    let v = Verifier::new(a_seed);
    // Lean s0 + fundCustody: alice 10,000,000; custody 5,000,000
    let g = test_genesis(
        a_seed,
        &vals,
        vec![
            (alice_addr.clone(), 10_000_000),
            (custody_addr.clone(), 5_000_000),
        ],
        &custody_addr,
    );
    let mut st = chain::state_from_genesis(&g);

    // ---- s2: settle an attested supply of 4,000,000 (seq 1) ----
    // L2 tree: single leaf, alice holds 500,000 (the exit target)
    let leaf = l2_leaf_item(&alice_addr, 500_000);
    let root = l2_merkle_root(&[leaf.clone()]);
    let new_root = "11".repeat(32);
    let ops_digest = "22".repeat(32);
    let ctx = l2_context(1, "", &new_root, &ops_digest);
    let sigs: Vec<serde_json::Value> = vals
        .iter()
        .enumerate()
        .map(|(i, s)| json!({"val_id": i as u64, "sig": SigJson::sign(s, &ctx).unwrap().to_value()}))
        .collect();
    let settle_body = json!({
        "type": "settle_l2", "seq": 1, "prev_root": "", "new_root": new_root,
        "ops_digest": ops_digest, "merkle_root": root, "supply_sats": 4_000_000,
        "sigs": sigs,
    });
    let settle_tx = sign_body(&alice, settle_body);
    let settle_txid = settle_tx.txid();
    st.apply_tx(&settle_tx, &v, 1, 1_700_000_000).expect("settle applies");
    // Lean: s2.supply = 4_000_000, custody unchanged 5_000_000.
    // (alice also pays the 500-sat author fee here — the one Rust/model
    // divergence, the documented author-fee omission in MODELING.md #6;
    // custody — what the invariant is about — matches exactly.)
    assert_eq!(st.l2.supply.get(&1), Some(&4_000_000));
    assert_eq!(st.balance(&custody_addr), 5_000_000);
    assert_eq!(st.balance(&alice_addr), 9_999_500);
    // §6.2 exact form at the settled state
    assert!(st.balance(&custody_addr) >= 4_000_000);

    // ---- s3: transfer alice -> bob 1,000,000 ----
    let transfer_body = json!({"type": "transfer", "from": alice_addr, "to": bob_addr, "amount": 1_000_000});
    let transfer_tx = sign_body(&alice, transfer_body);
    st.apply_tx(&transfer_tx, &v, 1, 1_700_000_000).expect("transfer applies");
    // Lean: s3 alice = 8_999_500 minus the settle author fee (500):
    // 8_999_000 here; bob = 1_000_000
    assert_eq!(st.balance(&alice_addr), 8_999_000);
    assert_eq!(st.balance(&bob_addr), 1_000_000);

    // ---- s4: forced exit alice 500,000 at height 3 (finality_k = 3) ----
    let exit_body = json!({
        "type": "peg_out", "mode": "l2_forced", "from": alice_addr,
        "amount": 500_000, "l2_seq": 1, "pos": 0, "merkle": [],
    });
    let exit_tx = sign_body(&alice, exit_body);
    st.apply_tx(&exit_tx, &v, 3, 1_700_000_100).expect("forced exit applies");
    // Lean: s4 custody = 4_499_500 (identical — the exit debits custody,
    // not the author), alice = 9_499_000 (minus the settle author fee)
    assert_eq!(st.balance(&custody_addr), 4_499_500);
    assert_eq!(st.balance(&alice_addr), 9_499_000);

    // ---- the §6.2 theorems, mirrored on the real state ----
    // after the exit, the fee-allowed form (reserveK / fee erosion):
    // true L2 supply dropped by the exit amount; the margin eroded by
    // exactly one TxFee (custody paid amount + fee, user got amount)
    let true_supply = 4_000_000 - 500_000;
    assert_eq!(st.balance(&custody_addr) + 500, 4_500_000);
    assert!(st.balance(&custody_addr) + 500 >= true_supply);
    // the margin over the TRUE supply eroded by exactly one TxFee:
    // 5_000_000 - 4_000_000 = 1_000_000 before the exit;
    // 4_499_500 - 3_500_000 = 999_500 after (the model's finding)
    assert_eq!(st.balance(&custody_addr) - true_supply, 999_500);

    // ---- negative mirrors ----
    // §6.1 replay: the settle tx can never apply again
    let again = st.apply_tx(&settle_tx, &v, 4, 1_700_000_200);
    assert!(again.is_err(), "replay of an applied txid must be refused");

    // settle above the custody backing is refused
    let new_root2 = "33".repeat(32);
    let ctx2 = l2_context(2, &new_root, &new_root2, &ops_digest);
    let sigs2: Vec<serde_json::Value> = vals
        .iter()
        .enumerate()
        .map(|(i, s)| json!({"val_id": i as u64, "sig": SigJson::sign(s, &ctx2).unwrap().to_value()}))
        .collect();
    let over_body = json!({
        "type": "settle_l2", "seq": 2, "prev_root": new_root, "new_root": new_root2,
        "ops_digest": ops_digest, "supply_sats": 6_000_000, "sigs": sigs2,
    });
    let over_tx = sign_body(&alice, over_body);
    assert!(st.apply_tx(&over_tx, &v, 4, 1_700_000_300).is_err(), "settle above backing must be refused");

    // §6.3: a checkpoint NOT at tip+1 is refused (tip is 0: the
    // genesis-anchored testnet4 block 0; only height 1 may follow)
    let checkpoint_body = json!({
        "type": "btc_checkpoint", "header": T4_GENESIS_HEADER, "height": 2,
    });
    let checkpoint_tx = sign_body(&alice, checkpoint_body);
    assert!(
        st.apply_tx(&checkpoint_tx, &v, 4, 1_700_000_400).is_err(),
        "checkpoint at height 2 (not tip+1) must be refused"
    );
    // and the anchored store stays a gapless prefix: tip still 0
    assert_eq!(st.btc_tip_height, 0);

    // ---- the §6.1 trace theorem, mirrored: no txid applied twice ----
    // (every applied txid is in the global set; re-submission of the
    // settled txid above was refused — the set's completeness is the
    // state machine's own invariant, asserted here on the real tables)
    for txid in [&settle_txid, &transfer_tx.txid(), &exit_tx.txid()] {
        assert!(st.applied_txids.contains(txid), "applied txid must be recorded: {txid}");
    }
    assert_eq!(st.applied_txids.len(), 3, "exactly the three applied txids — none twice");
}
