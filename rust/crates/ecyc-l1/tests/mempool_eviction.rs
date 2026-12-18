//! Mempool eviction policy — the rule the third-party auditors named
//! (spec §2.5: "a transaction that fails assembly at the next height
//! is EVICTED — no armed transactions linger for future balances").
//!
//! Two flavors are proven here against the REAL node policy:
//!  1. double-spend conflict: two transfers from one balance — only
//!     one can apply at the next height; the loser must not linger;
//!  2. resubmission after inclusion: a client re-sends a tx that is
//!     already applied (by txid); the next proposal must evict it
//!     (replay), not carry the stale txid forward.

use ecyc_l1::chain::{self, l1_params, BtcAnchor, Genesis, ValidatorRec, POP_DOMAIN};
use ecyc_l1::node::Node;
use ecyc_l1::sha256d::hex;
use ecyc_l1::spv::{T4_GENESIS_HEADER, TESTNET4_GENESIS_HASH};
use ecyc_l1::tx::{addr_of_pk, sign_body, SigJson, Verifier};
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
                seed32(&format!("eviction test val {i} key seed ..")),
            )
        })
        .collect()
}

fn test_genesis(a_seed: [u8; 32], vals: &[Signer], mints: Vec<(String, u64)>) -> Genesis {
    let mut validators = Vec::new();
    for (i, s) in vals.iter().enumerate() {
        let addr = addr_of_pk(&a_seed, &s.pk);
        let mut ctx = Vec::with_capacity(53);
        ctx.extend_from_slice(POP_DOMAIN);
        ctx.extend_from_slice(&ecyc_l1::sha256d::unhex(&addr).unwrap());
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
        chain_id: "ecycl1-evict".into(),
        a_seed: hex(&a_seed),
        validators,
        btc: BtcAnchor {
            network: "testnet4".into(),
            checkpoint_height: 0,
            checkpoint_hash: TESTNET4_GENESIS_HASH.into(),
            checkpoint_header: T4_GENESIS_HEADER.into(),
        },
        dev_mints: mints,
        note: "eviction test".into(),
        ladder: vec![],
        duel_oracle: None,
        pegout_authority: vec![],
        pegout_quorum: 0,
        // go_live_unix 1 (non-strict) => tip_time 1: the wall-clock
        // proposal guard (now >= tip_time + interval) always passes
        params: l1_params("ecycl1-evict".into(), 60, 3, 3, 128, 500, false, 1, String::new()),
    }
}

#[test]
fn mempool_evicts_txs_that_cannot_apply_at_next_height() {
    let a_seed = seed32("eviction test chain a seed 32B!!");
    let vals = make_signers(a_seed, 3);
    let user = Signer::new(&PARAMS_Q1, a_seed, seed32("eviction test user wallet key 3"));
    let user_addr = addr_of_pk(&a_seed, &user.pk);
    // the user holds 1_000_000 — ONE transfer of 900_000 (+ fee) can
    // apply, two cannot
    let g = test_genesis(a_seed, &vals, vec![(user_addr.clone(), 1_000_000)]);
    let tmp = std::env::temp_dir().join(format!("ecycl1-evict-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    // proposer at height 1 is validator 1
    let validator1 = Signer::new(&PARAMS_Q1, a_seed, seed32("eviction test val 1 key seed .."));
    let mut node = Node::new(g, Some((1, validator1)), vec![], tmp.clone()).expect("node");

    // two conflicting spends of the same balance (both pass check_tx
    // against the CURRENT tip — neither is applied yet)
    let t1 = sign_body(&user, json!({"type": "transfer", "from": user_addr, "to": "aa".repeat(20), "amount": 900_000}));
    let t2 = sign_body(&user, json!({"type": "transfer", "from": user_addr, "to": "bb".repeat(20), "amount": 900_000}));
    assert_ne!(t1.txid(), t2.txid());
    node.check_tx(&t1).expect("t1 valid against tip");
    node.check_tx(&t2).expect("t2 valid against tip");
    node.mempool.insert(t1.txid(), t1.clone());
    node.mempool.insert(t2.txid(), t2.clone());
    assert_eq!(node.mempool.len(), 2);

    // proposal assembly: exactly one of the two can apply at height 1
    let prepared = node.prepare_proposal().expect("proposal assembles");
    assert_eq!(prepared.block.core.height, 1);
    assert_eq!(prepared.block.txs.len(), 1, "exactly one conflicting tx fits");
    let included = &prepared.block.txs[0];
    assert!(included.txid() == t1.txid() || included.txid() == t2.txid());
    // THE EVICTION RULE: the loser is evicted immediately. (The
    // INCLUDED tx legitimately stays in the mempool until block
    // import removes it — that is the pre-existing behavior the
    // chain_integration import test asserts.)
    let loser = if included.txid() == t1.txid() { &t2 } else { &t1 };
    assert!(!node.mempool.contains_key(&loser.txid()), "the non-applicable tx was evicted");
    assert_eq!(node.mempool.len(), 1);
    assert!(node.mempool.contains_key(&included.txid()), "the included tx stays until import");
}

#[test]
fn mempool_evicts_resubmitted_applied_tx() {
    let a_seed = seed32("eviction test chain b seed 32B!!");
    let vals = make_signers(a_seed, 3);
    let user = Signer::new(&PARAMS_Q1, a_seed, seed32("eviction test user wallet 2 32"));
    let user_addr = addr_of_pk(&a_seed, &user.pk);
    let g = test_genesis(a_seed, &vals, vec![(user_addr.clone(), 2_000_000)]);
    let tmp = std::env::temp_dir().join(format!("ecycl1-evict2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let validator1 = Signer::new(&PARAMS_Q1, a_seed, seed32("eviction test val 1 key seed .."));
    let mut node = Node::new(g, Some((1, validator1)), vec![], tmp.clone()).expect("node");

    // a tx that gets applied at height 1 via proposal
    let tx = sign_body(&user, json!({"type": "transfer", "from": user_addr, "to": "cc".repeat(20), "amount": 500_000}));
    node.mempool.insert(tx.txid(), tx.clone());
    let prepared = node.prepare_proposal().expect("proposal 1");
    assert_eq!(prepared.block.txs.len(), 1);

    // import the block (quorum: all three validators sign)
    let verifier = Verifier::new(a_seed);
    let sigs: Vec<_> = vals
        .iter()
        .enumerate()
        .map(|(i, s)| chain::CommitteeSig {
            val_id: i as u64,
            sig: SigJson::sign(s, &chain::block_sign_context(&prepared.block.hash())).unwrap(),
        })
        .collect();
    let mut block = prepared.block.clone();
    block.sigs = sigs;
    node.add_sealed_block(&block).expect("import block 1");
    assert_eq!(node.tip_height, 1);
    assert_eq!(node.mempool.len(), 0);

    // the gateway/client re-sends the SAME tx (it never noticed the
    // inclusion). check_tx fails (replay) — but the rule under test is
    // that a stale tx sitting in the mempool cannot linger into the
    // NEXT proposal: insert it directly (a client that raced the RPC
    // window) and assemble at height 2.
    node.mempool.insert(tx.txid(), tx.clone());
    assert_eq!(node.mempool.len(), 1);
    // proposer at height 2 is validator 2 — hand the node over; rewind
    // tip_time past the interval so the wall-clock proposal guard opens
    // (simulating 60 s of elapsed block time)
    let validator2 = Signer::new(&PARAMS_Q1, a_seed, seed32("eviction test val 2 key seed .."));
    let mut node2 = Node {
        signer: Some((2, validator2)),
        tip_time: 0,
        ..node
    };
    let prepared2 = node2.prepare_proposal().expect("proposal 2 assembles");
    assert!(
        prepared2.block.txs.iter().all(|t| t.txid() != tx.txid()),
        "a replayed/applied txid must never be re-proposed"
    );
    // and the eviction removed it — nothing lingers
    assert_eq!(node2.mempool.len(), 0, "the stale replay tx was evicted");
    let _ = verifier; // verifier unused after the block import above
}
