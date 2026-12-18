//! Integration: a 3-validator mini-chain in memory. Genesis with a dev
//! mint → signed transfer → quorum block → import → balances; then the
//! negative battery: replay, no-quorum, wrong state root, unknown tx
//! type, off-slot proposer.

use ecyc_l1::chain::{self, l1_params, BtcAnchor, Block, BlockCore, Genesis, ValidatorRec, POP_DOMAIN};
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
                seed32(&format!("integration val {i} key seed ....")),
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
        chain_id: "ecycl1-inttest".into(),
        a_seed: hex(&a_seed),
        validators,
        btc: BtcAnchor {
            network: "testnet4".into(),
            checkpoint_height: 0,
            checkpoint_hash: TESTNET4_GENESIS_HASH.into(),
            checkpoint_header: T4_GENESIS_HEADER.into(),
        },
        dev_mints: mints,
        note: "integration test".into(),
        ladder: vec![],
        duel_oracle: None,
        pegout_authority: vec![],
        pegout_quorum: 0,
        params: l1_params("ecycl1-inttest".into(), 5, 3, 2, 32, 0, false, 1_700_000_000, String::new()),
    }
}

#[test]
fn mini_chain_end_to_end() {
    let a_seed = seed32("integration chain a seed 32B!!!!");
    let vals = make_signers(a_seed, 3);
    let user = Signer::new(&PARAMS_Q1, a_seed, seed32("integration user wallet key 32B!"));
    let user_addr = addr_of_pk(&a_seed, &user.pk);
    let payee_addr = "ab".repeat(20);
    let g = test_genesis(a_seed, &vals, vec![(user_addr.clone(), 1_000_000)]);

    let verifier = Verifier::new(a_seed);
    chain::verify_genesis(&g, &verifier).expect("genesis verifies");

    let tmp = std::env::temp_dir().join(format!("ecycl1-it-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let validator1 = Signer::new(
        &PARAMS_Q1,
        a_seed,
        seed32("integration val 1 key seed ...."),
    );
    let mut node = Node::new(g, Some((1, validator1)), vec![], tmp.clone()).expect("node");
    assert_eq!(node.tip_height, 0);

    // transfer from user to payee
    let body = json!({"type": "transfer", "from": user_addr, "to": payee_addr, "amount": 400_000});
    let tx = sign_body(&user, body);
    node.check_tx(&tx).expect("tx valid");
    node.mempool.insert(tx.txid(), tx.clone());

    // build block 1 (proposer = validators[1 % 3] = 1)
    let height = 1u64;
    let now = 1_700_000_500u64;
    let mut scratch = node.state.clone();
    scratch.apply_tx(&tx, &verifier, height, now as i64).unwrap();
    let core = BlockCore {
    round: 0,
    timeout_qc: None,
        chain: node.genesis.chain_id.clone(),
        height,
        prev: node.tip_hash.clone(),
        time: now,
        state_root: scratch.state_root(),
        proposer: 1,
        txids: vec![tx.txid()],
    };
    let hash = chain::block_hash(&core);
    let ctx = chain::block_sign_context(&hash);
    let sigs: Vec<_> = vals
        .iter()
        .enumerate()
        .map(|(i, s)| chain::CommitteeSig {
            val_id: i as u64,
            sig: SigJson::sign(s, &ctx).unwrap(),
        })
        .collect();
    let block = Block {
        core,
        txs: vec![tx.clone()],
        sigs,
    };
    node.add_sealed_block(&block).expect("import block 1");
    assert_eq!(node.tip_height, 1);
    assert_eq!(node.state.balance(&payee_addr), 400_000);
    assert_eq!(node.state.balance(&user_addr), 600_000);
    assert_eq!(node.mempool.len(), 0);

    // --- negative battery ---
    // 1. replay: same tx again at height 2 must fail
    let core2 = BlockCore {
    round: 0,
    timeout_qc: None,
        chain: node.genesis.chain_id.clone(),
        height: 2,
        prev: node.tip_hash.clone(),
        time: now + 10,
        state_root: node.state.state_root(),
        proposer: 2,
        txids: vec![tx.txid()],
    };
    let hash2 = chain::block_hash(&core2);
    let ctx2 = chain::block_sign_context(&hash2);
    let block2 = Block {
        core: core2,
        txs: vec![tx.clone()],
        sigs: vals
            .iter()
            .enumerate()
            .map(|(i, s)| chain::CommitteeSig {
                val_id: i as u64,
                sig: SigJson::sign(s, &ctx2).unwrap(),
            })
            .collect(),
    };
    assert!(node.add_sealed_block(&block2).is_err(), "replayed tx must be rejected");

    // 2. below quorum
    let mut short = block2.clone();
    short.txs = vec![];
    short.core.txids = vec![];
    short.core.state_root = node.state.state_root();
    short.core.proposer = 2;
    let h3 = chain::block_hash(&short.core);
    let ctx3 = chain::block_sign_context(&h3);
    short.sigs = vec![chain::CommitteeSig {
        val_id: 2,
        sig: SigJson::sign(&vals[2], &ctx3).unwrap(),
    }];
    assert!(node.add_sealed_block(&short).is_err(), "below quorum must be rejected");

    // 3. full quorum but wrong state root
    let mut bad_root = short.clone();
    bad_root.core.state_root = "00".repeat(32);
    let h4 = chain::block_hash(&bad_root.core);
    let ctx4 = chain::block_sign_context(&h4);
    bad_root.sigs = vals
        .iter()
        .enumerate()
        .map(|(i, s)| chain::CommitteeSig {
            val_id: i as u64,
            sig: SigJson::sign(s, &ctx4).unwrap(),
        })
        .collect();
    assert!(node.add_sealed_block(&bad_root).is_err(), "wrong state root must be rejected");

    // 4. unknown tx type: L1 is minimal — refused by design
    let ghost = json!({"type": "deploy_uniswap", "from": user_addr});
    let gtx = sign_body(&user, ghost);
    let mut scratch2 = node.state.clone();
    assert!(scratch2.apply_tx(&gtx, &verifier, 2, 1_700_000_600).is_err());

    // 5. off-slot proposer
    let mut offslot = short.clone();
    offslot.core.proposer = 0;
    offslot.core.state_root = node.state.state_root();
    let h5 = chain::block_hash(&offslot.core);
    let ctx5 = chain::block_sign_context(&h5);
    offslot.sigs = vals
        .iter()
        .enumerate()
        .map(|(i, s)| chain::CommitteeSig {
            val_id: i as u64,
            sig: SigJson::sign(s, &ctx5).unwrap(),
        })
        .collect();
    assert!(node.add_sealed_block(&offslot).is_err(), "off-slot proposer must be rejected");

    // 6. a VALID empty block at height 2 imports fine (chain keeps moving)
    let mut ok2 = short.clone();
    ok2.core.state_root = node.state.state_root();
    ok2.core.proposer = 2;
    let h6 = chain::block_hash(&ok2.core);
    let ctx6 = chain::block_sign_context(&h6);
    ok2.sigs = vals
        .iter()
        .enumerate()
        .map(|(i, s)| chain::CommitteeSig {
            val_id: i as u64,
            sig: SigJson::sign(s, &ctx6).unwrap(),
        })
        .collect();
    node.add_sealed_block(&ok2).expect("valid empty block imports");
    assert_eq!(node.tip_height, 2);
    assert_eq!(node.finalized_height(), 1); // finality_k = 2

    let _ = std::fs::remove_dir_all(&tmp);
}
