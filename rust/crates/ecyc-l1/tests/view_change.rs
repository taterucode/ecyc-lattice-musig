//! View-change (height, round) tests — Section 8(4) closure.
//!
//! Covers: deterministic proposer rotation across rounds; the
//! per-(height, round) timeout_qc validation (distinct registered
//! signers, pk-bound signatures, quorum floor, context binding);
//! the anti-equivocation lock (one TIMEOUT signature per view per
//! validator); round>0 blocks rejected without a qc (and round-0
//! blocks with a spurious qc); and the full happy path (quorum
//! timeout qc -> round-1 block accepted by the verifier AND the node).

use ecyc_l1::chain::{
    self, l1_params, BtcAnchor, Block, BlockCore, Genesis, TimeoutQc, TimeoutVote,
    ValidatorRec, POP_DOMAIN,
};
use ecyc_l1::node::Node;
use ecyc_l1::sha256d::{hex, unhex};
use ecyc_l1::spv::{T4_GENESIS_HEADER, TESTNET4_GENESIS_HASH};
use ecyc_l1::tx::{addr_of_pk, SigJson, Verifier};
use ecyc_ring::PARAMS_Q1;
use ecyc_sig::Signer;

fn seed32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in s.bytes().take(32).enumerate() {
        out[i] = b;
    }
    out
}

fn val_seed(i: usize) -> [u8; 32] {
    seed32(&format!("viewchange val {i} key seed .."))
}

fn make_signers(a_seed: [u8; 32], n: usize) -> Vec<Signer> {
    (0..n)
        .map(|i| Signer::new(&PARAMS_Q1, a_seed, val_seed(i)))
        .collect()
}

/// A 4-validator test genesis with real PoPs and quorum 3.
fn test_genesis(a_seed: [u8; 32], vals: &[Signer]) -> Genesis {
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
        chain_id: "ecycl1-vctest".into(),
        a_seed: hex(&a_seed),
        validators,
        btc: BtcAnchor {
            network: "testnet4".into(),
            checkpoint_height: 0,
            checkpoint_hash: TESTNET4_GENESIS_HASH.into(),
            checkpoint_header: T4_GENESIS_HEADER.into(),
        },
        dev_mints: vec![],
        note: "view-change test".into(),
        ladder: vec![],
        duel_oracle: None,
        pegout_authority: vec![],
        pegout_quorum: 0,
        params: l1_params(
            "ecycl1-vctest".into(),
            5,
            3,
            2,
            32,
            0,
            false,
            1_700_000_000,
            String::new(),
        ),
    }
}

#[test]
fn view_proposer_deterministic() {
    let a_seed = seed32("viewchange chain a seed 32B!!!!");
    let vals = make_signers(a_seed, 4);
    let g = test_genesis(a_seed, &vals);
    // round 0: base rotation; each round bumps the slot by one
    for h in 1..12u64 {
        assert_eq!(chain::view_proposer(&g, h, 0), h % 4);
        assert_eq!(chain::view_proposer(&g, h, 1), (h + 1) % 4);
        assert_eq!(chain::view_proposer(&g, h, 2), (h + 2) % 4);
    }
}

/// A timeout quorum for (height, round) from the given validator ids.
fn make_qc(vals: &[Signer], height: u64, round: u32, ids: &[usize]) -> TimeoutQc {
    let ctx = chain::timeout_sign_context(height, round);
    let votes = ids
        .iter()
        .map(|&i| TimeoutVote {
            val_id: i as u64,
            sig: SigJson::sign(&vals[i], &ctx).unwrap(),
        })
        .collect();
    TimeoutQc {
        height,
        round,
        votes,
    }
}

#[test]
fn timeout_qc_validates_and_binds() {
    let a_seed = seed32("viewchange chain a seed 32B!!!!");
    let vals = make_signers(a_seed, 4);
    let g = test_genesis(a_seed, &vals);
    let v = Verifier::new(a_seed);
    let qc = make_qc(&vals, 11, 0, &[0, 1, 3]);
    assert!(chain::validate_timeout_qc(&qc, &g, &v, 3).is_ok());
    // quorum floor: 2 votes < 3
    let short = TimeoutQc {
        votes: qc.votes[..2].to_vec(),
        ..qc.clone()
    };
    assert!(chain::validate_timeout_qc(&short, &g, &v, 3).is_err());
    // context binding: the same sigs must NOT certify a different round
    let wrong_round = TimeoutQc {
        round: 1,
        ..qc.clone()
    };
    assert!(chain::validate_timeout_qc(&wrong_round, &g, &v, 3).is_err());
    // duplicate signer rejected
    let mut dup = qc.clone();
    dup.votes.push(dup.votes[0].clone());
    assert!(chain::validate_timeout_qc(&dup, &g, &v, 3).is_err());
    // unregistered validator rejected (sig by val0, claimed id 9)
    let ctx = chain::timeout_sign_context(11, 0);
    let ghost = TimeoutVote {
        val_id: 9,
        sig: SigJson::sign(&vals[0], &ctx).unwrap(),
    };
    let ghost_qc = TimeoutQc {
        votes: vec![ghost],
        ..qc.clone()
    };
    assert!(chain::validate_timeout_qc(&ghost_qc, &g, &v, 1).is_err());
    // tampered response row rejected
    let mut bad = qc.clone();
    bad.votes[1].sig.z[0][0] += 1;
    assert!(chain::validate_timeout_qc(&bad, &g, &v, 3).is_err());
}

#[test]
fn anti_equivocation_lock_one_signature_per_view() {
    let a_seed = seed32("viewchange chain a seed 32B!!!!");
    let vals = make_signers(a_seed, 4);
    let g = test_genesis(a_seed, &vals);
    let dir = std::env::temp_dir().join(format!("vc-lock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut n = Node::new(g, Some((2, Signer::new(&PARAMS_Q1, a_seed, val_seed(2)))), vec![], dir).expect("node");
    // view (h=1, r=0): first signature succeeds, second is REFUSED
    let v1 = n.sign_timeout().expect("first timeout sig");
    assert!(n.sign_timeout().is_err(), "same-view equivocation locked");
    // a DIFFERENT view (h=1, r=1) is signable — the lock is per-(h, r)
    n.cur_round = 1;
    let v2 = n.sign_timeout().expect("next view signable");
    assert_ne!(
        serde_json::to_string(&v1.sig).unwrap(),
        serde_json::to_string(&v2.sig).unwrap()
    );
}

/// A fully sealed committee block at the given (height, round).
fn sealed_block(
    g: &Genesis,
    vals: &[Signer],
    height: u64,
    round: u32,
    qc: Option<TimeoutQc>,
    time: u64,
    state_root: String,
    prev: &str,
) -> Block {
    let proposer = chain::view_proposer(g, height, round);
    let core = BlockCore {
        chain: g.chain_id.clone(),
        height,
        prev: prev.into(),
        time,
        state_root,
        proposer,
        txids: vec![],
        round,
        timeout_qc: qc,
    };
    let hash = chain::block_hash(&core);
    let sctx = chain::block_sign_context(&hash);
    let sigs = [0usize, 1, 2]
        .iter()
        .map(|&i| chain::CommitteeSig {
            val_id: i as u64,
            sig: SigJson::sign(&vals[i], &sctx).unwrap(),
        })
        .collect();
    Block {
        core,
        txs: vec![],
        sigs,
    }
}

#[test]
fn round_rules_enforced_by_validate_block() {
    let a_seed = seed32("viewchange chain a seed 32B!!!!");
    let vals = make_signers(a_seed, 4);
    let g = test_genesis(a_seed, &vals);
    let v = Verifier::new(a_seed);
    let dir = std::env::temp_dir().join(format!("vc-rules-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let n = Node::new(g.clone(), None, vec![], dir).expect("node");

    // height 11: round-0 proposer is 11 % 4 = 3; round-1 proposer
    // is (11+1) % 4 = 0 — a DIFFERENT validator, as a view change means.
    let h = 11u64;
    let now = 1_700_000_500u64;
    let root = n.state.state_root();
    let prev = n.tip_hash.clone();
    let check = |b: &Block, min: usize| {
        chain::validate_block(b, &n.state, &prev, n.tip_time, &g, &v, now as i64 + 10, min)
    };

    // (a) round-0 block WITH a spurious qc -> rejected
    let spurious = sealed_block(
        &g, &vals, h, 0,
        Some(make_qc(&vals, h, 0, &[0, 1, 3])),
        now, root.clone(), &prev,
    );
    assert!(check(&spurious, 3).is_err());

    // (b) round-1 block WITHOUT a qc -> rejected
    let no_qc = sealed_block(&g, &vals, h, 1, None, now, root.clone(), &prev);
    assert!(check(&no_qc, 3).is_err());

    // (c) round-1 block with a qc certifying the WRONG prior round -> rejected
    let wrong = sealed_block(
        &g, &vals, h, 1,
        Some(TimeoutQc { round: 5, ..make_qc(&vals, h, 0, &[0, 1, 3]) }),
        now, root.clone(), &prev,
    );
    assert!(check(&wrong, 3).is_err());

    // (d) round-1 block with a BELOW-quorum qc -> rejected
    let full = make_qc(&vals, h, 0, &[0, 1, 3]);
    let thin = sealed_block(
        &g, &vals, h, 1,
        Some(TimeoutQc { votes: full.votes[..2].to_vec(), ..full.clone() }),
        now, root.clone(), &prev,
    );
    assert!(check(&thin, 3).is_err());

    // (e) round-1 block with a VALID quorum qc -> accepted; its
    // proposer (0) is NOT the round-0 slot (3) — view change live
    let good = sealed_block(
        &g, &vals, h, 1,
        Some(make_qc(&vals, h, 0, &[0, 1, 3])),
        now, root, &prev,
    );
    assert_eq!(good.core.proposer, 0);
    assert!(check(&good, 3).is_ok());
}

#[test]
fn round1_happy_path_imports_and_resets() {
    let a_seed = seed32("viewchange chain a seed 32B!!!!");
    let vals = make_signers(a_seed, 4);
    let g = test_genesis(a_seed, &vals);
    let dir = std::env::temp_dir().join(format!("vc-happy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut n = Node::new(g.clone(), Some((2, Signer::new(&PARAMS_Q1, a_seed, val_seed(2)))), vec![], dir).expect("node");

    // simulate the timeout path: quorum votes for (1, 0) arrive
    let qc_votes = make_qc(&vals, 1, 0, &[0, 1, 3]);
    for vt in &qc_votes.votes {
        n.accept_timeout_vote(vt).expect("vote accepted");
    }
    // the quorum advanced the round
    assert_eq!(n.cur_round, 1, "quorum of timeout votes must advance the round");

    // height 1, round 1: proposer = (1+1) % 4 = 2 == this node
    let now = (n.tip_time + 10).max(1_700_000_500);
    let root = n.state.state_root();
    let prev = n.tip_hash.clone();
    let qc = TimeoutQc {
        height: 1,
        round: 0,
        votes: qc_votes.votes.clone(),
    };
    let block = sealed_block(&g, &vals, 1, 1, Some(qc), now, root, &prev);
    assert!(n.add_sealed_block(&block).is_ok());
    assert_eq!(n.tip_height, 1);
    // the view-change state RESETS for the next height
    assert_eq!(n.cur_round, 0);
    assert!(n.timeout_votes.is_empty());
}

#[test]
fn view_timed_out_window() {
    let a_seed = seed32("viewchange chain a seed 32B!!!!");
    let vals = make_signers(a_seed, 4);
    let g = test_genesis(a_seed, &vals);
    let dir = std::env::temp_dir().join(format!("vc-window-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut n = Node::new(g, Some((3, Signer::new(&PARAMS_Q1, a_seed, val_seed(3)))), vec![], dir).expect("node");
    // genesis tip_time is far in the past -> the round-0 window is open
    // even at the maximum production timeout:
    n.view_timeout_s = 30;
    assert!(n.view_timed_out(), "stale tip: round-0 window must expire");
    // a FRESH tip (now) with a long timeout keeps the window closed:
    n.tip_time = ecyc_l1::node::unix_now() as u64;
    n.view_timeout_s = 10_000;
    assert!(!n.view_timed_out(), "fresh tip + long timeout: window still open");
    // ...and expires once the round deadline passes:
    n.tip_time = 1;
    n.view_timeout_s = 0;
    assert!(n.view_timed_out(), "deadline passed: window must expire");
}
