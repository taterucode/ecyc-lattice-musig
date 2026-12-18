//! Fuzz + property suite for the consensus parsers (deterministic —
//! seeded PRNG, no external fuzzer; rerun == same inputs).
//!
//! The property: NO untrusted input may panic the node — every parser
//! returns None/Err. This is the memory-safety-adjacent guarantee an
//! independent fuzzer (libFuzzer/AFL over the RPC frame) must still
//! extend to the HTTP layer (see AUDIT_DOSSIER honest gaps).

use ecyc_l1::chain::{validate_block, verify_genesis, Genesis};
use ecyc_l1::merkle;
use ecyc_l1::spv;
use ecyc_l1::tx::{SigJson, Tx, Verifier};
use serde_json::{json, Value};

/// xorshift64* — deterministic, std-only.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() & 0xff) as u8).collect()
    }
}

fn seed32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in s.bytes().take(32).enumerate() {
        out[i] = b;
    }
    out
}

#[test]
fn fuzz_sigjson_never_panics() {
    let mut rng = Rng(0xEC0C_F00D);
    let mut accepted = 0usize;
    for _ in 0..400 {
        // random row shapes: ragged, wrong length, non-integers, huge
        let rows = |rng: &mut Rng, len: usize| -> Vec<Vec<i64>> {
            (0..len)
                .map(|_| {
                    (0..rng.below(300))
                        .map(|_| (rng.below(1 << 40) as i64) - (1 << 39))
                        .collect()
                })
                .collect()
        };
        let n_pk = rng.below(6) as usize;
        let n_hi = rng.below(6) as usize;
        let n_z = rng.below(20) as usize;
        let pk = rows(&mut rng, n_pk);
        let r_hi = rows(&mut rng, n_hi);
        let z = rows(&mut rng, n_z);
        let v = json!({"pk": pk, "r_hi": r_hi, "z": z});
        if SigJson::from_value(&v).is_some() {
            accepted += 1;
        }
    }
    // ragged inputs are structurally rejected — the exact accepted count
    // is deterministic for the seed; any panic would fail the test
    assert!(accepted <= 400);
}

#[test]
fn fuzz_tx_from_value_never_panics() {
    let mut rng = Rng(0xBEEF);
    for _ in 0..300 {
        let n = rng.below(400) as usize;
        let garbage: Value = serde_json::from_slice(&rng.bytes(n))
            .unwrap_or(Value::Null);
        // any input: None, never a panic
        let _ = Tx::from_value(&garbage);
        let _ = garbage.get("type").and_then(Value::as_str);
    }
}

#[test]
fn fuzz_merkle_proofs_never_panic_and_mismatch() {
    let mut rng = Rng(0xC0DE);
    // a real tree
    let items: Vec<String> = (0..16u64)
        .map(|i| merkle::l2_leaf_item(&format!("{i:040x}"), 777 * i + 1))
        .collect();
    let root = merkle::l2_merkle_root(&items);
    let hex_ok = |rng: &mut Rng| -> String {
        let len = rng.below(3) * 32; // 0, 32, or 64 bytes
        ecyc_l1::sha256d::hex(&rng.bytes(len as usize))
    };
    for _ in 0..500 {
        let leaf = hex_ok(&mut rng);
        let proof: Vec<String> = (0..rng.below(6)).map(|_| hex_ok(&mut rng)).collect();
        let pos = rng.below(1 << 20);
        // must never panic; garbage almost never reaches the real root
        if let Some(r) = merkle::l2_root_from_proof(&leaf, &proof, pos) {
            if r == root {
                // a random collision with the true root would be a
                // 2^-256 event — flag it loudly if the fold is wrong
                assert!(leaf.len() == 64 && proof.iter().all(|p| p.len() == 64));
            }
        }
    }
}

#[test]
fn fuzz_btc_header_parser_never_panics() {
    let mut rng = Rng(0xFACE);
    for _ in 0..400 {
        let n = rng.below(200) as usize;
        let h = ecyc_l1::sha256d::hex(&rng.bytes(n));
        // returns None on any malformed shape — no panic
        let _ = spv::parse_header(&h);
        // valid-length but random headers must FAIL PoW (they are not
        // real testnet4 blocks)
        let n80 = 80usize;
        if let Some(hdr) = spv::parse_header(&ecyc_l1::sha256d::hex(&rng.bytes(n80))) {
            assert!(!spv::header_meets_pow(&hdr), "random header must not meet pow");
        }
    }
}

#[test]
fn fuzz_raw_tx_parser_never_panics() {
    let mut rng = Rng(0xD00D);
    for _ in 0..400 {
        let n = rng.below(700) as usize;
        let raw = rng.bytes(n);
        let _ = spv::parse_raw_tx(&raw);
    }
}

#[test]
fn fuzz_genesis_validate_never_panics() {
    let mut rng = Rng(0x6E6E);
    let a_seed = seed32("fuzz genesis verifier seed 32 bytes!");
    let v = Verifier::new(a_seed);
    for _ in 0..60 {
        let g = json!({
            "chain_id": "fuzz",
            "a_seed": ecyc_l1::sha256d::hex(&rng.bytes(32)),
            "validators": [],
            "btc": {"network": "testnet4", "checkpoint_height": 1,
                    "checkpoint_hash": ecyc_l1::sha256d::hex(&rng.bytes(32)),
                    "checkpoint_header": ecyc_l1::sha256d::hex(&rng.bytes(160))},
            "dev_mints": [],
            "note": "fuzz",
            "params": {"chain_id": "fuzz", "block_interval": 5, "quorum": 3,
                        "max_txs_per_block": 64, "tx_fee": 0, "finality_k": 3,
                        "l2_committee_quorum": 3, "strict_go_live": false,
                        "go_live_unix": 0, "custody_addr": ""},
        });
        let Ok(g) = serde_json::from_value::<Genesis>(g) else {
            continue;
        };
        // must return Err (garbage checkpoints), never panic
        let _ = verify_genesis(&g, &v);
    }
}

#[test]
fn fuzz_block_validation_never_panics() {
    let a_seed = seed32("fuzz block verifier seed 32 bytes!!");
    let v = Verifier::new(a_seed);
    let mut rng = Rng(0x1337);
    let mut parent = ecyc_l1::ChainState::default();
    parent.params.chain_id = "fuzz".into();
    for i in 0..10u64 {
        parent.accounts.entry(format!("{i:040x}")).or_default().balance = 1000;
    }
    for _ in 0..120 {
        let block = ecyc_l1::chain::Block {
            core: ecyc_l1::chain::BlockCore {
            round: 0,
            timeout_qc: None,
                chain: "fuzz".into(),
                height: rng.below(1_000),
                prev: ecyc_l1::sha256d::hex(&rng.bytes(32)),
                time: rng.below(1 << 34),
                state_root: ecyc_l1::sha256d::hex(&rng.bytes(32)),
                proposer: rng.below(10),
                txids: vec![ecyc_l1::sha256d::hex(&rng.bytes(32)); rng.below(8) as usize],
            },
            txs: vec![],
            sigs: vec![],
        };
        let _ = validate_block(
            &block, &parent, &"ab".repeat(32), 1_700_000_000,
            &Genesis {
                chain_id: "fuzz".into(),
                a_seed: ecyc_l1::sha256d::hex(&[0u8; 32]),
                validators: vec![],
                btc: ecyc_l1::chain::BtcAnchor {
                    network: "testnet4".into(), checkpoint_height: 0,
                    checkpoint_hash: String::new(), checkpoint_header: String::new(),
                },
                dev_mints: vec![],
                note: String::new(),
                params: parent.params.clone(),
                ladder: vec![],
                duel_oracle: None,
                pegout_authority: vec![],
                pegout_quorum: 0,
            },
            &v, 1_700_000_000, 3,
        );
    }
}

// ---------------------------------------------------------------- properties

#[test]
fn property_merkle_fold_all_shapes() {
    for n in [1usize, 2, 3, 4, 5, 7, 8, 16, 63, 64] {
        let items: Vec<String> = (0..n as u64)
            .map(|i| merkle::l2_leaf_item(&format!("{i:040x}"), i + 1))
            .collect();
        let root = merkle::l2_merkle_root(&items);
        assert_eq!(root.len(), 64);
        // every position's proof folds to the same root — computed
        // with the same builder used by the sequencer mirror
        for pos in 0..n {
            let proof = build_proof(&items, pos);
            let mut h = ecyc_l1::sha256d::Sha256::new();
            h.update(merkle::L2LEAF_DOMAIN);
            h.update(items[pos].as_bytes());
            let leaf_hex = ecyc_l1::sha256d::hex(&h.finalize());
            assert_eq!(
                merkle::l2_root_from_proof(&leaf_hex, &proof, pos as u64).as_deref(),
                Some(root.as_str()),
                "n={n} pos={pos}"
            );
        }
    }
}

#[test]
fn property_nullifiers_bind_everything() {
    // (addr, amount, seq) uniqueness
    let mut seen = std::collections::BTreeSet::new();
    for a in ["aa", "bb", "cc"] {
        for amt in [1u64, 2, 3] {
            for s in [1u64, 2] {
                let item = merkle::l2_leaf_item(a, amt);
                let nf = merkle::l2_exit_nullifier(&item, s);
                assert!(seen.insert(nf), "nullifier collision");
            }
        }
    }
    // distinct (a, amt) at the same seq are distinct
    assert_ne!(
        merkle::l2_exit_nullifier(&merkle::l2_leaf_item("aa", 1), 1),
        merkle::l2_exit_nullifier(&merkle::l2_leaf_item("aa", 2), 1)
    );
}

#[test]
fn property_timelock_arithmetic() {
    // deterministic activation height, monotone in proposal height
    let mut cs = ecyc_l1::challenge::ChallengeState::default();
    let body = json!({
        "bundle_hash": "aa".repeat(32), "acceptance_root": "bb".repeat(32),
        "estimator_bits": 128, "deposit": 0,
        "params": {"n": 8, "k": 1, "q": 101, "beta": 60},
    });
    let r1 = ecyc_l1::challenge::apply_proof_upgrade(&mut cs, &body, "p", 100, 4320, 128).unwrap();
    assert_eq!(r1["activates_at_h"], 100 + 4320);
    assert!(ecyc_l1::challenge::maybe_activate_upgrade(&mut cs, 100 + 4319).is_none());
    assert!(ecyc_l1::challenge::maybe_activate_upgrade(&mut cs, 100 + 4320).is_some());
}

fn build_proof(items: &[String], pos: usize) -> Vec<String> {
    let hash_leaf = |item: &str| {
        let mut h = ecyc_l1::sha256d::Sha256::new();
        h.update(merkle::L2LEAF_DOMAIN);
        h.update(item.as_bytes());
        h.finalize()
    };
    let hash_pair = |a: &[u8; 32], b: &[u8; 32]| {
        let mut h = ecyc_l1::sha256d::Sha256::new();
        h.update(merkle::L2M_DOMAIN);
        h.update(a);
        h.update(b);
        h.finalize()
    };
    let mut cur: Vec<[u8; 32]> = items.iter().map(|i| hash_leaf(i)).collect();
    let mut idx = pos;
    let mut path = Vec::new();
    while cur.len() > 1 {
        let sib = if idx % 2 == 1 {
            cur[idx - 1]
        } else if idx + 1 < cur.len() {
            cur[idx + 1]
        } else {
            cur[idx]
        };
        path.push(ecyc_l1::sha256d::hex(&sib));
        let mut next = Vec::with_capacity((cur.len() + 1) / 2);
        let mut i = 0;
        while i < cur.len() {
            let a = cur[i];
            let b = if i + 1 < cur.len() { cur[i + 1] } else { cur[i] };
            next.push(hash_pair(&a, &b));
            i += 2;
        }
        cur = next;
        idx /= 2;
    }
    path
}
