//! `ecyc-l1-bench` — reproducible micro-benchmarks for the L1 hot paths.
//!
//! Deterministic: fixed seeds, single-threaded, percentile output from
//! measured wall times (no sampling framework — rerun and compare).
//! Numbers are machine-dependent; the SUITE is the reproducible part.
//!
//!   ecyc-l1-bench              # full run
//!   ecyc-l1-bench sign verify   # subset

use ecyc_l1::chain::{block_hash, Block, BlockCore};
use ecyc_l1::merkle;
use ecyc_l1::tx::{addr_of_pk, sign_body, SigJson, Tx, Verifier};
use ecyc_ring::PARAMS_Q1;
use ecyc_sig::Signer;
use serde_json::json;
use std::time::{Duration, Instant};

fn seed32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in s.bytes().take(32).enumerate() {
        out[i] = b;
    }
    out
}

struct Stats {
    p50: Duration,
    p95: Duration,
    p99: Duration,
    min: Duration,
    max: Duration,
    n: usize,
}

fn measure(mut f: impl FnMut()) -> Stats {
    let mut samples: Vec<Duration> = Vec::with_capacity(64);
    for _ in 0..5 {
        f(); // warmup
    }
    for _ in 0..50 {
        let t = Instant::now();
        f();
        samples.push(t.elapsed());
    }
    samples.sort();
    let at = |q: f64| samples[((samples.len() as f64 - 1.0) * q).round() as usize];
    Stats {
        p50: at(0.50),
        p95: at(0.95),
        p99: at(0.99),
        min: samples[0],
        max: samples[samples.len() - 1],
        n: samples.len(),
    }
}

fn report(name: &str, s: &Stats) {
    let us = |d: Duration| format!("{:8.3}", d.as_secs_f64() * 1e3);
    println!(
        "{name:36} p50 {} ms   p95 {} ms   p99 {} ms   (min {}, max {}, n={})",
        us(s.p50), us(s.p95), us(s.p99), us(s.min), us(s.max), s.n
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let want = |k: &str| args.is_empty() || args.iter().any(|a| a == k);

    let a_seed = seed32("ecyc-l1 bench matrix seed 32 byte");
    let v = Verifier::new(a_seed);
    let signer = Signer::new(&PARAMS_Q1, a_seed, seed32("ecyc-l1 bench wallet key!!!"));

    println!("== ECyc-L1 benchmarks (deterministic seeds, single thread) ==");

    if want("sign") {
        let ctx: &[u8] = b"ECyc-L1/tx/v1-bench-context-32-bytes!!";
        let s = measure(|| {
            let _ = SigJson::sign(&signer, ctx).expect("bench sign");
        });
        report("ECyc-SIS v3 sign (SigJson)", &s);
        let sig = SigJson::sign(&signer, ctx).expect("bench sign");
        println!(
            "   wire sizes: sig pk {} B  r_hi {} B  z {} B  (sig total {} B)",
            serde_json::to_vec(&sig.pk).unwrap().len(),
            serde_json::to_vec(&sig.r_hi).unwrap().len(),
            serde_json::to_vec(&sig.z).unwrap().len(),
            serde_json::to_vec(&sig.to_value()).unwrap().len()
        );
    }

    if want("verify") {
        let ctx: &[u8] = b"ECyc-L1/tx/v1-bench-context-32-bytes!!";
        let sig = SigJson::sign(&signer, ctx).expect("bench sign");
        let s = measure(|| {
            assert!(v.verify_sig(&sig, ctx));
        });
        report("ECyc-SIS v3 verify (certified path)", &s);
    }

    if want("tx") {
        let body = json!({"type": "transfer", "from": addr_of_pk(&a_seed, &signer.pk),
                           "to": "0011223344556677889900aabbccddeeff001122", "amount": 500});
        let s = measure(|| {
            let _ = ecyc_l1::tx::txid_of_body(&body);
        });
        report("txid (canonical JSON + sha256d)", &s);
        let tx = sign_body(&signer, body);
        let s = measure(|| {
            let _ = tx.verify_author(&v);
        });
        report("tx author verify (incl. txid)", &s);
        println!("   wire size: full signed tx JSON {} B", serde_json::to_vec(&tx.to_value()).unwrap().len());
    }

    if want("merkle") {
        // a 64-leaf L2 tree (typical mid-size settled batch)
        let items: Vec<String> = (0..64u64)
            .map(|i| merkle::l2_leaf_item(&format!("{i:040x}"), 1_000_000 + i))
            .collect();
        let root = merkle::l2_merkle_root(&items);
        // build a proof by brute fold over all positions
        let s = measure(|| {
            let _ = merkle::l2_merkle_root(&items);
        });
        report("l2 merkle root (64 leaves)", &s);
        // proof verification cost (proof built with the test builder
        // mirrored here)
        let leaf = merkle::l2_leaf_item(&format!("{:040x}", 33), 1_000_033);
        let mut h = ecyc_l1::sha256d::Sha256::new();
        h.update(merkle::L2LEAF_DOMAIN);
        h.update(leaf.as_bytes());
        let leaf_hex = ecyc_l1::sha256d::hex(&h.finalize());
        let proof = build_proof(&items, 33);
        let s = measure(|| {
            assert_eq!(
                merkle::l2_root_from_proof(&leaf_hex, &proof, 33).as_deref(),
                Some(root.as_str())
            );
        });
        report("l2 exit proof verify (64-leaf tree)", &s);
    }

    if want("state") {
        let mut st = ecyc_l1::ChainState::default();
        st.params.chain_id = "bench".into();
        for i in 0..200u64 {
            st.accounts
                .entry(format!("{i:040x}"))
                .or_default()
                .balance = 1000 + i;
        }
        let s = measure(|| {
            let _ = st.state_root();
        });
        report("state root (200 accounts + tables)", &s);
        let core = BlockCore {
        round: 0,
        timeout_qc: None,
            chain: "bench".into(),
            height: 100,
            prev: "ab".repeat(32),
            time: 1_700_000_000,
            state_root: st.state_root(),
            proposer: 0,
            txids: vec!["cd".repeat(32); 8],
        };
        let s = measure(|| {
            let _ = block_hash(&core);
        });
        report("block hash (core canonical)", &s);
        let block = Block { core, txs: vec![], sigs: vec![] };
        let _ = block.hash();
    }

    if want("throughput") {
        // signs/s and verifies/s on this core (sequential)
        let ctx: &[u8] = b"ECyc-L1/tx/v1-bench-context-32-bytes!!";
        let t = Instant::now();
        let n = 40;
        for _ in 0..n {
            let _ = SigJson::sign(&signer, ctx);
        }
        let sign_tps = n as f64 / t.elapsed().as_secs_f64();
        let sig = SigJson::sign(&signer, ctx).unwrap();
        let t = Instant::now();
        for _ in 0..200 {
            let _ = v.verify_sig(&sig, ctx);
        }
        let ver_tps = 200 as f64 / t.elapsed().as_secs_f64();
        println!("throughput: {sign_tps:8.1} signs/s   {ver_tps:8.1} verifies/s (single core)");
    }
}

fn build_proof(items: &[String], pos: usize) -> Vec<String> {
    // mirror of the test builder / Python sequencer path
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
