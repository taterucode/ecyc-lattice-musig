//! `ecyc-l1d` — the ECyc-L1 validator/replica node.
//!
//! Modes:
//!   --make-genesis <out>   build a genesis document (validators, PoPs,
//!                          BTC checkpoint, params) and exit
//!   --genesis <file> ...   run the node (validator if --val-id given)

use ecyc_l1::chain::{BtcAnchor, Genesis, ValidatorRec, POP_DOMAIN};
use ecyc_l1::node::{spin, unix_now, Node};
use ecyc_l1::sha256d::{hex, unhex};
use ecyc_l1::tx::{addr_of_pk, SigJson, Verifier};
use ecyc_ring::PARAMS_Q1;
use ecyc_sig::Signer;
use std::net::TcpListener;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

fn seed32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in s.bytes().take(32).enumerate() {
        out[i] = b;
    }
    out
}

fn read_seed(path: &str) -> [u8; 32] {
    let txt = std::fs::read_to_string(path).expect("seed file");
    let t = txt.trim();
    let v = unhex(t).expect("seed must be 64 hex chars");
    let mut s = [0u8; 32];
    s.copy_from_slice(&v);
    s
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parse "YYYY-MM-DDTHH:MM:SSZ" into a unix timestamp.
fn parse_iso(s: &str) -> i64 {
    let num = |a: usize, z: usize| -> i64 {
        s[a..z].parse::<i64>().unwrap_or_else(|_| panic!("bad ISO time {s}"))
    };
    let (y, m, d) = (num(0, 4), num(5, 7), num(8, 10));
    let (hh, mm, ss) = (num(11, 13), num(14, 16), num(17, 19));
    days_from_civil(y, m as u32, d as u32) * 86_400 + hh * 3_600 + mm * 60 + ss
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| args.iter().position(|a| a == name);
    let value = |name: &str| -> Option<String> {
        flag(name).and_then(|i| args.get(i + 1)).cloned()
    };
    let many = |name: &str| -> Vec<String> {
        let mut out = Vec::new();
        for (i, a) in args.iter().enumerate() {
            if a == name {
                if let Some(v) = args.get(i + 1) {
                    out.push(v.clone());
                }
            }
        }
        out
    };

    if let Some(out) = value("--make-genesis") {
        make_genesis(&args, &out, &value, &many);
        return;
    }

    let genesis_path = value("--genesis").expect("--genesis <file> required");
    let gtxt = std::fs::read_to_string(&genesis_path).expect("read genesis");
    let genesis: Genesis = serde_json::from_str(&gtxt).expect("parse genesis");

    let listen = value("--listen").unwrap_or_else(|| "127.0.0.1:19701".into());
    let data_dir = value("--data-dir").unwrap_or_else(|| "node-data".into());
    let val_id: Option<u64> = value("--val-id").and_then(|v| v.parse().ok());
    let peers: Vec<String> = value("--peers")
        .map(|p| p.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    let val_seed_file = value("--val-seed-file");

    let signer = match (val_id, &val_seed_file) {
        (Some(id), Some(f)) => Some((id, Signer::new(&PARAMS_Q1, genesis.a_seed_bytes(), read_seed(f)))),
        _ => None,
    };

    let mut node = Node::new(genesis, signer, peers, data_dir.into()).expect("node init");
    let loaded = node.load_disk().unwrap_or_else(|e| panic!("disk load failed: {e}"));
    eprintln!(
        "[ecyc-l1d] chain {} tip h{} loaded {loaded} blocks from disk; listening on {listen}",
        node.genesis.chain_id, node.tip_height
    );

    let node = Arc::new(Mutex::new(node));
    let stop = Arc::new(AtomicBool::new(false));

    let listener = TcpListener::bind(&listen).expect("bind");
    eprintln!("[ecyc-l1d] RPC on http://{listen}/rpc  health /health  metrics /metrics");

    // proposer thread
    {
        let node = node.clone();
        let stop = stop.clone();
        std::thread::spawn(move || spin(node, stop));
    }
    ecyc_l1::rpc::serve(listener, node, stop);
}

fn make_genesis(
    args: &[String],
    out: &str,
    value_in: &dyn Fn(&str) -> Option<String>,
    many_in: &dyn Fn(&str) -> Vec<String>,
) {
    let _ = args;
    // CLI flags carry the `--` prefix
    let value = |n: &str| value_in(&format!("--{n}"));
    let many = |n: &str| many_in(&format!("--{n}"));
    let chain_id = value("chain").unwrap_or_else(|| "ecycl1-testnet4".into());
    let n_vals: usize = value("validators").and_then(|v| v.parse().ok()).unwrap_or(4);
    let profile = value("profile").unwrap_or_else(|| "dev".into());
    let go_live = value("go-live").unwrap_or_else(|| "2026-12-25T00:00:00Z".into());
    // The go-live date is recorded in the note and enforced by the live
    // profile (strict_go_live). A devnet must produce blocks NOW, so its
    // block-0 time is the creation time, not a future social milestone.
    let go_live_unix = if profile == "dev" {
        unix_now()
    } else {
        parse_iso(&go_live)
    };
    let seeds_dir = value("val-seeds");
    let rpc_urls: Vec<String> = value("rpc-urls")
        .map(|p| p.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_else(|| {
            (0..n_vals).map(|i| format!("127.0.0.1:1970{}", i + 1)).collect()
        });

    let a_seed: [u8; 32] = value("a-seed")
        .and_then(|h| {
            unhex(&h).map(|v| {
                let mut s = [0u8; 32];
                s.copy_from_slice(&v);
                s
            })
        })
        .unwrap_or_else(|| {
            let mut h = blake3::Hasher::new();
            h.update(b"ECyc-L1/A/v1 chain matrix seed (v3 profile)");
            let d = h.finalize();
            let mut s = [0u8; 32];
            s.copy_from_slice(&d.as_bytes()[..32]);
            s
        });

    let verifier = Verifier::new(a_seed);
    // slashing stake cap + L2 custody account (both optional at
    // genesis; the devnet/live bootstrap passes them explicitly)
    let deposit_sats: u64 = value("deposit-sats").and_then(|v| v.parse().ok()).unwrap_or(0);
    let custody_addr = value("custody-addr").unwrap_or_default();
    // v5.2 MuSig registration matrix: one epoch-scoped ModuleA shared by
    // all validators, expanded from musig_epoch_seed(a_seed) — the SAME
    // derivation the seal verifier and pawfund_seal re-run from seeds.
    let musig_epoch_bytes = ecyc_l1::musig::musig_epoch_seed(&a_seed);
    let musig_a = lattice_musig::ModuleA::from_epoch(&musig_epoch_bytes);
    let mut validators = Vec::new();
    for i in 0..n_vals {
        let key_seed: [u8; 32] = match &seeds_dir {
            Some(dir) => read_seed(&format!("{dir}/val{i}.seed")),
            None => seed32(&format!("ecycl1-devnet validator {i} key seed ")),
        };
        let s = Signer::new(&PARAMS_Q1, a_seed, key_seed);
        let addr = addr_of_pk(&a_seed, &s.pk);
        let mut ctx = Vec::with_capacity(53);
        ctx.extend_from_slice(POP_DOMAIN);
        ctx.extend_from_slice(&unhex(&addr).expect("addr hex"));
        let pop = SigJson::sign(&s, &ctx).expect("pop sign");
        // genesis self-check: every generated PoP must verify before the
        // document is written — the file never ships an unverified key.
        assert!(verifier.verify_sig(&pop, &ctx), "generated PoP must verify");
        // v5.2 MuSig key registration (the R6 block): derive the per-
        // validator quorum key from the SECRET seed and register its
        // image, exactly as the seal verifier re-derives it:
        //   secret = hash32("ECyc-L1/musig/valsecret", raw_seed_bytes)
        //   epoch  = musig_epoch_seed(a_seed)   (public diversifier)
        //   x      = quorum_keygen(A_epoch, secret, epoch)
        // The image is reproducible ONLY from the seed files; the
        // devnet's registered musig_pk values are re-derived from the
        // four valN.seed files by pawfund_seal as the from-source
        // rebuild gate (all four must match byte-for-byte).
        let musig_secret = lattice_musig::hash32(
            "ECyc-L1/musig/valsecret", &[&key_seed]);
        let musig_key = lattice_musig::quorum_keygen(
            &musig_a,
            &musig_secret,
            &musig_epoch_bytes,
        );
        let musig_img = musig_a.image(&musig_key.share);
        validators.push(ValidatorRec {
            id: i as u64,
            addr,
            pk: s.pk.iter().map(|r| r.to_vec()).collect(),
            pop: Some(pop),
            rpc_url: rpc_urls.get(i).cloned(),
            deposit: deposit_sats,
            musig_pk: Some(
                musig_img.iter().map(|r| r.to_vec()).collect(),
            ),
        });
    }

    let (interval, finality_k, max_txs, tx_fee, strict) = if profile == "live" {
        (60u64, 3u64, 128usize, 500u64, true)
    } else {
        (5u64, 3u64, 64usize, 0u64, false)
    };
    let quorum = (2 * n_vals) / 3 + 1;

    let mut dev_mints: Vec<(String, u64)> = Vec::new();
    for dm in many("dev-mint") {
        if let Some((addr, amt)) = dm.split_once('=') {
            dev_mints.push((addr.to_string(), amt.parse().unwrap_or_else(|_| panic!("bad dev-mint {dm}"))));
        }
    }

    // ---- challenge ladder (--ladder <genesis.ladder.json>) ----
    // Tier definitions come from the ladder file; v3 challenge keys are
    // generated HERE: devnet may pass --ladder-v3-seed for testability,
    // live genesis draws /dev/urandom and the secret is discarded
    // (only the public key is embedded — a verifying signature over a
    // designated challenge message is then a provable break).
    let mut ladder: Vec<ecyc_l1::challenge::LadderRec> = Vec::new();
    let mut duel_oracle: Option<Vec<Vec<i64>>> = None;
    if let Some(lf) = value("ladder") {
        let txt = std::fs::read_to_string(&lf).unwrap_or_else(|e| panic!("read ladder file: {e}"));
        let doc: serde_json::Value =
            serde_json::from_str(&txt).unwrap_or_else(|e| panic!("parse ladder file: {e}"));
        for t in doc.get("ladder").and_then(|v| v.as_array()).unwrap_or(&vec![]) {
            let mut rec: ecyc_l1::challenge::LadderRec = serde_json::from_value(t.clone())
                .unwrap_or_else(|e| panic!("ladder tier: {e}"));
            if rec.scheme == "v3" {
                let key_seed: [u8; 32] = match value("ladder-v3-seed") {
                    Some(hexseed) => {
                        let v = unhex(&hexseed).unwrap_or_else(|| panic!("--ladder-v3-seed must be hex"));
                        let mut s = [0u8; 32];
                        s.copy_from_slice(&v);
                        println!("  ladder tier {}: DEVNET challenge key from --ladder-v3-seed (testable)", rec.tier);
                        s
                    }
                    None => {
                        let mut s = [0u8; 32];
                        let f = std::fs::File::open("/dev/urandom").expect("open /dev/urandom");
                        let mut r = std::io::BufReader::new(f);
                        use std::io::Read;
                        r.read_exact(&mut s).expect("read urandom");
                        println!("  ladder tier {}: challenge key generated from /dev/urandom — SECRET DISCARDED", rec.tier);
                        s
                    }
                };
                let signer = Signer::new(&PARAMS_Q1, a_seed, key_seed);
                rec.pk = Some(signer.pk.iter().map(|r| r.to_vec()).collect());
            }
            ladder.push(rec);
        }
        if let Some(seed_hex) = doc.get("duel_oracle_seed").and_then(|v| v.as_str()) {
            let v = unhex(seed_hex).expect("duel_oracle_seed hex");
            let mut s = [0u8; 32];
            s.copy_from_slice(&v);
            let oracle = Signer::new(&PARAMS_Q1, a_seed, s);
            duel_oracle = Some(oracle.pk.iter().map(|r| r.to_vec()).collect());
        }
    }

    // ---- peg-out authority (2-of-3; the single-key payout path is
    // disabled entirely once an authority set is registered) ----
    let mut pegout_authority: Vec<Vec<Vec<i64>>> = Vec::new();
    let mut pegout_quorum: usize = 0;
    if let Some(dir) = value("pegout-authority-keys") {
        for i in 0..3 {
            let key_seed = read_seed(&format!("{dir}/auth{i}.seed"));
            let s = Signer::new(&PARAMS_Q1, a_seed, key_seed);
            pegout_authority.push(s.pk.iter().map(|r| r.to_vec()).collect());
        }
        pegout_quorum = value("pegout-quorum").and_then(|v| v.parse().ok()).unwrap_or(2);
        println!("peg-out authority: 3 ECyc-SIS keys registered, quorum {pegout_quorum}-of-3 — single-key payout execution disabled");
    }

    let mut genesis = Genesis {
        chain_id: chain_id.clone(),
        a_seed: hex(&a_seed),
        validators,
        btc: BtcAnchor {
            network: value("btc-network").unwrap_or_else(|| "testnet4".into()),
            checkpoint_height: value("checkpoint-height").and_then(|v| v.parse().ok()).unwrap_or(0),
            checkpoint_hash: value("checkpoint-hash").unwrap_or_default(),
            checkpoint_header: value("checkpoint-header").unwrap_or_default(),
        },
        dev_mints,
        note: format!(
            "ECyc-L1 minimal settlement layer — social go-live {go_live} (profile '{profile}' \
             {} BTC testnet4 anchor). Produced by ecyc-l1d --make-genesis at {}.",
            if profile == "dev" { "devnet (block-0 anchored at creation; go-live enforced only in the live profile) —" } else { "strict —" },
            unix_now()
        ),
        ladder,
        duel_oracle,
        pegout_authority,
        pegout_quorum,
        params: ecyc_l1::chain::l1_params(
            chain_id.clone(),
            interval,
            quorum,
            finality_k,
            max_txs,
            tx_fee,
            strict,
            go_live_unix,
            custody_addr.clone(),
        ),
    };
    // optional deterministic timelock override (devnet test profile;
    // live keeps the 4320-block = 72 h default)
    if let Some(tl) = value("upgrade-timelock-blocks") {
        genesis.params.upgrade_timelock_blocks =
            tl.parse().unwrap_or_else(|_| panic!("bad --upgrade-timelock-blocks"));
    }
    let ghash = genesis.genesis_hash();
    let txt = serde_json::to_string_pretty(&genesis).expect("genesis json");
    std::fs::write(out, &txt).expect("write genesis");
    println!("genesis written: {out}");
    println!("genesis_hash: {ghash}");
    println!("validators: {}  quorum: {}  profile: {profile}  go_live_unix: {go_live_unix}", (2 * n_vals) / 3 + 1, quorum);
}
