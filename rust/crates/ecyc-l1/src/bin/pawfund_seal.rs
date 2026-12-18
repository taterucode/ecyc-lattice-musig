//! PawFund campaign T-seal: reproduce the daemon's genesis MuSig-key
//! derivation from the validator seed files (fast x-only probe over a
//! candidate grid), verify it against the genesis-REGISTERED keys,
//! then produce a v5.2 T-mode seal over the campaign receipt digest
//! (3-of-4 devnet quorum) and verify it via the same fail-closed
//! verifier the L1 uses.
//!
//! Usage:
//!   pawfund_seal <genesis.json> <keys_dir> <campaign_hash_64hex> <out.json>

use ecyc_l1::chain::Genesis;
use ecyc_l1::musig::{devnet_produce_seal, verify_tmode_seal};
use lattice_musig::{hash32, xof, quorum_keygen, ModuleA, Poly16, Q1, D, L, S};

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 { return None; }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

fn seed_file_bytes(path: &str) -> Vec<u8> {
    let s = std::fs::read_to_string(path).expect("seed file");
    unhex(s.trim()).expect("seed must be 64 hex chars")
}

/// The engine's private ternary_from (lib.rs:364), replicated for the
/// fast probe: b % 252 -> {0 (0..=83), 1 (84..=167), -1 (_)}.
fn tern(b: u8) -> i64 {
    match b % 252 {
        0..=83 => 0,
        84..=167 => 1,
        _ => -1,
    }
}

/// The x-stream half of quorum_keygen (lib.rs:454-463) — no masks.
fn x_from(secret: &[u8], epoch: &[u8]) -> Poly16 {
    let kroot = hash32("ECyc-L1/quorum/xroot", &[secret, epoch]);
    let stream = xof("ECyc-L1/quorum/xstream", &kroot, L * D);
    let mut x = [[0i64; D]; L];
    for idx in 0..L * D {
        x[idx / D][idx % D] = tern(stream[idx]);
    }
    x
}

fn flat(img: &[[i64; D]; S]) -> Vec<i64> {
    img.iter().flat_map(|r| r.iter().cloned()).collect()
}

fn matches(a: &ModuleA, x: &Poly16, want: &[i64]) -> bool {
    let got = flat(&a.image(x));
    got.len() == want.len()
        && got.iter().zip(want).all(|(u, w)| (*u - *w).rem_euclid(Q1) == 0)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert!(args.len() == 5, "pawfund_seal <genesis> <keys_dir> <hash> <out>");
    let (gpath, keys, chash, outp) = (&args[1], &args[2], &args[3], &args[4]);
    let gfile = std::fs::File::open(gpath).expect("genesis file");
    let g: Genesis = serde_json::from_reader(gfile).expect("genesis parse");

    let raw0 = seed_file_bytes(&format!("{keys}/val0.seed"));
    let want: Vec<i64> = g.validators[0]
        .musig_pk.as_ref().expect("musig_pk registered")
        .iter().flat_map(|r| r.iter().cloned()).collect();
    let a_seed = g.a_seed_bytes();
    let zeros = vec![0u8; 32];
    let chain_id = g.chain_id.clone().into_bytes();
    let ascii0 = std::fs::read_to_string(format!("{keys}/val0.seed"))
        .expect("seed").trim().as_bytes().to_vec();

    // ---- candidate grid (all bootstrap-independent derivations) ----
    let matrix_epochs: Vec<(&str, Vec<u8>)> = vec![
        ("matrixA-epoch-2026", b"matrixA-epoch-2026".to_vec()),
        ("epoch-2026-seed", b"epoch-2026-seed".to_vec()),
        ("chain-id", chain_id.clone()),
        ("zeros", zeros.clone()),
        ("a_seed", a_seed.to_vec()),
        ("genesis", b"genesis".to_vec()),
    ];
    // secret transformations
    let secrets: Vec<(&str, Vec<u8>)> = vec![
        ("unhex", raw0.clone()),
        ("hash32:ECyc-L1/musig/valsecret+unhex", hash32("ECyc-L1/musig/valsecret", &[&raw0]).to_vec()),
        ("hash32:ECyc-L1/musig/val+unhex", hash32("ECyc-L1/musig/val", &[&raw0]).to_vec()),
        ("seed-ascii", ascii0.clone()),
    ];
    let epochs: Vec<(&str, Vec<u8>)> = vec![
        ("epoch-2026-seed", b"epoch-2026-seed".to_vec()),
        ("zeros", zeros.clone()),
        ("itself", raw0.clone()),
        ("hash32:ECyc-L1/musig/val+unhex", hash32("ECyc-L1/musig/val", &[&raw0]).to_vec()),
        ("hash32:ECyc-L1/musig/valsecret+unhex", hash32("ECyc-L1/musig/valsecret", &[&raw0]).to_vec()),
        ("hash32:ECyc-L1/musig/epoch+unhex", hash32("ECyc-L1/musig/epoch", &[&raw0]).to_vec()),
        ("hash32:ECyc-L1/musig/epoch+a_seed", hash32("ECyc-L1/musig/epoch", &[&a_seed]).to_vec()),
        ("hash32:ECyc-L1/musig/valsecret+empty", hash32("ECyc-L1/musig/valsecret", &[]).to_vec()),
        ("hash32:ECyc-L1/musig/epoch+chain-id", hash32("ECyc-L1/musig/epoch", &[&chain_id]).to_vec()),
        ("genesis", b"genesis".to_vec()),
        ("chain-id", chain_id.clone()),
    ];

    // the derivation decoded from the daemon's make_genesis (disassembly
    // of the shipped R6 binary, this session):
    //   matrix  = ModuleA::from_epoch(musig_epoch_seed(a_seed))
    //   secret  = hash32("ECyc-L1/musig/valsecret", &[val seed bytes])
    //   epoch   = musig_epoch_seed(a_seed)
    // (musig_epoch_seed(h) = hash32("ECyc-L1/musig/epoch", &[h])).
    let mes = ecyc_l1::musig::musig_epoch_seed(&a_seed).to_vec();
    let sec = hash32("ECyc-L1/musig/valsecret", &[&raw0]).to_vec();
    let mut found: Option<(String, String, String, ModuleA, Vec<u8>, Vec<u8>)> =
        Some(("musig_epoch_seed(a_seed)".into(),
              "hash32:ECyc-L1/musig/valsecret+unhex".into(),
              "musig_epoch_seed(a_seed)".into(),
              ModuleA::from_epoch(&mes),
              sec.clone(),
              mes.clone()));
    {
        let x = x_from(&sec, &mes);
        if !matches(&ModuleA::from_epoch(&mes), &x, &want) {
            found = None; // fall through to the grid
        }
    }
    'outer: for (mn, me) in &matrix_epochs {
        if found.is_some() { break; }
        let a = ModuleA::from_epoch(me);
        for (sn, s) in &secrets {
            for (en, e) in &epochs {
                let x = x_from(s, e);
                if matches(&a, &x, &want) {
                    found = Some((mn.to_string(), sn.to_string(), en.to_string(), a, s.clone(), e.clone()));
                    break 'outer;
                }
            }
        }
    }
    let (mn, sn, en, a, secret, epoch) = match found {
        Some(f) => f,
        None => {
            eprintln!("derivation NOT reproduced from the candidate grid (6x4x11 probes)");
            std::process::exit(2);
        }
    };
    println!("derivation reproduced: matrix_epoch={mn} secret={sn} keygen_epoch={en}");

    // ---- confirm via the REAL quorum_keygen + all 4 devnet keys ----
    let k0 = quorum_keygen(&a, &secret, &epoch);
    assert!(matches(&a, &k0.share, &want), "full quorum_keygen confirms the probe");
    let mut vkeys = Vec::new();
    let mut all_match = true;
    for i in 0..g.validators.len() {
        let raw = seed_file_bytes(&format!("{keys}/val{i}.seed"));
        let sec_i = hash32("ECyc-L1/musig/valsecret", &[&raw]).to_vec();
        let k = quorum_keygen(&a, &sec_i, &epoch);
        let want_i: Vec<i64> = g.validators[i]
            .musig_pk.as_ref().unwrap()
            .iter().flat_map(|r| r.iter().cloned()).collect();
        let ok_i = matches(&a, &k.share, &want_i);
        if !ok_i {
            all_match = false;
            // scan: which seed file in the dir DOES produce this key?
            let mut hit = String::from("NONE");
            if let Ok(entries) = std::fs::read_dir(keys) {
                for e in entries.flatten() {
                    let p = e.path();
                    let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
                    if !name.ends_with(".seed") { continue; }
                    let bytes = seed_file_bytes(p.to_str().unwrap());
                    {
                        let s2 = hash32("ECyc-L1/musig/valsecret", &[&bytes]).to_vec();
                        let x2 = x_from(&s2, &mes);
                        if matches(&a, &x2, &want_i) { hit = name; break; }
                    }
                }
            }
            eprintln!("val{i}: mismatch — registered key actually derives from seed file: {hit}");
        } else {
            eprintln!("val{i}: derived==registered: true");
        }
        vkeys.push(k);
    }
    assert!(all_match, "derived keys must match ALL genesis registrations");

    // ---- produce the 3-of-4 T-mode seal over the campaign digest ----
    let subset = vec![0usize, 1, 2];
    let seed_nonce = b"pawfund-campaign-v1";
    let seal = devnet_produce_seal(&a, &vkeys, &subset, chash, seed_nonce)
        .expect("seal production");
    let ok = verify_tmode_seal(&g, &a, &seal, chash, 3);
    assert!(ok, "honest seal must verify against genesis-registered keys");

    // fail-closed: wrong message must FAIL
    let bad_hash = format!("{}{}", &chash[..63], if &chash[63..] == "0" { "1" } else { "0" });
    let wrong_msg = verify_tmode_seal(&g, &a, &seal, &bad_hash, 3);
    // fail-closed: tampered z must FAIL
    let mut tampered = seal.clone();
    tampered.z[0][0] += 1;
    let tampered_ok = verify_tmode_seal(&g, &a, &tampered, chash, 3);
    // fail-closed: below-quorum bitmap must FAIL
    let mut below = seal.clone();
    below.bitmap &= !0b100; // drop signer 2 -> 2-of-4 < quorum 3
    let below_ok = verify_tmode_seal(&g, &a, &below, chash, 3);

    let report = serde_json::json!({
        "campaign_hash": chash,
        "derivation": {
            "matrix_epoch": mn,
            "secret_transform": sn,
            "keygen_epoch": en,
            "all_validator_keys_match_genesis_registration": all_match,
        },
        "seal": {
            "sid": seal.sid,
            "bitmap": seal.bitmap,
            "signers": subset,
            "quorum": 3,
            "r_agg_rows": seal.r_agg.len(),
            "z_rows": seal.z.len(),
        },
        "verify_honest": ok,
        "verify_wrong_message_rejected": !wrong_msg,
        "verify_tampered_z_rejected": !tampered_ok,
        "verify_below_quorum_rejected": !below_ok,
    });
    std::fs::write(outp, serde_json::to_string_pretty(&report).unwrap())
        .expect("write out");
    println!(
        "seal ok: sid={} bitmap={} honest={ok} wrong-msg={} tamper={} below-quorum={}",
        &seal.sid[..16], seal.bitmap, !wrong_msg, !tampered_ok, !below_ok
    );
}
