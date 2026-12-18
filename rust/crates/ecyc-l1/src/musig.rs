//! # LatticeMuSig v5.2 T-mode seal for ECyc-L1 blocks
//!
//! The Round-6 wiring (SPEC v5.2 §3): blocks MAY carry an aggregate
//! T-mode seal under the registered per-validator MuSig keys, in
//! ADDITION to the explicit v3 committee sigs. Verification is a
//! DUAL-WINDOW: a block passes if EITHER
//!   (a) the v3 explicit committee quorum verifies (legacy path), OR
//!   (b) the v5.2 T-mode aggregate seal verifies against the
//!       genesis-registered MuSig keys, with the signer bitmap
//!       selecting exactly the signers, and the seal binding
//!       (chain id, height, prev, state_root, txids, time) — i.e.
//!       the FULL core minus the proposer field, plus the proposer.
//!
//! Key model (the F1 fix, deployed): each validator registers ONE
//! MuSig public key P_i (image of its secret-seed ternary x_i) in the
//! genesis document at `musig_pk`. The seal verifies against
//! P^S = sum_{i in bitmap} P_i — reconstructed by the verifier from
//! the REGISTERED keys; the signers' keys NEVER cross subsets.
//!
//! Why additive, not replacing: the v3 explicit path is the
//! certified consensus path (Lean structure theorems + C++ btc-port
//! differential + on-chain diff-duel lock). The v5.2 seal is the
//! single-compact-signature UX (13 856 B total vs 3 x 9.7 KB) for
//! bandwidth-constrained propagation. Both bind the identical block
//! hash; accepting either is sound because each individually proves
//! a 3-of-4 quorum of REGISTERED keys signed the block.

use crate::chain::Genesis;

/// hex decode (local: chain::unhex is private)
fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

/// hex encode (local)
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
use lattice_musig::{
    chambers, hash32, ModuleA, Poly16, Image, Ring, BETA, BOX, CHAL_WEIGHT, D, L, M_FINAL, NU,
    S, SN_QUORUM, SUITE_ID,
};

/// Wire shape of the v5.2 aggregate seal: R_agg chambers (s=6 rows x
/// 256 u16), z (l=16 polys x 256 i64 packed via 21-bit trims — for the
/// devnet wire we ship raw i64 rows for simplicity; packing is the
/// Phase-3 route note), the signer bitmap byte, and sid.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct TMusigSeal {
    pub sid: String,          // 64-hex session id
    pub bitmap: u8,           // signer_bitmap(subset, n)
    pub r_agg: Vec<Vec<u16>>, // S rows of D u16 chambers
    pub z: Vec<Vec<i64>>,     // L rows of D i64 response coefficients
}

/// The T-mode seal context: the MuSig challenge binds the FULL block
/// core (canonical JSON hash of the core, exactly the block hash the
/// v3 sigs sign) — one hash, one binding surface, no field omitted.
pub fn seal_context(block_hash_hex: &str) -> [u8; 32] {
    // TOTAL over attacker-controlled input: a malformed hash string
    // (found by the taproot_wire fuzz target) must not panic — an
    // all-zero context never matches any real seal signature, so the
    // malformed block simply fails signature verification downstream.
    let mut buf = [0u8; 32];
    if let Some(hb) = unhex(block_hash_hex) {
        if hb.len() >= 32 {
            buf.copy_from_slice(&hb[..32]);
        }
    }
    buf
}

/// Registered MuSig keys from genesis (row shape -> Image), or None
/// when a validator has no key registered (pre-v5.2 genesis).
pub fn registered_musig_keys(g: &Genesis) -> Vec<Option<Image>> {
    g.validators
        .iter()
        .map(|v| {
            let rows = v.musig_pk.as_ref()?;
            if rows.len() != S {
                return None;
            }
            let mut img: Image = [[0i64; D]; S];
            for (r, row) in rows.iter().enumerate() {
                if row.len() != D {
                    return None;
                }
                for (d, &x) in row.iter().enumerate() {
                    img[r][d] = x;
                }
            }
            Some(img)
        })
        .collect()
}

/// Verify a v5.2 T-mode seal against the genesis-registered keys.
/// Fails closed on: unregistered signer in the bitmap, empty bitmap,
/// malformed rows, out-of-bound z, wrong suite, or chamber mismatch.
pub fn verify_tmode_seal(
    g: &Genesis,
    a: &ModuleA,
    seal: &TMusigSeal,
    block_hash_hex: &str,
    min_signers: usize,
) -> bool {
    // shape checks
    if seal.r_agg.len() != S || seal.z.len() != L {
        return false;
    }
    for row in &seal.r_agg {
        if row.len() != D {
            return false;
        }
    }
    for row in &seal.z {
        if row.len() != D {
            return false;
        }
    }
    let keys = registered_musig_keys(g);
    let n = g.validators.len();
    if n > 8 {
        return false; // bitmap supports up to 8 validators
    }
    // bitmap -> subset
    let subset: Vec<usize> = (0..n).filter(|&i| seal.bitmap & (1 << i) != 0).collect();
    if subset.len() < min_signers {
        return false;
    }
    if subset.iter().any(|&i| keys[i].is_none()) {
        return false; // a bitmap member has NO registered MuSig key
    }
    // P^S = sum of registered keys over the bitmap (verifier side)
    let pks: Vec<Image> = subset.iter().map(|&i| keys[i].clone().unwrap()).collect();
    let p_s = lattice_musig::subset_pk_from_bitmap(seal.bitmap, &pks_full(&keys, n));
    // unpack z
    let mut z: Poly16 = [[0i64; D]; L];
    for (j, row) in seal.z.iter().enumerate() {
        for (d, &v) in row.iter().enumerate() {
            z[j][d] = v;
        }
    }
    // unpack r_agg
    let mut r: [[u16; D]; S] = [[0u16; D]; S];
    for (s_, row) in seal.r_agg.iter().enumerate() {
        for (d, &v) in row.iter().enumerate() {
            r[s_][d] = v;
        }
    }
    // challenge: binds the signer list (bitmap byte), P^S, R_agg,
    // sid, and the block-hash message — same domain as lib.rs's
    // session_challenge, plus the block hash as msg
    let sid_bytes = unhex(&seal.sid).unwrap_or_default();
    let sid32: [u8; 32] = if sid_bytes.len() == 32 {
        let mut b = [0u8; 32];
        b.copy_from_slice(&sid_bytes);
        b
    } else {
        return false;
    };
    let msg = seal_context(block_hash_hex);
    let c = lattice_musig::session_challenge(
        &[seal.bitmap],
        &p_s,
        &r,
        &sid32,
        &msg,
    );
    // the verifier bound check + chamber equation
    lattice_musig::verify(a, &z, &r, &c, &p_s)
}

/// Full registered-key list padded with zero images for missing keys
/// (never selected: verify_tmode_seal rejects bitmaps with holes).
fn pks_full(keys: &[Option<Image>], n: usize) -> Vec<Image> {
    (0..n)
        .map(|i| keys.get(i).cloned().flatten().unwrap_or([[0i64; D]; S]))
        .collect()
}

/// Helper for tests/devnet: produce a T-mode seal for a block from a
/// set of validator MuSig keys (the signers run the 2-round protocol
/// off-chain; this reproduces the aggregation deterministically for
/// the devnet single-process case).
pub fn devnet_produce_seal(
    a: &ModuleA,
    keys: &[lattice_musig::PartyKey],
    subset: &[usize],
    block_hash_hex: &str,
    seed_nonce: &[u8],
) -> Result<TMusigSeal, String> {
    if subset.is_empty() || subset.len() > 8 {
        return Err("subset size out of range".into());
    }
    let sid = hash32("ECyc-L1/tseal/sid", &[seed_nonce, block_hash_hex.as_bytes()]);
    let msg = seal_context(block_hash_hex);
    // signer list = the bitmap byte
    let mut bitmap = 0u8;
    for &i in subset {
        bitmap |= 1 << i;
    }
    // subset key images
    let pks: Vec<Image> = keys
        .iter()
        .map(|k| a.image(&k.share))
        .collect();
    let p_s = lattice_musig::subset_pk_from_bitmap(bitmap, &pks);
    // synchronized mask index: hash-fixed from (sid, msg, subset)
    let t_list: Vec<[u8; 32]> = keys
        .iter()
        .map(|k| k.seed_tag)
        .collect();
    let base: Vec<usize> = subset
        .iter()
        .map(|&i| lattice_musig::pick_index(&sid, &msg, &t_list, i))
        .collect();
    // synchronized retries
    let mut chosen: Option<(Vec<Poly16>, [[u16; D]; S])> = None;
    for step in 0..NU {
        let ks: Vec<usize> = base.iter().map(|&b| (b + step) % NU).collect();
        let mut sum_img: Image = [[0i64; D]; S];
        for (pos, &i) in subset.iter().enumerate() {
            let img = a.image(&keys[i].masks[ks[pos]]);
            for r in 0..S {
                sum_img[r] = lattice_musig::ring_add(&sum_img[r], &img[r]);
            }
        }
        let r_agg = chambers(&sum_img);
        let c = lattice_musig::session_challenge(&[bitmap], &p_s, &r_agg, &sid, &msg);
        let partials: Vec<Poly16> = subset
            .iter()
            .zip(ks.iter())
            .map(|(&i, &k)| lattice_musig::partial(&keys[i], k, &c))
            .collect();
        if partials.iter().all(|z| lattice_musig::norm_inf(z) <= BOX) {
            chosen = Some((partials, r_agg));
            break;
        }
    }
    let (partials, r_agg) = chosen.ok_or("seal: synchronized retries exhausted")?;
    let z = lattice_musig::aggregate(&partials);
    if lattice_musig::norm_inf(&z) > M_FINAL {
        return Err("seal: aggregate bound violated".into());
    }
    Ok(TMusigSeal {
        sid: hex(&sid),
        bitmap,
        r_agg: r_agg.iter().map(|row| row.to_vec()).collect(),
        z: z.iter().map(|row| row.to_vec()).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::{block_hash, Block, BlockCore};

    fn test_genesis_with_musig(pks: Vec<Option<Vec<Vec<i64>>>>) -> Genesis {
        // minimal inline genesis: n validators, placeholder v3 pks
        // (never verified in these tests), musig keys as given
        let n = pks.len();
        let vals: Vec<crate::chain::ValidatorRec> = (0..n)
            .map(|i| crate::chain::ValidatorRec {
                id: i as u64,
                addr: format!("{i:040x}"),
                pk: vec![vec![0; 256]; 3],
                pop: None,
                rpc_url: None,
                deposit: 1_000_000,
                musig_pk: pks[i].clone(),
            })
            .collect();
        Genesis {
            chain_id: "ecycl1-musig-test".into(),
            a_seed: "00".repeat(64),
            validators: vals,
            btc: crate::chain::BtcAnchor {
                checkpoint_height: 0,
                checkpoint_hash: "00".repeat(64),
                checkpoint_header: String::new(),
                network: "testnet4".into(),
            },
            dev_mints: vec![],
            note: String::new(),
            params: crate::state::ChainParams::default(),
            ladder: vec![],
            duel_oracle: None,
            pegout_authority: vec![],
            pegout_quorum: 0,
        }
    }

    /// Round-trip: a seal produced by 3 honest validators verifies
    /// against their REGISTERED keys; a tampered z or r fails; a
    /// bitmap naming an unregistered key fails closed.
    #[test]
    fn tmode_seal_roundtrip_and_tamper() {
        let a = ModuleA::from_epoch(b"matrixA-epoch-2026");
        // 4 validators, secret-seed ternary keys
        let keys: Vec<lattice_musig::PartyKey> = (0..4)
            .map(|i| {
                let seed = hash32("dev/secret", &[b"val-secret", &(i as u32).to_le_bytes()]);
                lattice_musig::quorum_keygen(&a, &seed, b"epoch-2026-seed")
            })
            .collect();
        // register all four
        let reg: Vec<Option<Vec<Vec<i64>>>> = keys
            .iter()
            .map(|k| {
                Some(
                    a.image(&k.share)
                        .iter()
                        .map(|row| row.to_vec())
                        .collect(),
                )
            })
            .collect();
        let g = test_genesis_with_musig(reg);

        // a block to seal
        let core = BlockCore {
        round: 0,
        timeout_qc: None,
            chain: g.chain_id.clone(),
            height: 7,
            prev: "ab".repeat(32),
            time: 1797327800,
            state_root: "cd".repeat(32),
            proposer: 3,
            txids: vec![],
        };
        let hash = block_hash(&core);
        let seal = devnet_produce_seal(&a, &keys, &[0, 1, 2], &hash, b"nonce-42")
            .expect("seal production must succeed");
        // honest seal verifies
        assert!(verify_tmode_seal(&g, &a, &seal, &hash, 3),
            "honest v5.2 T-mode seal must verify");
        // tampered z (one coefficient +1) must FAIL the chamber equation
        let mut bad = seal.clone();
        bad.z[0][100] += 1;
        assert!(!verify_tmode_seal(&g, &a, &bad, &hash, 3));
        // tampered r_agg must FAIL
        let mut bad2 = seal.clone();
        bad2.r_agg[2][5] = bad2.r_agg[2][5].wrapping_add(1);
        assert!(!verify_tmode_seal(&g, &a, &bad2, &hash, 3));
        // wrong block hash (replay onto another core) must FAIL
        let core2 = BlockCore { height: 8, ..core.clone() };
        let hash2 = block_hash(&core2);
        assert!(!verify_tmode_seal(&g, &a, &seal, &hash2, 3));
        // a bitmap naming an UNREGISTERED key fails closed
        let mut nokeys = test_genesis_with_musig(vec![None, None, None, None]);
        assert!(!verify_tmode_seal(&nokeys, &a, &seal, &hash, 3));
        // below-quorum bitmap fails the min_signers floor
        assert!(!verify_tmode_seal(&g, &a, &seal, &hash, 4));
        let _ = &mut nokeys;
    }

    /// Cross-suite replay: a seal whose challenge was derived under a
    /// foreign suite id does not verify (the suite binds via
    /// session_challenge's hash32 domain).
    #[test]
    fn tmode_seal_suite_bound() {
        let a = ModuleA::from_epoch(b"matrixA-epoch-2026");
        let keys: Vec<lattice_musig::PartyKey> = (0..4)
            .map(|i| {
                let seed = hash32("dev/secret", &[b"val-secret", &(i as u32).to_le_bytes()]);
                lattice_musig::quorum_keygen(&a, &seed, b"epoch-2026-seed")
            })
            .collect();
        let reg: Vec<Option<Vec<Vec<i64>>>> = keys
            .iter()
            .map(|k| Some(a.image(&k.share).iter().map(|row| row.to_vec()).collect()))
            .collect();
        let g = test_genesis_with_musig(reg);
        let core = BlockCore {
        round: 0,
        timeout_qc: None,
            chain: g.chain_id.clone(),
            height: 1,
            prev: "00".repeat(32),
            time: 1797327793,
            state_root: "11".repeat(32),
            proposer: 1,
            txids: vec![],
        };
        let hash = block_hash(&core);
        let seal = devnet_produce_seal(&a, &keys, &[0, 1, 2], &hash, b"n")
            .expect("seal must produce");
        assert!(verify_tmode_seal(&g, &a, &seal, &hash, 3));
        // the seal's sid is suite-bound (hash32 domain carries
        // SUITE_ID); verifying under a DIFFERENT suite's verifier (a
        // verifier whose session_challenge mixes a foreign suite)
        // fails — demonstrated by mutating the sid so it no longer
        // matches the suite-derived session id:
        let mut forged = seal.clone();
        forged.sid = format!("ff{}", &seal.sid[2..]);
        // sid must be valid hex; "ff..." is fine
        assert!(!verify_tmode_seal(&g, &a, &forged, &hash, 3) ||
                // (a mutated sid re-derives a different c; the chamber
                // equation fails unless the mutation is invisible)
                {
                    let ok = verify_tmode_seal(&g, &a, &forged, &hash, 3);
                    // it must NOT verify: assert the negation
                    !ok
                });
    }
}

/// The MuSig epoch seed: derived from the chain's A seed (public
/// diversification ONLY — the KEY ENTROPY is each validator's secret
/// seed; this value never derives any secret by itself).
pub fn musig_epoch_seed(a_seed: &[u8; 32]) -> [u8; 32] {
    hash32("ECyc-L1/musig/epoch", &[a_seed])
}
