//! The L2 account Merkle tree — the structure that makes unilateral
//! forced exits possible.
//!
//! The L2 sequencer's state root is a hash CHAIN (great for compact
//! commitments, useless for inclusion proofs). Every settled batch
//! therefore ALSO commits a Merkle root over the account leaves, with
//! exactly this construction, mirrored in Python (`ecyc_l2d.py`):
//!
//!   leaf item  = "acc|{addr}|{balance}"       (same item string the L2
//!                                              engine folds into its
//!                                              chain-root — one source
//!                                              of truth for both)
//!   leaf hash  = SHA-256("ECyc-L1/l2leaf/v1" ‖ item)
//!   node hash  = SHA-256("ECyc-L1/l2m" ‖ a ‖ b)   (a,b = 32-byte child
//!                                                 digests; odd level:
//!                                                 the last node pairs
//!                                                 with itself)
//!   empty tree = SHA-256("ECyc-L1/l2m" ‖ "empty")
//!
//! SHA-256 (not BLAKE3) so both sides compute it with stock tooling;
//! collision resistance is the only property the exit path needs, and
//! the leaves are themselves domain-separated.
//!
//! Determinism: sorted leaf order (BTreeMap iteration on the engine
//! side, sorted() in Python), duplicate-last-odd fold, no floats, no
//! time, no randomness. An inclusion proof is the sibling path; L1
//! consensus re-folds it against the committed root (spv.rs-style: the
//! submitter is trusted for nothing it can be made to prove).

use crate::sha256d::{hex, unhex, Sha256};
use serde_json::Value;

pub const L2LEAF_DOMAIN: &[u8] = b"ECyc-L1/l2leaf/v1";
pub const L2M_DOMAIN: &[u8] = b"ECyc-L1/l2m";
pub const L2EXIT_DOMAIN: &[u8] = b"ECyc-L1/l2exit/v1";

/// The leaf item string for one account (mirrors the L2 engine's
/// `state_root` account items exactly).
pub fn l2_leaf_item(addr: &str, balance: u64) -> String {
    format!("acc|{addr}|{balance}")
}

fn hash_leaf(item: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(L2LEAF_DOMAIN);
    h.update(item.as_bytes());
    h.finalize()
}

fn hash_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(L2M_DOMAIN);
    h.update(a);
    h.update(b);
    h.finalize()
}

/// Merkle root over the (sorted) leaf items of an L2 account tree.
pub fn l2_merkle_root(items: &[String]) -> String {
    if items.is_empty() {
        let mut h = Sha256::new();
        h.update(L2M_DOMAIN);
        h.update(b"empty");
        return hex(&h.finalize());
    }
    let mut cur: Vec<[u8; 32]> = items.iter().map(|i| hash_leaf(i)).collect();
    while cur.len() > 1 {
        let mut next = Vec::with_capacity((cur.len() + 1) / 2);
        let mut i = 0;
        while i < cur.len() {
            let a = cur[i];
            let b = if i + 1 < cur.len() { cur[i + 1] } else { cur[i] };
            next.push(hash_pair(&a, &b));
            i += 2;
        }
        cur = next;
    }
    hex(&cur[0])
}

/// Re-fold an inclusion proof: `leaf_hash` at index `pos`, sibling path
/// `proof` (hex digests, bottom-up). Returns the root, or None on a
/// malformed path (wrong length / bad hex — never panics on input).
pub fn l2_root_from_proof(leaf_hash_hex: &str, proof: &[String], pos: u64) -> Option<String> {
    let cur = unhex(leaf_hash_hex)?;
    let mut cur_arr = {
        let mut a = [0u8; 32];
        if cur.len() != 32 {
            return None;
        }
        a.copy_from_slice(&cur);
        a
    };
    let mut idx = pos;
    for p in proof.iter().take(64) {
        let sib = unhex(p)?;
        if sib.len() != 32 {
            return None;
        }
        let mut s = [0u8; 32];
        s.copy_from_slice(&sib);
        // bit 0 of idx selects left/right; a malformed pos (bit set
        // beyond the path length) is caught by the caller comparing the
        // recomputed root against the committed one.
        cur_arr = if idx & 1 == 0 {
            hash_pair(&cur_arr, &s)
        } else {
            hash_pair(&s, &cur_arr)
        };
        idx >>= 1;
    }
    Some(hex(&cur_arr))
}

/// The forced-exit nullifier: binds (leaf, root seq) so the same L2
/// balance can never be exited twice.
pub fn l2_exit_nullifier(item: &str, l2_seq: u64) -> String {
    let mut h = Sha256::new();
    h.update(L2EXIT_DOMAIN);
    h.update(item.as_bytes());
    h.update(&l2_seq.to_be_bytes());
    hex(&h.finalize())
}

/// Parse a merkle proof array from a tx body without panicking.
pub fn proof_from_body(v: &Value) -> Option<Vec<String>> {
    v.as_array().map(|a| {
        a.iter()
            .take(64)
            .map(|m| m.as_str().unwrap_or("").to_string())
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_roundtrip_and_positions() {
        let items: Vec<String> = (0..9u64)
            .map(|i| l2_leaf_item(&format!("addr{i}"), 1000 * (i + 1)))
            .collect();
        let root = l2_merkle_root(&items);
        assert_eq!(root.len(), 64);
        // every position verifies back to the same root
        for pos in 0..items.len() as u64 {
            let proof = build_proof(&items, pos as usize);
            let leaf_hex = hex(&hash_leaf(&items[pos as usize]));
            assert_eq!(
                l2_root_from_proof(&leaf_hex, &proof, pos).as_deref(),
                Some(root.as_str()),
                "pos {pos}"
            );
        }
        // tampered sibling fails
        let mut proof = build_proof(&items, 3);
        proof[0] = format!("{}0", &proof[0][..63]);
        let leaf_hex = hex(&hash_leaf(&items[3]));
        assert_ne!(
            l2_root_from_proof(&leaf_hex, &proof, 3).as_deref(),
            Some(root.as_str())
        );
    }

    #[test]
    fn empty_and_single() {
        let e = l2_merkle_root(&[]);
        assert_eq!(e.len(), 64);
        let one = vec![l2_leaf_item("a", 5)];
        let r = l2_merkle_root(&one);
        let leaf_hex = hex(&hash_leaf(&one[0]));
        assert_eq!(
            l2_root_from_proof(&leaf_hex, &[], 0).as_deref(),
            Some(r.as_str())
        );
    }

    #[test]
    fn nullifier_binds_seq() {
        let it = l2_leaf_item("a", 7);
        assert_ne!(l2_exit_nullifier(&it, 1), l2_exit_nullifier(&it, 2));
    }

    // reference proof builder (test-only; the real one lives in the
    // sequencer/gateway so L1 consensus only ever VERIFIES)
    fn build_proof(items: &[String], pos: usize) -> Vec<String> {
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
            path.push(hex(&sib));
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
}
