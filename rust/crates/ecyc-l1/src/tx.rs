//! ECyc-L1 transactions: canonical form, txids, addresses and the
//! post-quantum signature wrapper (ECyc-SIS v3, ring 1).
//!
//! Canonical encoding: bodies are `serde_json::Value` objects; with
//! `preserve_order` disabled (the workspace default) object keys are
//! BTreeMap-sorted, so `serde_json::to_vec(body)` is a deterministic
//! canonical serialization. The txid is Bitcoin-style `sha256d` over
//! those bytes, displayed in natural (non-reversed) hex — L1 txids are
//! NOT displayed little-endian, only Bitcoin-side hashes are.
//!
//! Signatures: every transaction is authorized by an ECyc-SIS v3
//! (s=3, ℓ=16) signature over `TX_DOMAIN || txid_bytes`, verified via
//! the same certified path the v3 node uses: `verify_same_ring` plus
//! the sound CRT-companion check (`export_witness` +
//! `verify_in_crt_companion`). L1 consensus verifies exactly one
//! signature scheme — this one — and nothing else.

use crate::sha256d::{hex, sha256d};
use ecyc_ring::{D, PARAMS_Q1, SIG_L, SIG_S};
use ecyc_sig::{
    export_witness, sample_matrix, verify_in_crt_companion, verify_same_ring, Matrix, PublicKey,
    RingSisProof, Signer,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const TX_DOMAIN: &[u8] = b"ECyc-L1/tx/v1";
pub const BLOCK_DOMAIN: &[u8] = b"ECYC-L1/blk/v1";
pub const L2_DOMAIN: &[u8] = b"ECyc-L1/l2/v1";

pub type Poly = [i64; D];

/// The chain's public matrix seed (from genesis) + derived matrix.
pub struct Verifier {
    pub a_seed: [u8; 32],
    pub a: Matrix,
}

impl Verifier {
    pub fn new(a_seed: [u8; 32]) -> Self {
        Verifier {
            a_seed,
            a: sample_matrix(&a_seed, PARAMS_Q1.q),
        }
    }

    /// Full certified verification of one signature over `context`.
    pub fn verify_sig(&self, sig: &SigJson, context: &[u8]) -> bool {
        let Some(pk) = sig.pk_rows() else { return false };
        let Some(r_hi) = sig.rhi_rows() else { return false };
        let Some(z) = sig.z_rows() else { return false };
        let proof = RingSisProof { r_hi, z, tries: 0 };
        if !verify_same_ring(&self.a, &self.a_seed, &pk, &proof, context, &PARAMS_Q1) {
            return false;
        }
        match export_witness(&self.a, &self.a_seed, &pk, &proof, context, &PARAMS_Q1) {
            Ok(w) => verify_in_crt_companion(
                &self.a,
                &self.a_seed,
                &pk,
                &proof,
                &w,
                context,
                &PARAMS_Q1,
            ),
            Err(_) => false,
        }
    }
}

/// Deterministic account address of an ECyc-SIS public key:
/// `blake3("ECyc-L1/addr/v1" || A_seed || pk_bytes)[0..20]` as hex.
pub fn addr_of_pk(a_seed: &[u8; 32], pk: &PublicKey) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"ECyc-L1/addr/v1");
    h.update(a_seed);
    for row in pk.iter() {
        for v in row.iter() {
            h.update(&v.to_le_bytes());
        }
    }
    let d = h.finalize();
    hex(&d.as_bytes()[..20])
}

/// Convert raw pk rows (JSON wire shape) into a `PublicKey` — strict
/// shape check, `None` on any mismatch. For consensus paths that derive
/// an address from registered rows without panicking.
pub fn pk_from_rows(rows: &[Vec<i64>]) -> Option<PublicKey> {
    from_rows::<SIG_S>(rows)
}

/// JSON wire form of one ECyc-SIS signature (pk + proof rows).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SigJson {
    pub pk: Vec<Vec<i64>>,
    pub r_hi: Vec<Vec<i64>>,
    pub z: Vec<Vec<i64>>,
}

fn rows3<const N: usize>(a: &[[i64; D]; N]) -> Vec<Vec<i64>> {
    a.iter().map(|r| r.to_vec()).collect()
}

fn from_rows<const N: usize>(rows: &[Vec<i64>]) -> Option<[[i64; D]; N]> {
    if rows.len() != N {
        return None;
    }
    let mut out = [[0i64; D]; N];
    for (i, r) in rows.iter().enumerate() {
        if r.len() != D {
            return None;
        }
        out[i].copy_from_slice(r);
    }
    Some(out)
}

impl SigJson {
    pub fn sign(signer: &Signer, context: &[u8]) -> Result<SigJson, String> {
        let proof = signer
            .sign(context, 400_000)
            .map_err(|e| e.to_string())?;
        Ok(SigJson {
            pk: rows3(&signer.pk),
            r_hi: rows3(&proof.r_hi),
            z: rows3(&proof.z),
        })
    }

    pub fn pk_rows(&self) -> Option<PublicKey> {
        from_rows::<SIG_S>(&self.pk)
    }
    pub fn rhi_rows(&self) -> Option<[Poly; SIG_S]> {
        from_rows::<SIG_S>(&self.r_hi)
    }
    pub fn z_rows(&self) -> Option<[Poly; SIG_L]> {
        from_rows::<SIG_L>(&self.z)
    }

    pub fn address(&self, a_seed: &[u8; 32]) -> Option<String> {
        self.pk_rows().map(|pk| addr_of_pk(a_seed, &pk))
    }

    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("sig serialize")
    }
    pub fn from_value(v: &Value) -> Option<SigJson> {
        serde_json::from_value(v.clone()).ok()
    }
}

/// A fully signed transaction.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tx {
    pub body: Value,
    pub sig: SigJson,
}

impl Tx {
    pub fn from_value(v: &Value) -> Option<Tx> {
        serde_json::from_value(v.clone()).ok()
    }
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("tx serialize")
    }

    /// txid: `sha256d(canonical body bytes)`, natural byte order hex.
    pub fn txid(&self) -> String {
        txid_of_body(&self.body)
    }

    /// The signing context for this transaction's author.
    pub fn sign_context(&self) -> [u8; 45] {
        let mut ctx = [0u8; 45];
        ctx[..13].copy_from_slice(TX_DOMAIN);
        let id = sha256d(&serde_json::to_vec(&self.body).expect("body canonical"));
        ctx[13..].copy_from_slice(&id);
        ctx
    }

    pub fn verify_author(&self, v: &Verifier) -> Result<String, String> {
        let Some(addr) = self.sig.address(&v.a_seed) else {
            return Err("malformed signature rows".into());
        };
        if !v.verify_sig(&self.sig, &self.sign_context()) {
            return Err("invalid ECyc-SIS signature over txid".into());
        }
        Ok(addr)
    }
}

pub fn txid_of_body(body: &Value) -> String {
    hex(&sha256d(&serde_json::to_vec(body).expect("body canonical")))
}

/// Build a signed transaction from a body using `signer`.
pub fn sign_body(signer: &Signer, body: Value) -> Tx {
    let id = sha256d(&serde_json::to_vec(&body).expect("body canonical"));
    let mut ctx = [0u8; 45];
    ctx[..13].copy_from_slice(TX_DOMAIN);
    ctx[13..].copy_from_slice(&id);
    let sig = SigJson::sign(signer, &ctx).expect("sign");
    Tx { body, sig }
}

/// Build the committee attestation signing context for an L2 batch.
pub fn l2_context(seq: u64, prev_root: &str, new_root: &str, ops_digest: &str) -> [u8; 45] {
    let commit = serde_json::json!({
        "seq": seq,
        "prev_root": prev_root,
        "new_root": new_root,
        "ops_digest": ops_digest,
    });
    let id = sha256d(&serde_json::to_vec(&commit).expect("canonical"));
    let mut ctx = [0u8; 45];
    ctx[..13].copy_from_slice(L2_DOMAIN);
    ctx[13..].copy_from_slice(&id);
    ctx
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn seed32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in s.bytes().take(32).enumerate() {
            out[i] = b;
        }
        out
    }

    #[test]
    fn canonical_txid_is_order_independent() {
        // serde_json Value objects sort keys, so field order in the
        // source text cannot change the txid.
        let a: Value = serde_json::from_str(r#"{"amount": 5, "to": "x", "type": "transfer", "from": "y"}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"from": "y", "to": "x", "type": "transfer", "amount": 5}"#).unwrap();
        assert_eq!(txid_of_body(&a), txid_of_body(&b));
    }

    #[test]
    fn sign_verify_author_roundtrip() {
        let a_seed = seed32("ecyc-l1 test matrix seed 32 bytes");
        let v = Verifier::new(a_seed);
        let s = Signer::new(&PARAMS_Q1, a_seed, seed32("ecyc-l1 unit wallet key 32B!!"));
        let body = json!({"type": "transfer", "from": "irrelevant-at-signing", "to": "bb", "amount": 7});
        let tx = sign_body(&s, body);
        assert_eq!(tx.verify_author(&v).unwrap(), addr_of_pk(&a_seed, &s.pk));
        // wrong context fails
        assert!(!v.verify_sig(&tx.sig, b"ECyc-L1/tx/v1_different"));
        // tampered body fails
        let mut bad = tx.clone();
        bad.body["amount"] = json!(8);
        assert!(bad.verify_author(&v).is_err());
    }
}
