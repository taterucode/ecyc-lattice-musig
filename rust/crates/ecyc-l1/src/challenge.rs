//! The self-enforcing challenge ladder — consensus-verified claims that
//! pay out real value when someone breaks the assumptions, plus the
//! fault-injection locks and the proof-gated upgrade machinery.
//!
//! Four isolated tiers (genesis-configured, keys derived under the
//! `ECyc-L1/chal/v1` domain, NEVER colliding with validator/bridge/
//! sequencer/user key spaces — different derivation, different tables):
//!
//!   tier 0  toy-sanity    n=64,  k=2, q=7681,    beta=12   (~45-50 bit)
//!   tier 1  warmup-bkz    n=128, k=3, q=12289,   beta=16   (~75-80 bit)
//!   tier 2  near-miss     n=256, k=4, q=8380417, beta=20   (~105-110 bit,
//!                                                          alert on claim)
//!   tier 3  ecyc-sis-v3   the production instance itself
//!                          (safe-mode freeze on a valid forgery)
//!
//! Tiers 0-2 are plain SIS puzzles: find z ≠ 0 with A·z ≡ 0 (mod q),
//! ‖z‖∞ ≤ beta, where A is deterministically derived from
//! SHA-256(CHALLENGE_DOMAIN ‖ chain ‖ tier) — no secret exists, the
//! instance IS the vault's lock. Tier 3 is a designated-key forgery:
//! the challenge key's secret was discarded at genesis (anyone who can
//! produce a verifying signature over a designated challenge message
//! has broken the production instance).
//!
//! Determinism: SHA-256 streams (mirrored exactly in challenge-cli),
//! i64 arithmetic, no floats, no panics on untrusted input.

use crate::sha256d::{hex, unhex, Sha256};
use crate::tx::{SigJson, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const CHALLENGE_DOMAIN: &str = "ECyc-L1/chal/v1";
pub const LEAK_DOMAIN: &str = "ECyc-L1/leak/v1";
pub const DUEL_DOMAIN: &str = "ECyc-L1/duel/v1";
pub const UPGRADE_DOMAIN: &str = "ECyc-L1/upg/v1";

// ---------------------------------------------------------------- genesis

/// One ladder tier, as embedded in genesis. `v3` tiers carry the
/// challenge public key (secret discarded at genesis-build time).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LadderRec {
    pub tier: u64,
    pub name: String,
    /// "sis" = small SIS puzzle (n,k,q,beta); "v3" = designated-key
    /// forgery against the production instance
    pub scheme: String,
    #[serde(default)]
    pub n: u64,
    #[serde(default)]
    pub k: u64,
    #[serde(default)]
    pub q: u64,
    #[serde(default)]
    pub beta: u64,
    /// vault payout in sats (locked at genesis in the ladder table)
    pub amount: u64,
    /// L1 height after which an unclaimed vault cascades to the next
    /// tier; 0 = never expires
    #[serde(default)]
    pub expires_h: u64,
    /// v3 tiers: challenge public key rows (s x 256)
    #[serde(default)]
    pub pk: Option<Vec<Vec<i64>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct LadderVault {
    pub tier: u64,
    pub amount: u64,
    pub expires_h: u64,
    pub claimed: bool,
    pub claimed_by: Option<String>,
    pub claimed_at_h: Option<u64>,
    pub cascaded: bool,
}

impl LadderRec {
    /// Deterministic instance matrix A (k x n mod q) for "sis" tiers —
    /// SHA-256 stream, byte-for-byte mirrored in challenge-cli.
    pub fn instance_matrix(&self, chain_id: &str) -> Vec<Vec<i64>> {
        let mut a = Vec::with_capacity(self.k as usize);
        for i in 0..self.k {
            let mut row = Vec::with_capacity(self.n as usize);
            for j in 0..self.n {
                let mut h = Sha256::new();
                h.update(CHALLENGE_DOMAIN.as_bytes());
                h.update(b"|A|");
                h.update(chain_id.as_bytes());
                h.update(&self.tier.to_be_bytes());
                h.update(&i.to_be_bytes());
                h.update(&j.to_be_bytes());
                let d = h.finalize();
                row.push((u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
                    % self.q) as i64);
            }
            a.push(row);
        }
        a
    }

    /// Verify a small-SIS witness: z ≠ 0, ‖z‖∞ ≤ beta, A·z ≡ 0 (mod q).
    /// Returns the nullifier on success (binding the exact witness).
    pub fn verify_sis_witness(
        &self,
        chain_id: &str,
        z: &[i64],
    ) -> Result<String, String> {
        if self.scheme != "sis" {
            return Err(format!("tier {} is not a SIS puzzle tier", self.tier));
        }
        if z.len() as u64 != self.n {
            return Err(format!("witness length {} != n {}", z.len(), self.n));
        }
        let mut nonzero = false;
        for &v in z {
            if v.abs() > self.beta as i64 {
                return Err(format!("witness entry {v} outside [-beta,beta] (beta={})", self.beta));
            }
            if v != 0 {
                nonzero = true;
            }
        }
        if !nonzero {
            return Err("witness is the zero vector".into());
        }
        let a = self.instance_matrix(chain_id);
        for (i, row) in a.iter().enumerate() {
            let mut acc: i128 = 0;
            for (j, &a_ij) in row.iter().enumerate() {
                acc += a_ij as i128 * z[j] as i128;
            }
            if (acc % self.q as i128) != 0 {
                return Err(format!("row {i}: A·z not ≡ 0 (mod q) (got {acc})"));
            }
        }
        Ok(self.witness_nullifier(z))
    }

    /// Nullifier binding the exact witness bytes (replay protection:
    /// the same witness can only ever pay once).
    pub fn witness_nullifier(&self, z: &[i64]) -> String {
        let mut h = Sha256::new();
        h.update(CHALLENGE_DOMAIN.as_bytes());
        h.update(b"|nf|");
        h.update(&self.tier.to_be_bytes());
        for &v in z {
            h.update(&(v as i64).to_be_bytes());
        }
        hex(&h.finalize())
    }
}

/// The designated challenge message context for v3 forgery claims:
/// 32 bytes, derived from (tier, msg_index). The key holder never signs
/// these; only a break can produce a verifying signature.
pub fn v3_challenge_context(tier: u64, msg_index: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CHALLENGE_DOMAIN.as_bytes());
    h.update(b"|v3msg|");
    h.update(&tier.to_be_bytes());
    h.update(&msg_index.to_be_bytes());
    h.finalize()
}

// ---------------------------------------------------------------- state

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct LockRec {
    pub path: String, // "signer" | "verifier" | "bridge" | "committee"
    pub reason: String,
    pub evidence: Value,
    pub height: u64,
    pub cleared_by_upgrade: Option<String>, // bundle hash
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpgradeRec {
    pub bundle_hash: String,        // commitment to the full external bundle
    pub params: Value,              // n,k,q,beta (verifiable shape)
    pub estimator_bits: u64,        // claimed security bound (must be ≥ 128)
    pub acceptance_root: String,    // deterministic acceptance-suite root
    pub proposer: String,
    pub proposed_at_h: u64,
    pub activates_at_h: u64,        // deterministic: proposal + timelock blocks
    pub deposit: u64,               // slashed on a valid CounterProof
    pub status: String,             // "pending" | "rejected" | "activated"
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ChallengeState {
    pub vaults: BTreeMap<u64, LadderVault>,
    pub nullifiers: BTreeSet<String>,
    pub locks: BTreeMap<String, LockRec>,
    pub upgrade: Option<UpgradeRec>,
    pub safe_mode: bool,
    pub safe_mode_reason: Option<String>,
}
use std::collections::BTreeSet;

// ---------------------------------------------------------------- claims

pub struct ClaimOutcome {
    pub receipt: Value,
    pub payout: u64,
    pub tier: u64,
}

/// Verify and execute one `attest kind:"challenge_claim"`.
/// `ladder` comes from genesis (consensus data), `cs` is the mutable
/// challenge state. Safe-mode does NOT block challenge claims — they
/// are one of the three always-operational paths (with CounterProof
/// and forced exits).
pub fn apply_challenge_claim(
    recs: &BTreeMap<u64, LadderRec>,
    cs: &mut ChallengeState,
    chain_id: &str,
    claimant: &str,
    tier: u64,
    witness: &Value,
    height: u64,
    v: &Verifier,
) -> Result<ClaimOutcome, String> {
    let rec = recs.get(&tier).ok_or_else(|| format!("no ladder tier {tier}"))?;
    let vault = cs
        .vaults
        .get_mut(&tier)
        .ok_or_else(|| format!("no vault for tier {tier}"))?;
    if vault.claimed {
        return Err(format!("tier {tier} vault already claimed by {:?}", vault.claimed_by));
    }
    if vault.amount == 0 {
        return Err(format!("tier {tier} vault is empty (cascaded)"));
    }

    let nullifier = match rec.scheme.as_str() {
        "sis" => {
            let z: Vec<i64> = witness
                .get("z")
                .and_then(Value::as_array)
                .ok_or("witness.z array required")?
                .iter()
                .take(1024)
                .map(|x| x.as_i64().ok_or("witness entries must be integers".to_string()).map_err(|e| e.to_string()))
                .collect::<Result<Vec<i64>, String>>()?;
            rec.verify_sis_witness(chain_id, &z)?
        }
        "v3" => {
            // designated-key forgery against the production instance
            let msg_index = witness
                .get("msg_index")
                .and_then(Value::as_u64)
                .ok_or("witness.msg_index required")?;
            let sig_v = witness.get("sig").ok_or("witness.sig required")?;
            let sig = SigJson::from_value(sig_v).ok_or("malformed sig rows")?;
            let Some(pk) = sig.pk_rows() else {
                return Err("malformed sig pk".into());
            };
            let registered = rec
                .pk
                .as_ref()
                .ok_or("v3 tier missing challenge pk in genesis")?;
            let pk_eq = pk.len() == registered.len()
                && pk.iter()
                    .zip(registered.iter())
                    .all(|(a, b)| a.as_slice() == b.as_slice());
            if !pk_eq {
                return Err("claim pk != designated challenge pk".into());
            }
            let ctx = v3_challenge_context(tier, msg_index);
            if !v.verify_sig(&sig, &ctx) {
                return Err("signature does not verify against the challenge key".into());
            }
            // a verifying signature over a DESIGNATED message from a key
            // whose secret was discarded = a break of the production
            // instance. Nullifier binds (tier, msg_index, z digest).
            let mut h = Sha256::new();
            h.update(CHALLENGE_DOMAIN.as_bytes());
            h.update(b"|nf3|");
            h.update(&tier.to_be_bytes());
            h.update(&msg_index.to_be_bytes());
            for row in &sig.z {
                for c in row {
                    h.update(&c.to_be_bytes());
                }
            }
            hex(&h.finalize())
        }
        other => return Err(format!("unknown ladder scheme '{other}'")),
    };

    if cs.nullifiers.contains(&nullifier) {
        return Err("witness nullifier already spent".into());
    }
    cs.nullifiers.insert(nullifier);

    // tier hooks
    let mut alert = false;
    let mut freeze = false;
    match tier {
        0 | 1 => {}
        2 => alert = true,
        _ => {
            // tier 3 (and any future high tier): the production
            // instance is broken — freeze everything routine
            freeze = true;
        }
    }
    if freeze && !cs.safe_mode {
        cs.safe_mode = true;
        cs.safe_mode_reason = Some(format!("tier {tier} forgery claimed at height {height}"));
    }

    // payout
    let payout = vault.amount;
    vault.claimed = true;
    vault.claimed_by = Some(claimant.to_string());
    vault.claimed_at_h = Some(height);

    Ok(ClaimOutcome {
        receipt: json!({
            "type": "challenge_claim", "tier": tier, "name": rec.name,
            "payout_sats": payout, "claimed_by": claimant,
            "alert": alert, "safe_mode_frozen": freeze, "height": height,
        }),
        payout,
        tier,
    })
}

/// `attest kind:"nonce_leak"` — two verifying signatures from the same
/// registered challenge key over DIFFERENT designated messages that
/// share the same commitment r_hi but differ in z: a mask-reuse break
/// (the classic fatal signer bug). Locks the "signer" path.
pub fn apply_nonce_leak(
    recs: &BTreeMap<u64, LadderRec>,
    cs: &mut ChallengeState,
    tier: u64,
    sig_a: &Value,
    sig_b: &Value,
    msg_a: u64,
    msg_b: u64,
    height: u64,
    v: &Verifier,
) -> Result<Value, String> {
    let rec = recs.get(&tier).ok_or_else(|| format!("no ladder tier {tier}"))?;
    if rec.scheme != "v3" {
        return Err("nonce leak applies to v3 challenge keys".into());
    }
    let parse = |sv: &Value| -> Result<SigJson, String> {
        SigJson::from_value(sv).ok_or_else(|| "malformed sig".to_string())
    };
    let (sa, sb) = (parse(sig_a)?, parse(sig_b)?);
    if msg_a == msg_b {
        return Err("designated messages must differ".into());
    }
    for (s, idx) in [(&sa, msg_a), (&sb, msg_b)] {
        let Some(pk) = s.pk_rows() else {
            return Err("malformed pk rows".into());
        };
        let registered = rec.pk.as_ref().ok_or("tier missing pk")?;
        let pk_eq = pk.len() == registered.len()
            && pk.iter().zip(registered.iter()).all(|(a, b)| a.as_slice() == b.as_slice());
        if !pk_eq {
            return Err("sig pk != designated challenge pk".into());
        }
        if !v.verify_sig(s, &v3_challenge_context(tier, idx)) {
            return Err("signature does not verify".into());
        }
    }
    // same commitment, different response = mask reuse
    if sa.r_hi != sb.r_hi {
        return Err("r_hi differs — not a mask reuse".into());
    }
    if sa.z == sb.z {
        return Err("z identical — same signature, not a reuse".into());
    }
    cs.locks.insert(
        "signer".into(),
        LockRec {
            path: "signer".into(),
            reason: "nonce/mask reuse demonstrated against a challenge key".into(),
            evidence: json!({"tier": tier, "msg_a": msg_a, "msg_b": msg_b}),
            height,
            cleared_by_upgrade: None,
        },
    );
    Ok(json!({"type": "leak_lock", "path": "signer", "tier": tier, "height": height}))
}

/// `attest kind:"norm_leak"` — a signature that VERIFIES through the
/// full certified path while its response violates the public norm
/// bound ‖z‖∞ ≤ B−w (impossible by construction if the implementation
/// is correct; a valid witness is an implementation flaw). Locks
/// "verifier".
pub fn apply_norm_leak(
    recs: &BTreeMap<u64, LadderRec>,
    cs: &mut ChallengeState,
    tier: u64,
    msg_index: u64,
    sig_v: &Value,
    height: u64,
    v: &Verifier,
) -> Result<Value, String> {
    let rec = recs.get(&tier).ok_or_else(|| format!("no ladder tier {tier}"))?;
    if rec.scheme != "v3" {
        return Err("norm leak applies to v3 challenge keys".into());
    }
    let sig = SigJson::from_value(sig_v).ok_or("malformed sig")?;
    let Some(pk) = sig.pk_rows() else {
        return Err("malformed pk rows".into());
    };
    let registered = rec.pk.as_ref().ok_or("tier missing pk")?;
    let pk_eq = pk.len() == registered.len()
        && pk.iter().zip(registered.iter()).all(|(a, b)| a.as_slice() == b.as_slice());
    if !pk_eq {
        return Err("sig pk != designated challenge pk".into());
    }
    if !v.verify_sig(&sig, &v3_challenge_context(tier, msg_index)) {
        return Err("signature does not verify — not a leak, just invalid".into());
    }
    let Some(z) = sig.z_rows() else {
        return Err("malformed z rows".into());
    };
    if ecyc_sig::response_in_box(&z) {
        return Err("response is inside the norm bound — nothing leaked".into());
    }
    let mut mx = 0i64;
    for row in &z {
        for &c in row {
            mx = mx.max(c.abs());
        }
    }
    cs.locks.insert(
        "verifier".into(),
        LockRec {
            path: "verifier".into(),
            reason: "out-of-box response accepted by the certified path".into(),
            evidence: json!({"tier": tier, "msg_index": msg_index, "max_abs_coeff": mx}),
            height,
            cleared_by_upgrade: None,
        },
    );
    Ok(json!({"type": "leak_lock", "path": "verifier", "tier": tier, "height": height}))
}

/// `attest kind:"diff_duel"` — a transcript on which the Rust L1
/// verifier and the C++ btc-port verifier DISAGREE. The Rust verdict
/// is recomputed on-chain; the C++ verdict must be attested by the
/// designated duel oracle (genesis key, PoP-checked, deposit-backed).
/// Locks the affected path until an upgrade clears it.
pub fn apply_diff_duel(
    oracle_pk: &Option<Vec<Vec<i64>>>,
    cs: &mut ChallengeState,
    tier: u64,
    msg_index: u64,
    sig_v: &Value,
    cpp_verdict: &str,
    oracle_sig: &Value,
    height: u64,
    v: &Verifier,
) -> Result<Value, String> {
    let oracle = oracle_pk.as_ref().ok_or("duel oracle not configured in genesis")?;
    let sig = SigJson::from_value(sig_v).ok_or("malformed duel transcript sig")?;
    let osig = SigJson::from_value(oracle_sig).ok_or("malformed oracle sig")?;
    let Some(pk) = osig.pk_rows() else {
        return Err("malformed oracle pk".into());
    };
    let pk_eq = pk.len() == oracle.len()
        && pk.iter().zip(oracle.iter()).all(|(a, b)| a.as_slice() == b.as_slice());
    if !pk_eq {
        return Err("oracle pk mismatch".into());
    }
    // oracle signs the duel statement itself
    let mut st = Sha256::new();
    st.update(DUEL_DOMAIN.as_bytes());
    st.update(&tier.to_be_bytes());
    st.update(&msg_index.to_be_bytes());
    st.update(cpp_verdict.as_bytes());
    let mut ctx = Vec::new();
    ctx.extend_from_slice(DUEL_DOMAIN.as_bytes());
    ctx.extend_from_slice(&st.finalize());
    if !v.verify_sig(&osig, &ctx) {
        return Err("oracle attestation invalid".into());
    }
    if !matches!(cpp_verdict, "ACCEPT" | "REJECT") {
        return Err("cpp_verdict must be ACCEPT or REJECT".into());
    }
    // recompute the Rust verdict on-chain
    let Some(pk2) = sig.pk_rows() else {
        return Err("malformed transcript pk".into());
    };
    let _ = pk2;
    let rust_accept = v.verify_sig(&sig, &v3_challenge_context(tier, msg_index));
    let cpp_accept = cpp_verdict == "ACCEPT";
    if rust_accept == cpp_accept {
        return Err(format!(
            "no divergence: rust={} cpp={}",
            if rust_accept { "ACCEPT" } else { "REJECT" },
            cpp_verdict
        ));
    }
    let path = if rust_accept { "verifier" } else { "signer" };
    cs.locks.insert(
        path.into(),
        LockRec {
            path: path.into(),
            reason: "rust/c++ verdict divergence (differential duel)".into(),
            evidence: json!({"tier": tier, "msg_index": msg_index,
                             "rust": if rust_accept {"ACCEPT"} else {"REJECT"},
                             "cpp": cpp_verdict}),
            height,
            cleared_by_upgrade: None,
        },
    );
    Ok(json!({"type": "duel_lock", "path": path, "tier": tier, "height": height}))
}

/// `attest kind:"proof_upgrade"` — register an upgrade bundle. The
/// deterministic 72-hour timelock is measured in L1 blocks
/// (params.upgrade_timelock_blocks; live = 4320 = 72h at 60s — the
/// equivalence is stated in genesis). Safe mode blocks routine
/// upgrades.
pub fn apply_proof_upgrade(
    cs: &mut ChallengeState,
    body: &Value,
    proposer: &str,
    height: u64,
    timelock_blocks: u64,
    min_bits: u64,
) -> Result<Value, String> {
    if cs.safe_mode {
        return Err("safe mode: routine upgrades are frozen".into());
    }
    if let Some(u) = &cs.upgrade {
        if u.status == "pending" {
            return Err("an upgrade is already pending".into());
        }
    }
    let bundle_hash = body
        .get("bundle_hash")
        .and_then(Value::as_str)
        .ok_or("bundle_hash required")?;
    if unhex(bundle_hash).map(|b| b.len() != 32).unwrap_or(true) {
        return Err("bundle_hash must be 32-byte hex".into());
    }
    let acceptance_root = body
        .get("acceptance_root")
        .and_then(Value::as_str)
        .ok_or("acceptance_root required")?;
    if unhex(acceptance_root).map(|b| b.len() != 32).unwrap_or(true) {
        return Err("acceptance_root must be 32-byte hex".into());
    }
    let estimator_bits = body
        .get("estimator_bits")
        .and_then(Value::as_u64)
        .ok_or("estimator_bits required")?;
    if estimator_bits < min_bits {
        return Err(format!("estimator_bits {estimator_bits} < required {min_bits}"));
    }
    // the params tuple is carried inline so CounterProof can verify
    // against it without trusting the external bundle
    let params = body.get("params").cloned().ok_or("params required")?;
    for f in ["n", "k", "q", "beta"] {
        if params.get(f).and_then(Value::as_u64).is_none() {
            return Err(format!("params.{f} required (u64)"));
        }
    }
    let deposit = body.get("deposit").and_then(Value::as_u64).unwrap_or(0);
    let rec = UpgradeRec {
        bundle_hash: bundle_hash.to_lowercase(),
        params,
        estimator_bits,
        acceptance_root: acceptance_root.to_lowercase(),
        proposer: proposer.to_string(),
        proposed_at_h: height,
        activates_at_h: height.saturating_add(timelock_blocks),
        deposit,
        status: "pending".into(),
    };
    let out = json!({"type": "proof_upgrade", "bundle": rec.bundle_hash,
                     "activates_at_h": rec.activates_at_h,
                     "timelock_blocks": timelock_blocks,
                     "deposit": rec.deposit});
    cs.upgrade = Some(rec);
    Ok(out)
}

/// `attest kind:"counter_proof"` — cancel a pending upgrade with a
/// verifiable counterexample: a SOLVED SIS instance at the upgrade's
/// proposed parameters, proving the claimed `estimator_bits` bound
/// false. Slash the proposer's deposit to the counter.
pub fn apply_counter_proof(
    cs: &mut ChallengeState,
    chain_id: &str,
    counter: &str,
    witness: &Value,
    height: u64,
) -> Result<Value, String> {
    let Some(u) = cs.upgrade.as_mut() else {
        return Err("no upgrade registered".into());
    };
    if u.status != "pending" {
        return Err(format!("upgrade is {} — nothing to counter", u.status));
    }
    if counter != u.proposer {
        // anyone may counter; the slash goes to the counter
    }
    let n = u.params.get("n").and_then(Value::as_u64).unwrap_or(0);
    let k = u.params.get("k").and_then(Value::as_u64).unwrap_or(0);
    let q = u.params.get("q").and_then(Value::as_u64).unwrap_or(0);
    let beta = u.params.get("beta").and_then(Value::as_u64).unwrap_or(0);
    let probe = LadderRec {
        tier: u64::MAX,
        name: "counterproof-probe".into(),
        scheme: "sis".into(),
        n, k, q, beta,
        amount: 0,
        expires_h: 0,
        pk: None,
    };
    // the probe instance is derived from the UPGRADE's bundle hash so it
    // binds to this exact proposal (not to a tier)
    let z: Vec<i64> = witness
        .get("z")
        .and_then(Value::as_array)
        .ok_or("witness.z required")?
        .iter()
        .take(1024)
        .map(|x| x.as_i64().ok_or_else(|| "entries must be integers".to_string()).map_err(|e| e.to_string()))
        .collect::<Result<Vec<i64>, String>>()?;
    // verify against a bundle-bound instance
    verify_probe(&probe, chain_id, &u.bundle_hash, &z)?;

    u.status = "rejected".into();
    let slashed = u.deposit;
    u.deposit = 0;
    let receipt = json!({
        "type": "counter_proof", "bundle": u.bundle_hash,
        "rejected": true, "slashed_sats": slashed, "to": counter,
        "height": height,
    });
    Ok(receipt)
}

fn verify_probe(rec: &LadderRec, chain_id: &str, bundle_hash: &str, z: &[i64]) -> Result<(), String> {
    if z.len() as u64 != rec.n {
        return Err(format!("witness length {} != n {}", z.len(), rec.n));
    }
    let mut nonzero = false;
    for &v in z {
        if v.abs() > rec.beta as i64 {
            return Err(format!("entry {v} outside beta {}", rec.beta));
        }
        if v != 0 {
            nonzero = true;
        }
    }
    if !nonzero {
        return Err("zero witness".into());
    }
    // bundle-bound instance matrix
    let bh = unhex(bundle_hash).ok_or("bad bundle hash")?;
    let mut a = Vec::with_capacity(rec.k as usize);
    for i in 0..rec.k {
        let mut row = Vec::with_capacity(rec.n as usize);
        for j in 0..rec.n {
            let mut h = Sha256::new();
            h.update(UPGRADE_DOMAIN.as_bytes());
            h.update(b"|A|");
            h.update(&bh);
            h.update(chain_id.as_bytes());
            h.update(&i.to_be_bytes());
            h.update(&j.to_be_bytes());
            let d = h.finalize();
            row.push((u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
                % rec.q) as i64);
        }
        a.push(row);
    }
    for (i, row) in a.iter().enumerate() {
        let mut acc: i128 = 0;
        for (j, &a_ij) in row.iter().enumerate() {
            acc += a_ij as i128 * z[j] as i128;
        }
        if (acc % rec.q as i128) != 0 {
            return Err(format!("probe row {i} not ≡ 0 (mod q)"));
        }
    }
    Ok(())
}

/// Activate a pending upgrade whose timelock has elapsed. Deterministic:
/// called from the ladder tick with the current height; clears any locks
/// marked by this upgrade's acceptance (locks cleared by upgrade = all,
/// since the bundle's acceptance suite covers the fixed paths).
pub fn maybe_activate_upgrade(cs: &mut ChallengeState, height: u64) -> Option<Value> {
    let u = cs.upgrade.as_ref()?;
    if u.status != "pending" || height < u.activates_at_h {
        return None;
    }
    let bundle = u.bundle_hash.clone();
    let rec = cs.upgrade.as_mut()?;
    rec.status = "activated".into();
    // an activated fix clears the fault-injection locks
    let cleared: Vec<String> = cs.locks.keys().cloned().collect();
    for path in &cleared {
        if let Some(l) = cs.locks.get_mut(path) {
            l.cleared_by_upgrade = Some(bundle.clone());
        }
    }
    // activated locks stop blocking: remove them
    for path in cleared {
        cs.locks.remove(&path);
    }
    Some(json!({"type": "upgrade_activated", "bundle": bundle, "height": height}))
}

/// Deterministic cascade: at each height, expired unclaimed vaults roll
/// their funds to the next tier (pure function of height — same result
/// on every replica).
pub fn ladder_tick(cs: &mut ChallengeState, recs: &BTreeMap<u64, LadderRec>, height: u64) -> Vec<Value> {
    let mut events = Vec::new();
    let mut order: Vec<u64> = recs.keys().cloned().collect();
    order.sort_unstable();
    for w in order.windows(2) {
        let (t, next) = (w[0], w[1]);
        let Some(vault) = cs.vaults.get(&t) else { continue };
        let expires = vault.expires_h;
        let claimed = vault.claimed;
        let cascaded = vault.cascaded;
        let amount = vault.amount;
        if expires > 0 && height >= expires && !claimed && !cascaded && amount > 0 {
            if let Some(v) = cs.vaults.get_mut(&t) {
                v.cascaded = true;
                v.amount = 0;
            }
            if let Some(nv) = cs.vaults.get_mut(&next) {
                if !nv.claimed {
                    nv.amount += amount;
                    events.push(json!({"type": "ladder_cascade", "from_tier": t,
                                        "to_tier": next, "amount": amount, "height": height}));
                }
            }
        }
    }
    events
}

/// The tier-2 alert event is surfaced through the receipt; this helper
/// lets the node's metrics layer detect it without parsing receipts.
pub fn tier_alerts(recs: &BTreeMap<u64, LadderRec>) -> Vec<u64> {
    recs.values().filter(|r| r.tier == 2).map(|r| r.tier).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::Verifier;
    use ecyc_ring::PARAMS_Q1;

    fn seed32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in s.bytes().take(32).enumerate() {
            out[i] = b;
        }
        out
    }

    /// Synthetic easy SIS tier (k=1, n=8, q=101, beta=60): a short
    /// kernel vector exists by construction (cross-product of the
    /// first two entries, centered). The REAL devnet tiers 0-2 are
    /// hash-derived instances of the documented difficulty.
    #[test]
    fn sis_verifier_accepts_and_rejects() {
        let rec = LadderRec {
            tier: 99, name: "unit-easy".into(), scheme: "sis".into(),
            n: 8, k: 1, q: 101, beta: 60, amount: 1000, expires_h: 0, pk: None,
        };
        let a = rec.instance_matrix("test-chain");
        let center = |v: i64| ((v % 101) + 101 + 50) % 101 - 50;
        let z = vec![center(-a[0][1]), center(a[0][0]), 0, 0, 0, 0, 0, 0];
        assert!(rec.verify_sis_witness("test-chain", &z).is_ok(),
                "cross-product kernel vector must verify");

        // tampered: one entry bumped outside beta
        let mut bad = z.clone();
        bad[0] = 61;
        assert!(rec.verify_sis_witness("test-chain", &bad).is_err());
        // zero vector
        assert!(rec.verify_sis_witness("test-chain", &vec![0i64; 8]).is_err());
        // wrong length
        assert!(rec.verify_sis_witness("test-chain", &z[..7]).is_err());
        // nonzero non-kernel vector (kernel + e_0: still a kernel vector
        // only if A[0][0] ≡ 0 mod q — a deterministic instance property)
        let mut not_kernel = z.clone();
        not_kernel[0] += 1;
        assert!(rec.verify_sis_witness("test-chain", &not_kernel).is_err());
        // wrong chain => different instance => rejection
        assert!(rec.verify_sis_witness("other-chain", &z).is_err());
    }

    #[test]
    fn cascade_rollover_is_deterministic() {
        let mut recs = BTreeMap::new();
        for (t, amt, exp) in [(0u64, 100u64, 10u64), (1u64, 200u64, 20u64), (2u64, 300u64, 0u64)] {
            recs.insert(t, LadderRec {
                tier: t, name: format!("t{t}"), scheme: "sis".into(),
                n: 8, k: 1, q: 101, beta: 60, amount: amt, expires_h: exp, pk: None,
            });
        }
        let mut cs = ChallengeState::default();
        for (t, r) in &recs {
            cs.vaults.insert(*t, LadderVault {
                tier: *t, amount: r.amount, expires_h: r.expires_h,
                claimed: false, claimed_by: None, claimed_at_h: None, cascaded: false,
            });
        }
        // before expiry: no events
        assert!(ladder_tick(&mut cs, &recs, 9).is_empty());
        // at expiry h=10: tier0 -> tier1
        let ev = ladder_tick(&mut cs, &recs, 10);
        assert_eq!(ev.len(), 1);
        assert_eq!(cs.vaults[&1].amount, 300);
        assert_eq!(cs.vaults[&0].amount, 0);
        assert!(cs.vaults[&0].cascaded);
        // re-tick at same height: no double cascade
        assert!(ladder_tick(&mut cs, &recs, 10).is_empty());
        assert_eq!(cs.vaults[&1].amount, 300);
        // h=20: tier1 (now 300) -> tier2
        let ev = ladder_tick(&mut cs, &recs, 20);
        assert_eq!(ev.len(), 1);
        assert_eq!(cs.vaults[&2].amount, 600);
    }

    #[test]
    fn upgrade_timelock_counterproof_and_activation() {
        let mut cs = ChallengeState::default();
        let body = serde_json::json!({
            "bundle_hash": "aa".repeat(32),
            "acceptance_root": "bb".repeat(32),
            "estimator_bits": 128,
            "deposit": 500,
            "params": {"n": 64, "k": 2, "q": 7681, "beta": 12},
        });
        let rec = apply_proof_upgrade(&mut cs, &body, "proposer", 100, 5, 128).unwrap();
        assert_eq!(rec["activates_at_h"], 105);
        // premature activation is a no-op
        assert!(maybe_activate_upgrade(&mut cs, 104).is_none());
        // duplicate proposals blocked while pending
        assert!(apply_proof_upgrade(&mut cs, &body, "other", 110, 5, 128).is_err());
        // insufficient bits blocked
        let weak = serde_json::json!({
            "bundle_hash": "cc".repeat(32),
            "acceptance_root": "dd".repeat(32),
            "estimator_bits": 96,
            "params": {"n": 64, "k": 2, "q": 7681, "beta": 12},
        });
        assert!(apply_proof_upgrade(&mut cs, &weak, "p", 110, 5, 128).is_err());
        // activation after the timelock
        assert!(maybe_activate_upgrade(&mut cs, 105).is_some());
        assert_eq!(cs.upgrade.as_ref().unwrap().status, "activated");

        // counterproof on a fresh pending upgrade: no witness -> error;
        // witness against the bundle-bound instance -> rejected
        let body2 = serde_json::json!({
            "bundle_hash": "ee".repeat(32),
            "acceptance_root": "ff".repeat(32),
            "estimator_bits": 128,
            "deposit": 700,
            "params": {"n": 8, "k": 1, "q": 101, "beta": 60},
        });
        apply_proof_upgrade(&mut cs, &body2, "proposer2", 200, 5, 128).unwrap();
        let bad_witness = serde_json::json!({"z": [0, 0, 0, 0, 0, 0, 0, 0]});
        assert!(apply_counter_proof(&mut cs, "test-chain", "counter", &bad_witness, 201).is_err());
        // solve the bundle-bound instance (k=1: cross product of row 0)
        let probe = LadderRec {
            tier: u64::MAX, name: "probe".into(), scheme: "sis".into(),
            n: 8, k: 1, q: 101, beta: 60, amount: 0, expires_h: 0, pk: None,
        };
        let bh = "ee".repeat(32);
        let mut a = Vec::new();
        for j in 0u64..8 {
            let mut h = Sha256::new();
            h.update(UPGRADE_DOMAIN.as_bytes());
            h.update(b"|A|");
            h.update(&unhex(&bh).unwrap());
            h.update(b"test-chain");
            h.update(&0u64.to_be_bytes());
            h.update(&j.to_be_bytes());
            let d = h.finalize();
            a.push((u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]) % 101) as i64);
        }
        let center = |v: i64| ((v % 101) + 101 + 50) % 101 - 50;
        let z = vec![center(-a[1]), center(a[0]), 0, 0, 0, 0, 0, 0];
        let good = serde_json::json!({"z": z});
        let rec = apply_counter_proof(&mut cs, "test-chain", "counter", &good, 202).unwrap();
        assert_eq!(rec["slashed_sats"], 700);
        assert_eq!(cs.upgrade.as_ref().unwrap().status, "rejected");
        let _ = probe;
    }

    #[test]
    fn v3_challenge_context_binding() {
        let a = v3_challenge_context(3, 0);
        let b = v3_challenge_context(3, 1);
        let c = v3_challenge_context(2, 0);
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn duel_requires_oracle_and_divergence() {
        // no oracle configured -> error
        let mut cs = ChallengeState::default();
        let v = Verifier::new(seed32("duel test a seed 32 bytes pad!"));
        let sig_v = serde_json::json!({});
        let r = apply_diff_duel(&None, &mut cs, 3, 0, &sig_v, "ACCEPT",
                                &serde_json::json!({}), 1, &v);
        assert!(r.is_err());
        assert!(cs.locks.is_empty());
    }
}
