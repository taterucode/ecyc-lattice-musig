//! Blocks, genesis, and quorum validation.
//!
//! Block signing context: `BLOCK_DOMAIN || block_hash_bytes`, where
//! `block_hash = sha256d(canonical core JSON)` (core = chain, height,
//! prev, time, state_root, proposer, txids). A block is valid when it
//! extends the finalized tip, its transactions apply cleanly to the
//! parent state producing exactly `core.state_root`, and it carries
//! ECyc-SIS signatures from a quorum of genesis-registered validators
//! — each signature's public key must EQUAL the registered validator
//! key (identity binding, not just self-declared pk).

use crate::challenge::{self, LadderRec};
use crate::state::{ChainParams, ChainState};
use crate::tx::{SigJson, Tx, Verifier};
use crate::sha256d::{hex, sha256d, unhex};
use serde::{Deserialize, Serialize};

pub const BLOCK_DOMAIN: &[u8] = b"ECyc-L1/blk/v1";
pub const POP_DOMAIN: &[u8] = b"ECyc-L1/pop/v1";
/// Peg-out authority approvals: every authority member signs this
/// domain over the canonical intent statement (see
/// `pegout_approval_context`). Same domain-separation discipline as
/// every other protocol context — approvals can never be replayed as
/// transactions, block signatures, or committee attestations.
pub const PEGOUT_DOMAIN: &[u8] = b"ECyc-L1/pegout/v1";

/// One authority approval over a peg-out intent (wire form).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PegoutApproval {
    pub index: u64,
    pub sig: SigJson,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidatorRec {
    pub id: u64,
    pub addr: String,
    pub pk: Vec<Vec<i64>>,
    pub pop: Option<SigJson>, // proof-of-possession over POP_DOMAIN||addr bytes
    pub rpc_url: Option<String>,
    /// Registered stake cap for slashing (sats); the validator's L1
    /// balance is debited up to this cap on a convicted equivocation.
    #[serde(default)]
    pub deposit: u64,
    /// Registered v5.2 MuSig key image (s rows x d coefficients mod
    /// q1) written by make-genesis from the validator's secret seed:
    /// matrix A from musig_epoch_seed(a_seed), secret from
    /// hash32("ECyc-L1/musig/valsecret", seed) expanded ternary; the
    /// image is A·x. Every node re-checks it at seal-verify time and
    /// pawfund_seal re-derives it from the seed files as the
    /// from-source rebuild gate.
    #[serde(default)]
    pub musig_pk: Option<Vec<Vec<i64>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BtcAnchor {
    pub network: String,
    pub checkpoint_height: u32,
    pub checkpoint_hash: String,
    pub checkpoint_header: String, // 160 hex chars
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Genesis {
    pub chain_id: String,
    pub a_seed: String, // 64 hex chars
    pub validators: Vec<ValidatorRec>,
    pub btc: BtcAnchor,
    pub dev_mints: Vec<(String, u64)>,
    pub note: String,
    pub params: ChainParams,
    /// The challenge ladder (tiers 0-3). Keys derive under the
    /// ECyc-L1/chal/v1 domain — isolated by construction from validator,
    /// bridge, sequencer and user key spaces.
    #[serde(default)]
    pub ladder: Vec<LadderRec>,
    /// The differential-duel oracle key (reports btc-port verdicts).
    #[serde(default)]
    pub duel_oracle: Option<Vec<Vec<i64>>>,
    /// The peg-out authority set (2-of-3 at go-live). ECyc-SIS public
    /// keys, registered in genesis exactly like validator keys; payout
    /// execution requires `pegout_quorum` distinct valid approvals
    /// over `PEGOUT_DOMAIN`. An EMPTY set disables the legacy
    /// single-key path outright: `mark_pegout_executed` refuses to
    /// run without a configured authority (fail closed).
    #[serde(default)]
    pub pegout_authority: Vec<Vec<Vec<i64>>>,
    /// Required distinct approvals (0 = default 2).
    #[serde(default)]
    pub pegout_quorum: usize,
}

impl Genesis {
    pub fn a_seed_bytes(&self) -> [u8; 32] {
        let v = unhex(&self.a_seed).expect("a_seed hex");
        let mut s = [0u8; 32];
        s.copy_from_slice(&v);
        s
    }

    /// Canonical-hash of the genesis document (sorted-key JSON).
    pub fn genesis_hash(&self) -> String {
        let v = serde_json::to_value(self).expect("genesis serialize");
        hex(&sha256d(&serde_json::to_vec(&v).expect("canonical")))
    }

    pub fn num_validators(&self) -> usize {
        self.validators.len()
    }
}

/// Deterministic post-block hooks: ladder cascade + upgrade
/// activation. MUST run in BOTH the proposer's assembly path
/// (prepare_proposal) and the validators' block validation, at the
/// same height, or their state roots diverge (found live by the
/// acceptance battery at the first cascade height: a stall at h40).
pub fn post_block_hooks(st: &mut ChainState, height: u64) {
    for ev in challenge::ladder_tick(&mut st.challenge, &st.ladder, height) {
        let _ = ev; // events are reconstructible from the vault table
    }
    if challenge::maybe_activate_upgrade(&mut st.challenge, height).is_some() {
        if let Some(u) = st.challenge.upgrade.as_ref() {
            let back = u.deposit;
            let to = u.proposer.clone();
            if back > 0 {
                st.credit_consensus(&to, back);
            }
        }
    }
}

/// Seeded initial state: dev mints (if any) + the BTC checkpoint.
pub fn state_from_genesis(g: &Genesis) -> ChainState {
    let mut st = ChainState {
        params: g.params.clone(),
        btc_tip_height: g.btc.checkpoint_height as i32,
        btc_tip_hash: g.btc.checkpoint_hash.clone(),
        ..Default::default()
    };
    let hdr = crate::spv::parse_header(&g.btc.checkpoint_header).expect("genesis header");
    use crate::state::StoredBtcHeader;
    st.btc_headers.insert(
        g.btc.checkpoint_height,
        StoredBtcHeader {
            hash_hex: hdr.hash_hex.clone(),
            prev_hex: hdr.prev_hex.clone(),
            merkle_hex: hdr.merkle_hex.clone(),
            time: hdr.time,
            bits: hdr.bits,
        },
    );
    for (addr, amount) in &g.dev_mints {
        st.accounts.entry(addr.clone()).or_default().balance += *amount;
    }
    for rec in &g.validators {
        st.val_deposits.insert(rec.id, rec.deposit);
        st.val_pks.insert(rec.id, rec.pk.clone());
    }
    for rec in &g.ladder {
        st.ladder.insert(rec.tier, rec.clone());
        st.challenge.vaults.insert(
            rec.tier,
            challenge::LadderVault {
                tier: rec.tier,
                amount: rec.amount,
                expires_h: rec.expires_h,
                claimed: false,
                claimed_by: None,
                claimed_at_h: None,
                cascaded: false,
            },
        );
    }
    st.duel_oracle = g.duel_oracle.clone();
    st
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockCore {
    pub chain: String,
    pub height: u64,
    pub prev: String, // previous block hash ("" for genesis)
    pub time: u64,
    pub state_root: String,
    pub proposer: u64,
    pub txids: Vec<String>,
    /// View-change round for this block (R7): round 0 is the base slot
    /// (proposer = height mod N); round r > 0 may only be proposed after
    /// a valid quorum timeout_qc justified abandoning round r-1. The
    /// effective proposer is (height + round) mod N.
    #[serde(default)]
    pub round: u32,
    /// The timeout certificate justifying this round (present iff
    /// round > 0): a quorum of signed TIMEOUT messages for
    /// (height, round-1) from distinct registered validators.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_qc: Option<TimeoutQc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommitteeSig {
    pub val_id: u64,
    pub sig: SigJson,
}

/// One validator's signed TIMEOUT message for a (height, round) view.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimeoutVote {
    pub val_id: u64,
    pub sig: SigJson,
}

/// A view-change timeout quorum certificate: `votes.len()` DISTINCT
/// registered validators signed TIMEOUT for (height, round), and the
/// certificate is valid only when that count reaches the chain quorum.
/// Anti-equivocation: a validator signs at most one message per
/// (height, round) — enforced by the per-(h,r) lock in node.rs
/// (`signed_view_msgs`); a second, conflicting signature is slashable
/// on-chain evidence under the same rule as a double block seal.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimeoutQc {
    pub height: u64,
    pub round: u32, // the round being ABANDONED (cert justifies round+1)
    pub votes: Vec<TimeoutVote>,
}

pub const VIEWCHG_DOMAIN: &[u8] = b"ECyc-L1/viewchg/v1";

/// The signing context for a TIMEOUT message: domain || height(8 LE) ||
/// round(4 LE). Deterministic, chain-independent — the (height, round)
/// pair IS the binding; replaying a signature on another view fails.
pub fn timeout_sign_context(height: u64, round: u32) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(VIEWCHG_DOMAIN.len() + 12);
    ctx.extend_from_slice(VIEWCHG_DOMAIN);
    ctx.extend_from_slice(&height.to_le_bytes());
    ctx.extend_from_slice(&round.to_le_bytes());
    ctx
}

/// Validate a timeout certificate: every vote must come from a
/// DISTINCT registered validator with a matching public key and a
/// valid signature over timeout_sign_context(height, round); `min_votes`
/// is the quorum threshold the caller charges (consensus quorum).
pub fn validate_timeout_qc(
    qc: &TimeoutQc,
    g: &Genesis,
    v: &Verifier,
    min_votes: usize,
) -> Result<(), String> {
    if qc.votes.len() < min_votes {
        return Err(format!(
            "timeout qc votes {} < quorum {}",
            qc.votes.len(),
            min_votes
        ));
    }
    if qc.votes.len() > g.validators.len() {
        return Err("timeout qc has more votes than validators".into());
    }
    let ctx = timeout_sign_context(qc.height, qc.round);
    let mut seen = std::collections::BTreeSet::new();
    for vt in &qc.votes {
        let rec = g
            .validators
            .get(vt.val_id as usize)
            .ok_or("timeout vote from unregistered validator")?;
        let Some(pk) = vt.sig.pk_rows() else {
            return Err("malformed timeout vote rows".into());
        };
        if !rows_equal(&pk, &rec.pk) {
            return Err(format!("timeout vote val_id {} pk mismatch", vt.val_id));
        }
        if !seen.insert(vt.val_id) {
            return Err("duplicate validator in timeout qc".into());
        }
        if !v.verify_sig(&vt.sig, &ctx) {
            return Err(format!("invalid timeout vote from validator {}", vt.val_id));
        }
    }
    Ok(())
}

/// The deterministic proposer for a (height, round) view.
pub fn view_proposer(g: &Genesis, height: u64, round: u32) -> u64 {
    (height + round as u64) % g.validators.len() as u64
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Block {
    pub core: BlockCore,
    pub txs: Vec<Tx>,
    pub sigs: Vec<CommitteeSig>,
}

impl Block {
    pub fn hash(&self) -> String {
        block_hash(&self.core)
    }
}

pub fn block_hash(core: &BlockCore) -> String {
    let v = serde_json::to_value(core).expect("core serialize");
    hex(&sha256d(&serde_json::to_vec(&v).expect("canonical")))
}

pub fn block_sign_context(hash_hex: &str) -> [u8; 46] {
    let mut ctx = [0u8; 46];
    ctx[..14].copy_from_slice(BLOCK_DOMAIN);
    ctx[14..].copy_from_slice(&unhex(hash_hex).expect("block hash hex"));
    ctx
}

pub struct ValidationResult {
    pub new_state: ChainState,
}

/// Full block validation: everything except the quorum count is
/// enforced here; `min_sigs` lets a co-signing peer verify a partial
/// block (proposer's own signature) before adding its own.
#[allow(clippy::too_many_arguments)]
pub fn validate_block(
    block: &Block,
    parent_state: &ChainState,
    parent_hash: &str,
    parent_time: u64,
    g: &Genesis,
    v: &Verifier,
    unix_now: i64,
    min_sigs: usize,
) -> Result<ValidationResult, String> {
    let core = &block.core;
    if core.chain != g.chain_id {
        return Err("wrong chain id".into());
    }
    if core.prev != parent_hash {
        return Err(format!("prev {} != tip {}", core.prev, parent_hash));
    }
    if core.time <= parent_time {
        return Err("block time must increase".into());
    }
    if core.time > (unix_now as u64) + 120 {
        return Err("block time too far in the future".into());
    }
    if g.params.strict_go_live && (core.time as i64) < g.params.go_live_unix {
        return Err(format!(
            "strict go-live: block time before {}",
            g.params.go_live_unix
        ));
    }
    if (core.proposer as usize) >= g.validators.len() {
        return Err("proposer id out of range".into());
    }
    // R7 view-change rules: the proposer must be the deterministic
    // (height + round) mod N slot, and any round > 0 MUST carry a valid
    // quorum timeout_qc for the PREVIOUS round (the certificate that
    // justified abandoning it). Round 0 blocks carry no qc (default).
    if core.proposer != view_proposer(g, core.height, core.round) {
        return Err(format!(
            "off-slot proposer {} for height {} round {} (expected {})",
            core.proposer,
            core.height,
            core.round,
            view_proposer(g, core.height, core.round)
        ));
    }
    if core.round == 0 {
        if core.timeout_qc.is_some() {
            return Err("round 0 block carries a spurious timeout qc".into());
        }
    } else {
        let qc = core
            .timeout_qc
            .as_ref()
            .ok_or_else(|| format!("round {} block without a timeout qc", core.round))?;
        if qc.height != core.height {
            return Err("timeout qc height != block height".into());
        }
        if qc.round + 1 != core.round {
            return Err("timeout qc must certify the previous round".into());
        }
        validate_timeout_qc(qc, g, v, g.params.quorum)?;
    }
    if block.txs.len() != core.txids.len() {
        return Err("txids/txs length mismatch".into());
    }
    if block.txs.len() > g.params.max_txs_per_block {
        return Err("too many txs in block".into());
    }
    for (tx, id) in block.txs.iter().zip(core.txids.iter()) {
        if &tx.txid() != id {
            return Err("txid mismatch".into());
        }
    }

    // apply
    let mut st = parent_state.clone();
    for tx in &block.txs {
        st.apply_tx(tx, v, core.height, unix_now)
            .map_err(|e| format!("tx {} rejected: {}", tx.txid(), e))?;
    }
    // deterministic ladder tick + upgrade activation (SHARED hook —
    // the proposer runs the same one at the same height)
    post_block_hooks(&mut st, core.height);
    let root = st.state_root();
    if root != core.state_root {
        return Err(format!("state root {} != claimed {}", root, core.state_root));
    }

    // signatures
    let ctx = block_sign_context(&block_hash(core));
    let mut seen = std::collections::BTreeSet::new();
    let mut ok = 0usize;
    for cs in &block.sigs {
        let rec = g
            .validators
            .get(cs.val_id as usize)
            .ok_or("sig from unregistered validator")?;
        let Some(pk) = cs.sig.pk_rows() else {
            return Err("malformed sig rows".into());
        };
        if !rows_equal(&pk, &rec.pk) {
            return Err(format!("sig val_id {} pk != registered pk", cs.val_id));
        }
        if !seen.insert(cs.val_id) {
            return Err("duplicate validator signature".into());
        }
        if v.verify_sig(&cs.sig, &ctx) {
            ok += 1;
        } else {
            return Err(format!("invalid signature from validator {}", cs.val_id));
        }
    }
    if ok < min_sigs {
        return Err(format!("signatures {ok} < required {min_sigs}"));
    }

    Ok(ValidationResult { new_state: st })
}

pub fn rows_equal(a: &[[i64; 256]], b: &[Vec<i64>]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| p == q))
}

/// The peg-out approval statement: an authority member signs
/// `PEGOUT_DOMAIN ‖ sha256d(canonical(intent + btc_txid))` — the same
/// domain‖digest shape as every other protocol context (49 bytes:
/// 17-byte domain + 32-byte digest). The `btc_txid` binds the
/// approval to the EXACT payout transaction, so an approval can never
/// be reused for a different (e.g. redirected) Bitcoin spend of the
/// same intent.
pub fn pegout_approval_context(
    intent_id: &str,
    to_script: &str,
    amount: u64,
    l1_height: u64,
    btc_txid: &str,
) -> [u8; 49] {
    let commit = serde_json::json!({
        "amount": amount,
        "btc_txid": btc_txid,
        "id": intent_id,
        "l1_height": l1_height,
        "to_script": to_script,
    });
    let d = sha256d(&serde_json::to_vec(&commit).expect("canonical"));
    let mut ctx = [0u8; 49];
    ctx[..17].copy_from_slice(PEGOUT_DOMAIN);
    ctx[17..].copy_from_slice(&d);
    ctx
}

/// Verify a 2-of-3 peg-out approval bundle against the
/// genesis-registered authority set. Identity binding: each
/// approval's pk must EQUAL the registered authority pk at its
/// index (the same rule as validator block signatures — never
/// self-declared). Returns the number of valid distinct approvals.
pub fn verify_pegout_approvals(
    g: &Genesis,
    intent: &crate::state::PegOutIntent,
    btc_txid: &str,
    approvals: &[PegoutApproval],
    v: &Verifier,
) -> Result<usize, String> {
    if g.pegout_authority.is_empty() {
        return Err(
            "peg-out authority not configured in genesis — single-key payout execution is disabled (fail closed)"
                .into(),
        );
    }
    let need = if g.pegout_quorum == 0 { 2 } else { g.pegout_quorum };
    let ctx = pegout_approval_context(
        &intent.id,
        &intent.to_script,
        intent.amount,
        intent.l1_height,
        btc_txid,
    );
    let mut seen = std::collections::BTreeSet::new();
    let mut ok = 0usize;
    for a in approvals {
        let rec = g
            .pegout_authority
            .get(a.index as usize)
            .ok_or_else(|| format!("peg-out approval: authority index {} out of range", a.index))?;
        let Some(pk) = a.sig.pk_rows() else {
            return Err("peg-out approval: malformed sig rows".into());
        };
        if !rows_equal(&pk, rec) {
            return Err(format!(
                "peg-out approval {}: pk != registered authority pk",
                a.index
            ));
        }
        if !seen.insert(a.index) {
            return Err(format!("peg-out approval: duplicate authority index {}", a.index));
        }
        if !v.verify_sig(&a.sig, &ctx) {
            return Err(format!(
                "peg-out approval: invalid signature from authority {}",
                a.index
            ));
        }
        ok += 1;
    }
    if ok < need {
        return Err(format!(
            "peg-out approvals {ok} < required {need} (authority quorum)"
        ));
    }
    Ok(ok)
}

/// Verify the genesis document itself: validator PoPs and the BTC
/// checkpoint header consistency.
pub fn verify_genesis(g: &Genesis, v: &Verifier) -> Result<(), String> {
    if g.validators.len() < 3 {
        return Err("at least 3 validators required".into());
    }
    if g.params.quorum < (2 * g.validators.len()) / 3 + 1 {
        return Err("quorum below 2/3+1".into());
    }
    if g.params.l2_committee_quorum < (2 * g.validators.len()) / 3 + 1 {
        return Err("l2 quorum below 2/3+1".into());
    }
    let hdr = crate::spv::parse_header(&g.btc.checkpoint_header)
        .ok_or("bad checkpoint header hex")?;
    if hdr.hash_hex != g.btc.checkpoint_hash {
        return Err("checkpoint header hash mismatch".into());
    }
    if !crate::spv::header_meets_pow(&hdr) {
        return Err("checkpoint header fails PoW".into());
    }
    for rec in &g.validators {
        let pop = rec.pop.as_ref().ok_or("validator missing PoP")?;
        let mut ctx = Vec::with_capacity(53);
        ctx.extend_from_slice(POP_DOMAIN);
        ctx.extend_from_slice(&unhex(&rec.addr).ok_or("bad addr hex")?);
        if !v.verify_sig(pop, &ctx) {
            return Err(format!("PoP invalid for validator {}", rec.id));
        }
    }
    // ladder sanity: unique tiers, sane SIS params, v3 tiers carry a
    // well-shaped challenge key. (Vault funding is genesis data — the
    // amounts are whatever the operator commits; they live in the
    // ladder table, NOT in user accounts.)
    let mut tiers = std::collections::BTreeSet::new();
    for rec in &g.ladder {
        if !tiers.insert(rec.tier) {
            return Err(format!("duplicate ladder tier {}", rec.tier));
        }
        match rec.scheme.as_str() {
            "sis" => {
                if rec.n < 8 || rec.n > 1024 || rec.k < 1 || rec.k > 8 || rec.q < 3 || rec.beta < 1 {
                    return Err(format!("tier {}: insane SIS params", rec.tier));
                }
            }
            "v3" => {
                let pk = rec.pk.as_ref().ok_or("v3 ladder tier missing challenge pk")?;
                if pk.len() != 3 || pk.iter().any(|r| r.len() != 256) {
                    return Err(format!("tier {}: v3 challenge pk must be 3x256", rec.tier));
                }
            }
            other => return Err(format!("tier {}: unknown scheme '{other}'", rec.tier)),
        }
    }
    // peg-out authority sanity (2-of-3 at go-live; absent = feature
    // off and mark_pegout_executed fails closed)
    for (i, pk) in g.pegout_authority.iter().enumerate() {
        if pk.len() != 3 || pk.iter().any(|r| r.len() != 256) {
            return Err(format!("pegout authority {i}: pk must be 3x256"));
        }
    }
    if !g.pegout_authority.is_empty() {
        let q = if g.pegout_quorum == 0 { 2 } else { g.pegout_quorum };
        if q < 2 || q > g.pegout_authority.len() {
            return Err(format!(
                "pegout quorum {q} out of bounds for {} authority keys",
                g.pegout_authority.len()
            ));
        }
    }
    Ok(())
}

/// Chain params as a plain constructor (used by --make-genesis).
#[allow(clippy::too_many_arguments)]
pub fn l1_params(
    chain_id: String,
    interval: u64,
    quorum: usize,
    finality_k: u64,
    max_txs: usize,
    tx_fee: u64,
    strict: bool,
    go_live_unix: i64,
    custody_addr: String,
) -> ChainParams {
    ChainParams {
        chain_id,
        block_interval: interval,
        quorum,
        max_txs_per_block: max_txs,
        tx_fee,
        finality_k,
        l2_committee_quorum: quorum,
        strict_go_live: strict,
        go_live_unix,
        custody_addr,
        upgrade_timelock_blocks: default_upgrade_timelock(),
        upgrade_min_bits: default_upgrade_min_bits(),
    }
}

fn default_upgrade_timelock() -> u64 {
    4320
}
fn default_upgrade_min_bits() -> u64 {
    128
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::PegOutIntent;
    use ecyc_ring::PARAMS_Q1;

    fn seed32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in s.bytes().take(32).enumerate() {
            out[i] = b;
        }
        out
    }

    /// The 2-of-3 peg-out authority quorum: full positive path, every
    /// negative shape (short quorum, duplicate index, wrong key,
    /// forged signature, foreign intent), and the fail-closed default
    /// when genesis carries no authority set.
    #[test]
    fn pegout_authority_2of3_enforced() {
        let a_seed = seed32("ecyc-l1 test matrix seed 32 bytes");
        let v = Verifier::new(a_seed);
        let s0 = ecyc_sig::Signer::new(&PARAMS_Q1, a_seed, seed32("authority key 0 of the bridge 32"));
        let s1 = ecyc_sig::Signer::new(&PARAMS_Q1, a_seed, seed32("authority key 1 of the bridge 32"));
        let s2 = ecyc_sig::Signer::new(&PARAMS_Q1, a_seed, seed32("authority key 2 of the bridge 32"));
        let stranger =
            ecyc_sig::Signer::new(&PARAMS_Q1, a_seed, seed32("a key that is NOT an authority 32"));

        let mut g = Genesis {
            chain_id: "test".into(),
            a_seed: hex(&a_seed),
            validators: vec![],
            btc: BtcAnchor {
                network: "testnet4".into(),
                checkpoint_height: 0,
                checkpoint_hash: String::new(),
                checkpoint_header: String::new(),
            },
            dev_mints: vec![],
            note: String::new(),
            params: crate::state::ChainParams::default(),
            ladder: vec![],
            duel_oracle: None,
            pegout_authority: vec![
                s0.pk.iter().map(|r| r.to_vec()).collect(),
                s1.pk.iter().map(|r| r.to_vec()).collect(),
                s2.pk.iter().map(|r| r.to_vec()).collect(),
            ],
            pegout_quorum: 2,
        };

        let intent = PegOutIntent {
            id: "aa".repeat(32),
            to_script: "51".repeat(20),
            amount: 21_000,
            l1_height: 7,
            executed: false,
        };
        let btc_txid = "bb".repeat(32);
        let ctx = pegout_approval_context(
            &intent.id, &intent.to_script, intent.amount, intent.l1_height, &btc_txid,
        );
        // approvals are bound to intent AND payout txid: a different
        // payout of the same intent must not validate
        let ctx_other_txid = pegout_approval_context(
            &intent.id, &intent.to_script, intent.amount, intent.l1_height, &"cc".repeat(32),
        );

        let sig0 = SigJson::sign(&s0, &ctx).unwrap();
        let sig1 = SigJson::sign(&s1, &ctx).unwrap();
        let sig2 = SigJson::sign(&s2, &ctx_other_txid).unwrap(); // different txid!

        // 2 valid distinct approvals
        let ok = verify_pegout_approvals(
            &g, &intent, &btc_txid,
            &[PegoutApproval { index: 0, sig: sig0.clone() },
              PegoutApproval { index: 1, sig: sig1.clone() }], &v,
        ).unwrap();
        assert_eq!(ok, 2);

        // 1 approval: below quorum
        let e = verify_pegout_approvals(
            &g, &intent, &btc_txid, &[PegoutApproval { index: 0, sig: sig0.clone() }], &v,
        ).unwrap_err();
        assert!(e.contains("< required 2"), "{e}");

        // duplicate index (same member twice)
        let e = verify_pegout_approvals(
            &g, &intent, &btc_txid,
            &[PegoutApproval { index: 0, sig: sig0.clone() },
              PegoutApproval { index: 0, sig: sig0.clone() }], &v,
        ).unwrap_err();
        assert!(e.contains("duplicate authority index"), "{e}");

        // stranger's key at index 0: identity binding fails
        let foreign = SigJson::sign(&stranger, &ctx).unwrap();
        let e = verify_pegout_approvals(
            &g, &intent, &btc_txid, &[PegoutApproval { index: 0, sig: foreign }], &v,
        ).unwrap_err();
        assert!(e.contains("!= registered authority pk"), "{e}");

        // forged: tamper one z coefficient of a real approval
        let mut tampered = sig1.clone();
        tampered.z[0][5] += 1;
        let e = verify_pegout_approvals(
            &g, &intent, &btc_txid,
            &[PegoutApproval { index: 0, sig: sig0.clone() },
              PegoutApproval { index: 1, sig: tampered }], &v,
        ).unwrap_err();
        assert!(e.contains("invalid signature"), "{e}");

        // approval bound to a different payout txid must not validate
        let e = verify_pegout_approvals(
            &g, &intent, &btc_txid,
            &[PegoutApproval { index: 2, sig: sig2 }], &v,
        ).unwrap_err();
        assert!(e.contains("invalid signature"), "{e}");

        // fail closed: no authority configured -> execution refused
        g.pegout_authority.clear();
        let e = verify_pegout_approvals(
            &g, &intent, &btc_txid, &[], &v,
        ).unwrap_err();
        assert!(e.contains("fail closed"), "{e}");
    }
}
