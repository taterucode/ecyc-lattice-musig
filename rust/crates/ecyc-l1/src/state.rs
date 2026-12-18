//! ECyc-L1 state: the L1-equivalent's ONLY consensus state. Accounts
//! (pegged BTC, sats), deposit-script registry, peg-in nullifiers,
//! peg-out intents, the BTC header anchor store, the curve-continuation
//! attestation registry, and the L2 settlement registry. Nothing else.
//!
//! Every transition is a pure function of (state, tx) — full
//! determinism, re-executable by anyone from the block log.

use crate::challenge::{self, ChallengeState, LadderRec};
use crate::spv;
use crate::tx::{Tx, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Account {
    pub balance: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredBtcHeader {
    pub hash_hex: String,
    pub prev_hex: String,
    pub merkle_hex: String,
    pub time: u32,
    pub bits: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PegOutIntent {
    pub id: String, // txid of the peg_out tx
    pub to_script: String,
    pub amount: u64,
    pub l1_height: u64,
    pub executed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttestRec {
    pub declarer: String,
    pub msg: String,
    pub ecdsa_der: String,
    pub height: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct L2State {
    pub seq: u64,
    pub root_hex: String, // "" = empty
    pub history: BTreeMap<u64, String>,
    /// seq -> Merkle root over the account leaves (the exit-proof
    /// tree, `merkle.rs`). Optional per batch: legacy batches without
    /// one simply have no entry — exits are only possible against
    /// settled roots that carry one.
    #[serde(default)]
    pub merkle: BTreeMap<u64, String>,
    /// seq -> L2 supply in sats as attested by that batch (reserve
    /// invariant witness).
    #[serde(default)]
    pub supply: BTreeMap<u64, u64>,
    /// seq -> L1 height of the block that INCLUDED that settle. Forced
    /// exits measure finality in L1 BLOCK DEPTH against these heights
    /// (never in L2 seq numbers — a halted sequencer must not make the
    /// last settled root unexitable).
    #[serde(default)]
    pub settle_heights: BTreeMap<u64, u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ChainParams {
    pub chain_id: String,
    pub block_interval: u64,
    pub quorum: usize,
    pub max_txs_per_block: usize,
    pub tx_fee: u64,
    pub finality_k: u64,
    pub l2_committee_quorum: usize,
    pub strict_go_live: bool,
    pub go_live_unix: i64,
    /// The L2 backing-funds account (reserve invariant + forced-exit
    /// payer). Empty disables both (pre-ladder devnets only).
    #[serde(default)]
    pub custody_addr: String,
    /// Deterministic upgrade timelock in L1 blocks. Live = 4320
    /// (= 72 h at the live 60 s block interval; the equivalence is
    /// stated in genesis). Devnet sets less to exercise the machine.
    #[serde(default = "default_timelock")]
    pub upgrade_timelock_blocks: u64,
    /// Minimum estimator bound a proof-gated upgrade may claim.
    #[serde(default = "default_min_bits")]
    pub upgrade_min_bits: u64,
}

fn default_timelock() -> u64 {
    4320
}
fn default_min_bits() -> u64 {
    128
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ChainState {
    pub params: ChainParams,
    pub accounts: BTreeMap<String, Account>,
    pub deposits: BTreeMap<String, String>, // l1 addr -> btc script hex (registered)
    pub pegin_nullifiers: BTreeSet<String>,  // "P:<txid>:<vout>"
    pub applied_txids: BTreeSet<String>,
    pub pegouts: BTreeMap<String, PegOutIntent>,
    pub attests: BTreeMap<String, AttestRec>, // secp pubkey hex -> record
    pub btc_headers: BTreeMap<u32, StoredBtcHeader>,
    pub btc_tip_height: i32,
    pub btc_tip_hash: String,
    /// The current difficulty PERIOD's actual nBits (BIP-94: exception
    /// blocks use the pow limit, but the period target persists
    /// independently — recent testnet4 history exercises this).
    #[serde(default)]
    pub btc_period_bits: Option<u32>,
    pub l2: L2State,
    /// Forced-exit nullifiers (one per (leaf, seq)) — an L2 balance can
    /// be exited exactly once, ever, by anyone holding its key.
    #[serde(default)]
    pub l2_exit_nullifiers: BTreeSet<String>,
    /// Registered validator stake caps (id -> sats) + their public
    /// keys, initialized from genesis; slashing debits the validator's
    /// L1 account up to this cap.
    #[serde(default)]
    pub val_deposits: BTreeMap<u64, u64>,
    #[serde(default)]
    pub val_pks: BTreeMap<u64, Vec<Vec<i64>>>,
    /// Executed slashings (val_id -> evidence record).
    #[serde(default)]
    pub slashed: BTreeMap<u64, Value>,
    /// The challenge ladder (tiers from genesis, vault state, locks,
    /// the pending upgrade, safe mode).
    #[serde(default)]
    pub ladder: BTreeMap<u64, LadderRec>,
    #[serde(default)]
    pub duel_oracle: Option<Vec<Vec<i64>>>,
    #[serde(default)]
    pub challenge: ChallengeState,
}

// ------------------------------------------------------------ helpers

fn fold_root(domain: &[u8], leaves: &[String]) -> String {
    let mut cur: Vec<[u8; 32]> = leaves
        .iter()
        .map(|l| {
            let mut h = blake3::Hasher::new();
            h.update(domain);
            h.update(l.as_bytes());
            *h.finalize().as_bytes()
        })
        .collect();
    if cur.is_empty() {
        let mut h = blake3::Hasher::new();
        h.update(domain);
        h.update(b"empty");
        return crate::sha256d::hex(h.finalize().as_bytes());
    }
    while cur.len() > 1 {
        let mut next = Vec::with_capacity((cur.len() + 1) / 2);
        let mut i = 0;
        while i < cur.len() {
            let a = cur[i];
            let b = if i + 1 < cur.len() { cur[i + 1] } else { cur[i] };
            let mut h = blake3::Hasher::new();
            h.update(domain);
            h.update(&a);
            h.update(&b);
            next.push(*h.finalize().as_bytes());
            i += 2;
        }
        cur = next;
    }
    crate::sha256d::hex(&cur[0])
}

impl ChainState {
    /// Deterministic state root over every consensus table.
    pub fn state_root(&self) -> String {
        let accounts: Vec<String> = self
            .accounts
            .iter()
            .map(|(a, acc)| format!("{}:{}:{}", a, acc.balance, 0))
            .collect();
        let accounts_root = fold_root(b"ECYC-L1/acc", &accounts);
        let deposits_root = fold_root(
            b"ECYC-L1/dep",
            &self.deposits.iter().map(|(k, v)| format!("{k}|{v}")).collect::<Vec<_>>(),
        );
        let null_root = fold_root(
            b"ECYC-L1/nul",
            &self.pegin_nullifiers.iter().cloned().collect::<Vec<_>>(),
        );
        // peg-out intents ARE consensus data (the debit + the payout
        // instruction); the `executed` flag is NOT — it records a
        // Bitcoin-side ops fact (the payout broadcast) and is set via
        // the approval-gated node RPC, outside block application.
        // Folding it made one node's local mark DIVERGE every other
        // replica's state root (found live by acceptance Phase H on
        // 2026-12-11: val0 rejected h234, root 88663f33… != claimed
        // 95c7066c…). Consensus truth ends at the debited intent;
        // execution is bridge bookkeeping.
        let pegouts_root = fold_root(
            b"ECYC-L1/pout",
            &self
                .pegouts
                .values()
                .map(|p| format!("{}|{}|{}|{}", p.id, p.to_script, p.amount, p.l1_height))
                .collect::<Vec<_>>(),
        );
        let attest_root = fold_root(
            b"ECYC-L1/att",
            &self
                .attests
                .iter()
                .map(|(k, v)| format!("{k}|{}|{}|{}", v.declarer, v.msg, v.ecdsa_der))
                .collect::<Vec<_>>(),
        );
        let headers_root = fold_root(
            b"ECYC-L1/btc",
            &self
                .btc_headers
                .iter()
                .map(|(h, s)| format!("{h}|{}|{}", s.hash_hex, s.bits))
                .collect::<Vec<_>>(),
        );
        let mut h = blake3::Hasher::new();
        h.update(b"ECYC-L1/root");
        h.update(accounts_root.as_bytes());
        h.update(headers_root.as_bytes());
        h.update(self.btc_tip_hash.as_bytes());
        h.update(self.l2.root_hex.as_bytes());
        h.update(self.l2.merkle.get(&self.l2.seq).map(|s| s.as_str()).unwrap_or("").as_bytes());
        h.update(fold_root(
            b"ECYC-L1/l2h",
            &self.l2.settle_heights.iter().map(|(s, h)| format!("{}|{}", s, h)).collect::<Vec<_>>(),
        ).as_bytes());
        h.update(deposits_root.as_bytes());
        h.update(null_root.as_bytes());
        h.update(pegouts_root.as_bytes());
        h.update(attest_root.as_bytes());
        h.update(fold_root(b"ECYC-L1/xit", &self.l2_exit_nullifiers.iter().cloned().collect::<Vec<_>>()).as_bytes());
        h.update(fold_root(
            b"ECYC-L1/val",
            &self
                .val_deposits
                .iter()
                .map(|(id, d)| format!("{}|{}", id, d))
                .collect::<Vec<_>>(),
        ).as_bytes());
        h.update(fold_root(
            b"ECYC-L1/slh",
            &self.slashed.values().map(|s| serde_json::to_string(s).unwrap_or_default()).collect::<Vec<_>>(),
        ).as_bytes());
        // challenge-ladder tables (vaults, nullifiers, locks, upgrade,
        // safe mode) — all consensus state, all folded
        h.update(fold_root(
            b"ECYC-L1/ldv",
            &self.challenge.vaults.iter()
                .map(|(t, v)| format!("{t}|{}|{}|{}", v.amount, v.claimed as u8, v.cascaded as u8))
                .collect::<Vec<_>>(),
        ).as_bytes());
        h.update(fold_root(
            b"ECYC-L1/ldn",
            &self.challenge.nullifiers.iter().cloned().collect::<Vec<_>>(),
        ).as_bytes());
        h.update(fold_root(
            b"ECYC-L1/lck",
            &self.challenge.locks.values()
                .map(|l| serde_json::to_string(l).unwrap_or_default())
                .collect::<Vec<_>>(),
        ).as_bytes());
        let upgrade_str = self
            .challenge
            .upgrade
            .as_ref()
            .map(|u| serde_json::to_string(u).unwrap_or_default())
            .unwrap_or_default();
        h.update(upgrade_str.as_bytes());
        h.update(if self.challenge.safe_mode { b"SAFE" } else { b"" });
        crate::sha256d::hex(h.finalize().as_bytes())
    }

    pub fn balance(&self, addr: &str) -> u64 {
        self.accounts.get(addr).map(|a| a.balance).unwrap_or(0)
    }

    fn credit(&mut self, addr: &str, amount: u64) {
        self.accounts.entry(addr.to_string()).or_default().balance += amount;
    }

    /// Credit used by consensus hooks outside this module (chain.rs
    /// ladder tick: upgrade-deposit return).
    pub fn credit_consensus(&mut self, addr: &str, amount: u64) {
        self.credit(addr, amount);
    }

    fn debit(&mut self, addr: &str, amount: u64) -> Result<(), String> {
        let acc = self.accounts.get_mut(addr).ok_or("unknown account")?;
        if acc.balance < amount {
            return Err("insufficient balance".into());
        }
        acc.balance -= amount;
        Ok(())
    }

    /// The header 2016 blocks before the previous period's first block —
    /// needed for BIP-94 retarget (first block of previous period).
    fn period_first(&self, boundary_height: u32) -> Option<&StoredBtcHeader> {
        let h = boundary_height.saturating_sub(spv::RETARGET_INTERVAL);
        self.btc_headers.get(&h)
    }

    /// Apply one transaction. `height` is the including L1 block height.
    pub fn apply_tx(&mut self, tx: &Tx, v: &Verifier, height: u64, unix_now: i64) -> Result<Value, String> {
        let txid = tx.txid();
        if self.applied_txids.contains(&txid) {
            return Err(format!("replay: txid {txid} already applied"));
        }
        let ty = tx.body.get("type").and_then(Value::as_str).unwrap_or("");
        let fee = self.params.tx_fee;
        let author = tx.verify_author(v)?;

        let receipt = match ty {
            "transfer" => {
                // transfers stay live in safe mode: value mobility on L1
                // is not a routine operation, it is the escape substrate
                let from = str_field(&tx.body, "from")?;
                let to = str_field(&tx.body, "to")?;
                let amount = u64_field(&tx.body, "amount")?;
                if from != author {
                    return Err("transfer.from != signature author".into());
                }
                if amount == 0 {
                    return Err("zero transfer".into());
                }
                self.debit(&from, amount.checked_add(fee).ok_or("overflow")?)?;
                self.credit(&to, amount);
                json!({"type": "transfer", "from": from, "to": to, "amount": amount, "fee_burned": fee})
            }
            "register_deposit" => {
                if self.challenge.safe_mode {
                    return Err("safe mode: new deposits are frozen".into());
                }
                let from = str_field(&tx.body, "from")?;
                let script = str_field(&tx.body, "script")?;
                if from != author {
                    return Err("register_deposit.from != author".into());
                }
                if crate::sha256d::unhex(&script).map(|s| s.is_empty()).unwrap_or(true) || script.len() > 400 {
                    return Err("deposit script must be non-empty hex <= 200 bytes".into());
                }
                self.deposits.insert(from.to_string(), script.to_lowercase());
                json!({"type": "register_deposit", "who": from, "script": script})
            }
            "pegin_claim" => {
                if self.challenge.safe_mode {
                    return Err("safe mode: bridge peg-ins are frozen".into());
                }
                let depositor = str_field(&tx.body, "depositor")?;
                if depositor != author {
                    return Err("pegin_claim.depositor != author".into());
                }
                let tx_hex = str_field(&tx.body, "tx_hex")?;
                let vout = u32_field(&tx.body, "vout")? as usize;
                let block_height = u32_field(&tx.body, "block_height")?;
                let pos = u32_field(&tx.body, "pos")?;
                let merkle: Vec<String> = tx
                    .body
                    .get("merkle")
                    .and_then(Value::as_array)
                    .ok_or("merkle array required")?
                    .iter()
                    .map(|m| m.as_str().unwrap_or("").to_string())
                    .collect();
                let header = self
                    .btc_headers
                    .get(&block_height)
                    .ok_or("btc header for that height not anchored")?
                    .clone();
                let raw = crate::sha256d::unhex(tx_hex).ok_or("bad tx_hex")?;
                let btx = spv::parse_raw_tx(&raw)?;
                let root = spv::merkle_root_from_proof(&btx.txid_display, &merkle, pos)?;
                if root != header.merkle_hex {
                    return Err("merkle proof does not reach anchored root".into());
                }
                let out = btx
                    .outputs
                    .get(vout)
                    .ok_or("vout out of range")?;
                if out.value == 0 {
                    return Err("zero-value output".into());
                }
                let script_hex = crate::sha256d::hex(&out.script_pubkey);
                let registered = self
                    .deposits
                    .get(depositor)
                    .ok_or("no deposit script registered for depositor")?;
                if &script_hex != registered {
                    return Err("output script does not match registered deposit script".into());
                }
                let nf = format!("P:{}:{}", btx.txid_display, vout);
                if self.pegin_nullifiers.contains(&nf) {
                    return Err("pegin already claimed".into());
                }
                self.pegin_nullifiers.insert(nf);
                self.credit(depositor, out.value);
                json!({"type": "pegin_claim", "depositor": depositor, "btc_txid": btx.txid_display,
                       "vout": vout, "amount": out.value, "btc_block": block_height})
            }
            "peg_out" => {
                let from = str_field(&tx.body, "from")?;
                if from != author {
                    return Err("peg_out.from != author".into());
                }
                let mode = tx.body.get("mode").and_then(Value::as_str).unwrap_or("");
                if mode == "l2_forced" {
                    // ---- trustless escape hatch (typed payload variant) ----
                    // Always operational — including in safe mode: user
                    // funds must never be deadlocked by a freeze.
                    let amount = u64_field(&tx.body, "amount")?;
                    let l2_seq = u64_field(&tx.body, "l2_seq")?;
                    let pos = u64_field(&tx.body, "pos")?;
                    let merkle = crate::merkle::proof_from_body(
                        tx.body.get("merkle").unwrap_or(&Value::Null),
                    )
                    .ok_or("merkle proof array required")?;
                    if amount == 0 {
                        return Err("zero forced exit".into());
                    }
                    let Some(mroot) = self.l2.merkle.get(&l2_seq).cloned() else {
                        return Err(format!("no merkle root settled for l2 seq {l2_seq}"));
                    };
                    // finality in L1 BLOCK DEPTH: the settle of l2_seq
                    // must be finality_k blocks deep. Measured against
                    // settle_heights (never L2 seq arithmetic — a
                    // halted sequencer must not strand the last root).
                    let k = self.params.finality_k;
                    let sh = *self
                        .l2
                        .settle_heights
                        .get(&l2_seq)
                        .ok_or_else(|| format!("no L1 inclusion height recorded for l2 seq {l2_seq}"))?;
                    if height < sh.saturating_add(k.saturating_sub(1)) {
                        return Err(format!(
                            "l2 seq {l2_seq} settled at h{sh}, not final yet (needs h{}, current h{height}, finality_k {k})",
                            sh.saturating_add(k.saturating_sub(1))
                        ));
                    }
                    let item = crate::merkle::l2_leaf_item(from, amount);
                    let mut h = crate::sha256d::Sha256::new();
                    h.update(crate::merkle::L2LEAF_DOMAIN);
                    h.update(item.as_bytes());
                    let leaf_hex = crate::sha256d::hex(&h.finalize());
                    let recomputed = crate::merkle::l2_root_from_proof(&leaf_hex, &merkle, pos)
                        .ok_or("malformed merkle proof")?;
                    if recomputed != mroot {
                        return Err("forced-exit merkle proof does not reach the settled root".into());
                    }
                    let nf = crate::merkle::l2_exit_nullifier(&item, l2_seq);
                    if self.l2_exit_nullifiers.contains(&nf) {
                        return Err("L2 balance already exited (nullifier spent)".into());
                    }
                    let cust = self.params.custody_addr.clone();
                    if cust.is_empty() {
                        return Err("forced exits not configured (custody_addr)".into());
                    }
                    // reserve-consistent payout: custody -> exiter.
                    // Insufficient custody is a hard reject AND the
                    // reserve-break event (Phase 2 wires the freeze).
                    let backing = self.balance(&cust);
                    if backing < amount.checked_add(fee).ok_or("overflow")? {
                        return Err(format!(
                            "L2 reserve invariant violated: custody {backing} < exit {amount}"
                        ));
                    }
                    self.debit(&cust, amount.checked_add(fee).ok_or("overflow")?)?;
                    self.credit(from, amount);
                    self.l2_exit_nullifiers.insert(nf.clone());
                    json!({"type": "forced_exit", "who": from, "amount": amount,
                           "l2_seq": l2_seq, "nullifier": nf, "fee_burned": fee})
                } else if mode.is_empty() {
                    if self.challenge.safe_mode {
                        return Err("safe mode: bridge peg-outs are frozen (forced exits remain open)".into());
                    }
                    let to_script = str_field(&tx.body, "to_script")?;
                    let amount = u64_field(&tx.body, "amount")?;
                    if amount == 0 || amount < 10_000 {
                        return Err("peg_out below dust (10000 sat)".into());
                    }
                    if crate::sha256d::unhex(&to_script).map(|s| s.len() > 200).unwrap_or(true) {
                        return Err("bad to_script".into());
                    }
                    self.debit(&from, amount.checked_add(fee).ok_or("overflow")?)?;
                    self.pegouts.insert(
                        txid.clone(),
                        PegOutIntent {
                            id: txid.clone(),
                            to_script: to_script.to_lowercase(),
                            amount,
                            l1_height: height,
                            executed: false,
                        },
                    );
                    json!({"type": "peg_out", "from": from, "amount": amount, "id": txid})
                } else {
                    return Err(format!("unknown peg_out mode '{mode}'"));
                }
            }
            "btc_checkpoint" => {
                let h = str_field(&tx.body, "header")?;
                let claimed_height = u32_field(&tx.body, "height")?;
                let hdr = spv::parse_header(h).ok_or("bad header hex")?;
                if (claimed_height as i32) != self.btc_tip_height + 1 {
                    return Err(format!(
                        "checkpoint height {} not tip+1 (tip {})",
                        claimed_height, self.btc_tip_height
                    ));
                }
                let prev = self
                    .btc_headers
                    .get(&(claimed_height - 1))
                    .ok_or("parent header not anchored")?
                    .clone();
                let is_boundary = claimed_height % spv::RETARGET_INTERVAL == 0;
                let period_base = if is_boundary {
                    self.period_first(claimed_height).cloned()
                } else {
                    None
                };
                let base_hdr = period_base.as_ref().map(prev_header);
                spv::valid_child(&hdr, &prev_header(&prev), claimed_height, base_hdr.as_ref(), self.btc_period_bits)?;
                if !is_boundary {
                    // BIP-94 exception handling: leaving a 20-minute
                    // exception block must return to the period target.
                    let pow_bits = spv::TESTNET4_POW_LIMIT_BITS;
                    if hdr.bits != prev.bits && prev.bits == pow_bits && hdr.time <= prev.time + 1200 {
                        match self.btc_period_bits {
                            Some(pt) if pt == hdr.bits => {}
                            None => {
                                // bootstrap: the checkpoint itself was an
                                // exception block — record the period bits
                                self.btc_period_bits = Some(hdr.bits);
                            }
                            Some(pt) => {
                                return Err(format!(
                                    "leaving the 20-min exception with bits {:#x} != tracked period target {:#x}",
                                    hdr.bits, pt
                                ))
                            }
                        }
                    } else if is_boundary {
                        self.btc_period_bits = Some(hdr.bits);
                    }
                } else {
                    self.btc_period_bits = Some(hdr.bits);
                }
                self.btc_headers.insert(
                    claimed_height,
                    StoredBtcHeader {
                        hash_hex: hdr.hash_hex.clone(),
                        prev_hex: hdr.prev_hex.clone(),
                        merkle_hex: hdr.merkle_hex.clone(),
                        time: hdr.time,
                        bits: hdr.bits,
                    },
                );
                self.btc_tip_height = claimed_height as i32;
                self.btc_tip_hash = hdr.hash_hex.clone();
                if fee > 0 {
                    self.debit(&author, fee)?;
                }
                json!({"type": "btc_checkpoint", "height": claimed_height, "hash": hdr.hash_hex,
                       "bits": hdr.bits, "merkle": hdr.merkle_hex})
            }
            "settle_l2" => {
                if self.challenge.safe_mode {
                    return Err("safe mode: new L2 batches are frozen (forced exits remain open)".into());
                }
                // a demonstrated signer fault locks new committee
                // attestations until an upgrade clears it
                if self.challenge.locks.contains_key("signer") {
                    return Err("signer path locked by a leak witness — settlement suspended".into());
                }
                let seq = u64_field(&tx.body, "seq")?;
                let prev_root = str_field(&tx.body, "prev_root")?;
                let new_root = str_field(&tx.body, "new_root")?;
                let ops_digest = str_field(&tx.body, "ops_digest")?;
                let sigs = tx
                    .body
                    .get("sigs")
                    .and_then(Value::as_array)
                    .ok_or("committee sigs required")?;
                if seq != self.l2.seq + 1 {
                    return Err(format!("l2 seq {} != {}+1", seq, self.l2.seq));
                }
                if prev_root != self.l2.root_hex {
                    return Err("l2 prev_root mismatch".into());
                }
                if crate::sha256d::unhex(new_root).map(|b| b.len() != 32).unwrap_or(true)
                    || crate::sha256d::unhex(ops_digest).map(|b| b.len() != 32).unwrap_or(true)
                {
                    return Err("new_root/ops_digest must be 32-byte hex (64 chars)".into());
                }
                // optional (batch-typed payload): the account-tree root
                // that makes unilateral forced exits possible
                let merkle_root = match tx.body.get("merkle_root") {
                    Some(Value::String(m)) => {
                        if crate::sha256d::unhex(m).map(|b| b.len() != 32).unwrap_or(true) {
                            return Err("merkle_root must be 32-byte hex".into());
                        }
                        Some(m.to_lowercase())
                    }
                    None => None,
                    Some(_) => return Err("merkle_root must be a hex string".into()),
                };
                // optional: the batch's attested L2 supply — the
                // ON-CHAIN reserve invariant (custody must back it)
                let supply_sats = match tx.body.get("supply_sats") {
                    Some(Value::Number(n)) => Some(
                        n.as_u64().ok_or("supply_sats must be a u64")?,
                    ),
                    None => None,
                    Some(_) => return Err("supply_sats must be a number".into()),
                };
                // committee quorum of validator attestations
                let ctx = crate::tx::l2_context(seq, prev_root, new_root, ops_digest);
                let mut seen = BTreeSet::new();
                let mut ok_count = 0usize;
                for s in sigs.iter().take(32) {
                    let val_id = s.get("val_id").and_then(Value::as_u64).unwrap_or(u64::MAX);
                    let Some(sig) = s.get("sig").and_then(|x| crate::tx::SigJson::from_value(x)) else {
                        return Err("malformed committee sig".into());
                    };
                    if !seen.insert(val_id) {
                        return Err("duplicate committee signer".into());
                    }
                    if v.verify_sig(&sig, &ctx) {
                        ok_count += 1;
                    }
                }
                if ok_count < self.params.l2_committee_quorum {
                    return Err(format!(
                        "committee quorum {ok_count} < {}",
                        self.params.l2_committee_quorum
                    ));
                }
                // reserve invariant, on-chain: every batch that attests
                // an L2 supply must be fully backed by custody
                if let Some(supply) = supply_sats {
                    let cust = self.params.custody_addr.clone();
                    if cust.is_empty() {
                        return Err("supply attested but custody_addr not configured".into());
                    }
                    let backing = self.balance(&cust);
                    if backing < supply {
                        return Err(format!(
                            "L2 reserve invariant violated: custody {backing} < attested supply {supply}"
                        ));
                    }
                }
                self.l2.seq = seq;
                self.l2.root_hex = new_root.to_string();
                self.l2.history.insert(seq, new_root.to_string());
                if let Some(m) = merkle_root {
                    self.l2.merkle.insert(seq, m);
                }
                if let Some(s) = supply_sats {
                    self.l2.supply.insert(seq, s);
                }
                self.l2.settle_heights.insert(seq, height);
                if fee > 0 {
                    self.debit(&author, fee)?;
                }
                json!({"type": "settle_l2", "seq": seq, "root": new_root, "committee_ok": ok_count})
            }
            "attest" => {
                let declarer = str_field(&tx.body, "declarer")?;
                if declarer != author {
                    return Err("attest.declarer != author".into());
                }
                // tagged payload union (the 7-type ceiling holds: attest
                // is the public-claim slot; kinds are typed payloads)
                let kind = tx.body.get("kind").and_then(Value::as_str).unwrap_or("curve_cont");
                match kind {
                    "curve_cont" => {
                        let secp_pubkey = str_field(&tx.body, "secp_pubkey")?;
                        let msg = str_field(&tx.body, "msg")?;
                        let ecdsa_der = str_field(&tx.body, "ecdsa_der")?;
                        if secp_pubkey.len() < 60 || secp_pubkey.len() > 130 {
                            return Err("secp_pubkey must be compressed/uncompressed hex".into());
                        }
                        if crate::sha256d::unhex(&secp_pubkey).is_none() || crate::sha256d::unhex(&ecdsa_der).is_none() {
                            return Err("secp_pubkey/ecdsa_der must be hex".into());
                        }
                        // ECDSA is verified OFF-chain by any watcher (the DER,
                        // msg and pubkey are all on-chain); on-chain this is a
                        // PQ-signed declaration — L1 stays single-scheme.
                        self.attests.insert(
                            secp_pubkey.to_lowercase(),
                            AttestRec {
                                declarer: declarer.to_string(),
                                msg: msg.to_string(),
                                ecdsa_der: ecdsa_der.to_lowercase(),
                                height,
                            },
                        );
                        json!({"type": "attest", "kind": "curve_cont", "declarer": declarer,
                               "secp_pubkey": secp_pubkey})
                    }
                    "slashing_evidence" => {                        // Equivocation: the same validator id signed two
                        // DIFFERENT L2 batches for the SAME seq. Both
                        // signatures verify against the registered pk —
                        // L1 needs nothing off-chain to convict.
                        let val_id = u64_field(&tx.body, "val_id")?;
                        let batch_sig = |name: &str| -> Result<(u64, String), String> {
                            let b = tx.body.get(name).ok_or_else(|| format!("missing {name}"))?;
                            let seq = u64_field(b, "seq")?;
                            let prev_root = str_field(b, "prev_root")?;
                            let new_root = str_field(b, "new_root")?;
                            let ops_digest = str_field(b, "ops_digest")?;
                            let sig = b.get("sig").ok_or_else(|| format!("missing {name}.sig"))?;
                            let sig = crate::tx::SigJson::from_value(sig)
                                .ok_or_else(|| format!("malformed {name}.sig"))?;
                            let Some(pk) = sig.pk_rows() else {
                                return Err(format!("malformed {name} pk rows"));
                            };
                            let Some(registered) = self.val_pks.get(&val_id) else {
                                return Err(format!("validator {val_id} not registered"));
                            };
                            let pk_eq = pk.len() == registered.len()
                                && pk.iter().zip(registered.iter())
                                    .all(|(x, y)| x.as_slice() == y.as_slice());
                            if !pk_eq {
                                return Err(format!("{name} pk != registered pk of validator {val_id}"));
                            }
                            let ctx = crate::tx::l2_context(seq, prev_root, new_root, ops_digest);
                            if !v.verify_sig(&sig, &ctx) {
                                return Err(format!("{name} signature invalid"));
                            }
                            Ok((seq, new_root.to_lowercase()))
                        };
                        let (seq_a, root_a) = batch_sig("sig_a")?;
                        let (seq_b, root_b) = batch_sig("sig_b")?;
                        if seq_a != seq_b {
                            return Err(format!(
                                "not equivocation: seq_a {seq_a} != seq_b {seq_b} (distinct batches are legal)"
                            ));
                        }
                        if root_a == root_b {
                            return Err("not equivocation: both sigs commit the same root".into());
                        }
                        if self.slashed.contains_key(&val_id) {
                            return Err(format!("validator {val_id} already slashed"));
                        }
                        // stake payout: up to the registered deposit cap,
                        // from the validator's own L1 balance, to the
                        // evidence submitter (bounty)
                        let cap = *self.val_deposits.get(&val_id).unwrap_or(&0);
                        let val_addr = {
                            let Some(pk) = self.val_pks.get(&val_id) else {
                                return Err("validator missing".into());
                            };
                            let fixed = crate::tx::pk_from_rows(pk)
                                .ok_or("registered pk rows malformed")?;
                            crate::tx::addr_of_pk(&v.a_seed, &fixed)
                        };
                        let take = cap.min(self.balance(&val_addr));
                        if take > 0 {
                            self.debit(&val_addr, take)?;
                            self.credit(declarer, take);
                        }
                        self.slashed.insert(val_id, json!({
                            "evidence": "l2-equivocation",
                            "seq": seq_a,
                            "root_a": root_a,
                            "root_b": root_b,
                            "slashed_sats": take,
                            "bounty_to": declarer,
                            "height": height,
                        }));
                        json!({"type": "slashing", "val_id": val_id, "slashed_sats": take,
                               "bounty_to": declarer, "evidence": "l2-equivocation"})
                    }
                    "challenge_claim" => {
                        // permissionless self-enforcing claim against a
                        // ladder vault (always live, even in safe mode)
                        let tier = u64_field(&tx.body, "tier")?;
                        let witness = tx.body.get("witness").cloned()
                            .ok_or("witness object required")?;
                        let chain_id = self.params.chain_id.clone();
                        let mut out = challenge::apply_challenge_claim(
                            &self.ladder, &mut self.challenge, &chain_id,
                            declarer, tier, &witness, height, v)?;
                        self.credit(declarer, out.payout);
                        let tier_of = out.tier;
                        let payout = out.payout;
                        out.receipt["claimant_balance"] = json!(self.balance(declarer));
                        json!({"type": "challenge_claim", "tier": tier_of, "payout": payout})
                    }
                    "nonce_leak" => {
                        let tier = u64_field(&tx.body, "tier")?;
                        let msg_a = u64_field(&tx.body, "msg_a")?;
                        let msg_b = u64_field(&tx.body, "msg_b")?;
                        let sig_a = tx.body.get("sig_a").ok_or("sig_a required")?;
                        let sig_b = tx.body.get("sig_b").ok_or("sig_b required")?;
                        let rec = challenge::apply_nonce_leak(
                            &self.ladder, &mut self.challenge, tier,
                            sig_a, sig_b, msg_a, msg_b, height, v)?;
                        // leak bounty: the referenced tier's remaining vault
                        let bounty = self.challenge.vaults.get(&tier).map(|x| x.amount).unwrap_or(0);
                        if bounty > 0 {
                            if let Some(v_) = self.challenge.vaults.get_mut(&tier) {
                                v_.amount = 0;
                                v_.claimed = true;
                                v_.claimed_by = Some(declarer.to_string());
                                v_.claimed_at_h = Some(height);
                            }
                            self.credit(declarer, bounty);
                        }
                        json!({"type": "leak_claim", "path": "signer", "tier": tier,
                               "bounty": bounty, "lock": rec})
                    }
                    "norm_leak" => {
                        let tier = u64_field(&tx.body, "tier")?;
                        let msg_index = u64_field(&tx.body, "msg_index")?;
                        let sig_v = tx.body.get("sig").ok_or("sig required")?;
                        let rec = challenge::apply_norm_leak(
                            &self.ladder, &mut self.challenge, tier, msg_index,
                            sig_v, height, v)?;
                        let bounty = self.challenge.vaults.get(&tier).map(|x| x.amount).unwrap_or(0);
                        if bounty > 0 {
                            if let Some(v_) = self.challenge.vaults.get_mut(&tier) {
                                v_.amount = 0;
                                v_.claimed = true;
                                v_.claimed_by = Some(declarer.to_string());
                                v_.claimed_at_h = Some(height);
                            }
                            self.credit(declarer, bounty);
                        }
                        json!({"type": "leak_claim", "path": "verifier", "tier": tier,
                               "bounty": bounty, "lock": rec})
                    }
                    "diff_duel" => {
                        let tier = u64_field(&tx.body, "tier")?;
                        let msg_index = u64_field(&tx.body, "msg_index")?;
                        let sig_v = tx.body.get("sig").ok_or("sig required")?;
                        let cpp_verdict = str_field(&tx.body, "cpp_verdict")?;
                        let oracle_sig = tx.body.get("oracle_sig").ok_or("oracle_sig required")?;
                        let oracle = self.duel_oracle.clone();
                        let rec = challenge::apply_diff_duel(
                            &oracle, &mut self.challenge, tier, msg_index, sig_v,
                            cpp_verdict, oracle_sig, height, v)?;
                        json!({"type": "duel_lock", "result": rec})
                    }
                    "proof_upgrade" => {
                        let rec = challenge::apply_proof_upgrade(
                            &mut self.challenge, &tx.body, declarer, height,
                            self.params.upgrade_timelock_blocks,
                            self.params.upgrade_min_bits)?;
                        // escrow the deposit: forfeited on a valid
                        // CounterProof, returned on activation
                        let deposit = rec["deposit"].as_u64().unwrap_or(0);
                        if deposit > 0 {
                            self.debit(declarer, deposit)?;
                        }
                        json!({"type": "proof_upgrade", "result": rec})
                    }
                    "counter_proof" => {
                        let witness = tx.body.get("witness").cloned()
                            .ok_or("witness object required")?;
                        let chain_id = self.params.chain_id.clone();
                        let rec = challenge::apply_counter_proof(
                            &mut self.challenge, &chain_id, declarer,
                            &witness, height)?;
                        let slashed = rec["slashed_sats"].as_u64().unwrap_or(0);
                        if slashed > 0 {
                            self.credit(declarer, slashed);
                        }
                        json!({"type": "counter_proof", "result": rec})
                    }
                    other => {
                        return Err(format!(
                            "unknown attest kind '{other}' — L1 is minimal by design"
                        ))
                    }
                }
            }
            other => return Err(format!("unknown tx type '{other}' — L1 is minimal by design; complex operations belong to L2")),
        };
        self.applied_txids.insert(txid.clone());
        let _ = unix_now;
        Ok(json!({"txid": txid, "ok": true, "effect": receipt}))
    }
}

fn prev_header(s: &StoredBtcHeader) -> spv::BtcHeader {
    spv::BtcHeader {
        version: 0,
        prev_hex: s.prev_hex.clone(),
        merkle_hex: s.merkle_hex.clone(),
        time: s.time,
        bits: s.bits,
        nonce: 0,
        hash_hex: s.hash_hex.clone(),
    }
}

fn str_field<'a>(body: &'a Value, key: &str) -> Result<&'a str, String> {
    body.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing/invalid string field '{key}'"))
}
fn u64_field(body: &Value, key: &str) -> Result<u64, String> {
    body.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing/invalid u64 field '{key}'"))
}
fn u32_field(body: &Value, key: &str) -> Result<u32, String> {
    let v = u64_field(body, key)?;
    if v > u32::MAX as u64 {
        return Err(format!("field '{key}' out of u32 range"));
    }
    Ok(v as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression test for the 2026-12-11 consensus split: the peg-out
    /// `executed` flag is a node-local cache of a Bitcoin-side ops
    /// fact, set via the approval-gated RPC OUTSIDE block application.
    /// It must NOT enter the state root — marking an intent executed
    /// on ONE replica made that replica's root diverge from all peers
    /// (val0 rejected h234, found live by acceptance Phase H).
    #[test]
    fn pegout_exec_flag_is_not_consensus() {
        let mut st = ChainState::default();
        st.pegouts.insert(
            "aa".repeat(32),
            PegOutIntent {
                id: "aa".repeat(32),
                to_script: "51".repeat(20),
                amount: 21_000,
                l1_height: 7,
                executed: false,
            },
        );
        let root_before = st.state_root();
        // Bitcoin-side ops fact arrives via RPC on this node only
        st.pegouts.get_mut(&"aa".repeat(32)).unwrap().executed = true;
        let root_after = st.state_root();
        assert_eq!(root_before, root_after,
            "marking executed locally MUST NOT change the consensus state root");
        // but the consensus-relevant intent fields still fold: touching
        // the amount (a consensus field) changes the root
        st.pegouts.get_mut(&"aa".repeat(32)).unwrap().amount += 1;
        assert_ne!(root_after, st.state_root(),
            "intent amount (consensus field) must stay folded");
    }
}
