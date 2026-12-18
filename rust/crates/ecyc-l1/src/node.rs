//! Node runtime: deterministic proposer rotation, committee co-signing,
//! block import, mempool relay, BTC-anchoring bookkeeping, and the L2
//! committee attestation endpoint.

use crate::chain::{self, Block, BlockCore, Genesis};
use crate::state::{ChainState, PegOutIntent};
use crate::tx::{l2_context, SigJson, Tx, Verifier};
use ecyc_sig::Signer;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub struct Metrics {
    pub started_at: i64,
    pub tx_accepted: u64,
    pub blocks_imported: u64,
    pub cosigns_signed: u64,
    pub batches_signed: u64,
    pub verify_failures: u64,
}

/// A block proposal handed between the locked and unlocked phases of
/// the proposer loop (never hold the node mutex across peer HTTP).
pub struct Prepared {
    pub block: Block,
    pub peers: Vec<String>,
    pub quorum: usize,
}

pub struct Node {
    pub genesis: Genesis,
    pub verifier: Verifier,
    pub signer: Option<(u64, Signer)>,
    pub state: ChainState,
    pub blocks: BTreeMap<u64, Block>,
    pub tip_height: u64,
    pub tip_hash: String,
    pub tip_time: u64,
    pub mempool: BTreeMap<String, Tx>,
    pub relayed: BTreeSet<String>,
    pub peers: Vec<String>,
    /// Per-(height, ROUND) block lock (R7 fix): a validator may co-sign at
    /// most ONE block per (height, round) view — the view change rotates
    /// the round precisely so the previous round's dead-lock does not
    /// pin the height forever (the PBFT prepared-lock rule, per-view).
    pub signed_heights: BTreeMap<(u64, u32), String>,
    pub data_dir: PathBuf,
    pub metrics: Metrics,
    /// R7 view-change state. `view_timeout_s` is the deterministic
    /// per-round timeout (2 s devnet / 30 s live; read from the genesis
    /// params default 2). `cur_round` is the node's active round for
    /// height tip+1; `signed_view_msgs` is the per-(height, round)
    /// anti-equivocation lock: a validator signs at most one TIMEOUT
    /// message per view — a conflicting second signature is slashable
    /// evidence under the same rule as a double seal.
    pub view_timeout_s: u64,
    pub cur_round: u32,
    pub signed_view_msgs: BTreeSet<(u64, u32)>,
    /// Accumulated timeout votes by (height, round) — the view-change
    /// gossip surface (push_timeout_vote / rpc timeout_vote).
    pub timeout_votes: BTreeMap<(u64, u32), Vec<chain::TimeoutVote>>,
}

impl Node {
    /// Build the deterministic genesis block and set up the node.
    pub fn new(genesis: Genesis, val: Option<(u64, Signer)>, peers: Vec<String>, data_dir: PathBuf) -> Result<Node, String> {
        let verifier = Verifier::new(genesis.a_seed_bytes());
        chain::verify_genesis(&genesis, &verifier)?;
        let state = chain::state_from_genesis(&genesis);
        // genesis block
        let core = BlockCore {
            chain: genesis.chain_id.clone(),
            height: 0,
            prev: String::new(),
            time: genesis.params.go_live_unix.max(1) as u64,
            state_root: state.state_root(),
            proposer: 0,
            txids: vec![],
            round: 0,
            timeout_qc: None,
        };
        let hash = chain::block_hash(&core);
        let mut blocks = BTreeMap::new();
        blocks.insert(
            0,
            Block {
                core,
                txs: vec![],
                sigs: vec![],
            },
        );
        std::fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
        Ok(Node {
            verifier,
            signer: val,
            state,
            tip_height: 0,
            tip_hash: hash,
            tip_time: genesis.params.go_live_unix.max(1) as u64,
            mempool: BTreeMap::new(),
            relayed: BTreeSet::new(),
            peers,
            signed_heights: BTreeMap::new(),
            genesis,
            blocks,
            data_dir,
            metrics: Metrics {
                started_at: unix_now(),
                tx_accepted: 0,
                blocks_imported: 0,
                cosigns_signed: 0,
                batches_signed: 0,
                verify_failures: 0,
            },
            view_timeout_s: 2, // devnet default; live profile raises to 30
            cur_round: 0,
            signed_view_msgs: BTreeSet::new(),
            timeout_votes: BTreeMap::new(),
        })
    }

    pub fn num_validators(&self) -> usize {
        self.genesis.validators.len()
    }

    pub fn finalized_height(&self) -> u64 {
        self.tip_height
            .saturating_sub(self.genesis.params.finality_k.saturating_sub(1))
    }

    /// Import a sealed quorum block (full validation).
    pub fn add_sealed_block(&mut self, block: &Block) -> Result<(), String> {
        if block.core.height != self.tip_height + 1 {
            return Err(format!(
                "height {} != tip+1 ({})",
                block.core.height, self.tip_height
            ));
        }
        let expected = chain::view_proposer(&self.genesis, block.core.height, block.core.round);
        if block.core.proposer != expected {
            return Err(format!(
                "off-slot proposer {} (expected {expected} at round {})",
                block.core.proposer, block.core.round
            ));
        }
        let res = chain::validate_block(
            block,
            &self.state,
            &self.tip_hash,
            self.tip_time,
            &self.genesis,
            &self.verifier,
            unix_now(),
            self.genesis.params.quorum,
        )?;
        self.state = res.new_state;
        self.tip_hash = block.hash();
        self.tip_time = block.core.time;
        self.tip_height = block.core.height;
        // R7: the height is sealed — the view-change state resets to
        // round 0 for the next height (stale timeout votes dropped).
        self.cur_round = 0;
        self.timeout_votes.clear();
        for tx in &block.txs {
            self.mempool.remove(&tx.txid());
        }
        self.blocks.insert(block.core.height, block.clone());
        if self.blocks.len() > 600 {
            let first = *self.blocks.keys().next().unwrap();
            self.blocks.remove(&first);
        }
        self.metrics.blocks_imported += 1;
        self.persist_block(block);
        Ok(())
    }

    fn persist_block(&self, block: &Block) {
        let line = json!({"h": block.core.height, "block": block});
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.data_dir.join("blocks.jsonl"))
        {
            use std::io::Write;
            let _ = writeln!(f, "{}", line);
        }
        if block.core.height % 20 == 0 {
            let snap = json!({"height": block.core.height, "state": self.state});
            let tmp = self.data_dir.join("snapshot.json.tmp");
            if std::fs::write(&tmp, snap.to_string()).is_ok() {
                let _ = std::fs::rename(&tmp, self.data_dir.join("snapshot.json"));
            }
        }
    }

    /// Load blocks.jsonl (and snapshot) on startup; returns fast on
    /// missing files (fresh node).
    pub fn load_disk(&mut self) -> Result<usize, String> {
        let snap_path = self.data_dir.join("snapshot.json");
        let mut start_height = 0u64;
        if let Ok(txt) = std::fs::read_to_string(&snap_path) {
            let v: Value = serde_json::from_str(&txt).map_err(|e| e.to_string())?;
            let h = v.get("height").and_then(Value::as_u64).unwrap_or(0);
            if let Some(st) = v.get("state") {
                let st: ChainState =
                    serde_json::from_value(st.clone()).map_err(|e| format!("snapshot: {e}"))?;
                // params from genesis win (they are the consensus doc)
                let mut st = st;
                st.params = self.genesis.params.clone();
                self.state = st;
                self.tip_height = h;
                start_height = h;
            }
        }
        let path = self.data_dir.join("blocks.jsonl");
        let mut loaded = 0usize;
        if let Ok(txt) = std::fs::read_to_string(&path) {
            for line in txt.lines() {
                let Ok(v) = serde_json::from_str::<Value>(line) else {
                    continue;
                };
                let Some(h) = v.get("h").and_then(Value::as_u64) else {
                    continue;
                };
                if h <= start_height {
                    // find the tip block to restore hashes
                    if h == start_height {
                        if let Some(bv) = v.get("block") {
                            if let Ok(b) = serde_json::from_value::<Block>(bv.clone()) {
                                self.tip_hash = b.hash();
                                self.tip_time = b.core.time;
                                self.blocks.insert(h, b);
                            }
                        }
                    }
                    continue;
                }
                let Ok(b) = serde_json::from_value::<Block>(v.get("block").cloned().unwrap_or(Value::Null)) else {
                    continue;
                };
                // IR-1 fix (independent review finding): disk replay
                // enforces the SAME height + proposer-rotation rules as
                // live import (add_sealed_block). Before this, a
                // tampered blocks.jsonl could validate on boot through
                // a weaker path than consensus ever accepts over the
                // wire — a consistency hole in the local trust
                // boundary (disk write access is already game over,
                // but the two import paths must never disagree).
                if b.core.height != self.tip_height + 1 {
                    return Err(format!(
                        "replay failed at block {}: height {} != tip+1 ({})",
                        b.core.height, b.core.height, self.tip_height
                    ));
                }
                let expected = chain::view_proposer(&self.genesis, b.core.height, b.core.round);
                if b.core.proposer != expected {
                    return Err(format!(
                        "replay failed at block {}: off-slot proposer {} (expected {expected} at round {})",
                        b.core.height, b.core.proposer, b.core.round
                    ));
                }
                match chain::validate_block(
                    &b,
                    &self.state,
                    &self.tip_hash,
                    self.tip_time,
                    &self.genesis,
                    &self.verifier,
                    unix_now(),
                    self.genesis.params.quorum,
                ) {
                    Ok(res) => {
                        self.state = res.new_state;
                        self.tip_hash = b.hash();
                        self.tip_time = b.core.time;
                        self.tip_height = b.core.height;
                        self.blocks.insert(h, b);
                        loaded += 1;
                    }
                    Err(e) => return Err(format!("replay failed at block {h}: {e}")),
                }
            }
        }
        // restore mempool is intentionally empty (client resubmit)
        Ok(loaded)
    }

    /// Validate a transaction against the current tip state (scratch).
    pub fn check_tx(&self, tx: &Tx) -> Result<(), String> {
        let mut scratch = self.state.clone();
        scratch.apply_tx(tx, &self.verifier, self.tip_height + 1, unix_now())?;
        Ok(())
    }

    pub fn remember_relay(&mut self, key: String) {
        while self.relayed.len() > 4096 {
            self.relayed.pop_first();
        }
        self.relayed.insert(key);
    }

    /// Phase 1 (locked): assemble the proposal + own signature. R7: the
    /// proposer duty is (height + round) mod N — round 0 is the base
    /// slot; round r > 0 becomes OUR duty only after a quorum timeout_qc
    /// for round r-1 justified the view change.
    pub fn prepare_proposal(&mut self) -> Option<Prepared> {
        let Some((val_id, _)) = &self.signer else {
            return None;
        };
        let val_id = *val_id;
        let height = self.tip_height + 1;
        let round = self.cur_round;
        let expected = chain::view_proposer(&self.genesis, height, round);
        if expected != val_id {
            return None;
        }
        let now = unix_now() as u64;
        if now < self.tip_time + self.genesis.params.block_interval {
            return None;
        }
        if self.signed_heights.contains_key(&(height, round)) {
            return None;
        }
        // round r > 0 needs the certificate that justified abandoning
        // round r-1 — carried IN the block so every verifier re-checks it
        let timeout_qc = if round > 0 {
            match self.assemble_timeout_qc(height, round - 1) {
                Some(qc) => Some(qc),
                None => return None, // not justified (yet): wait
            }
        } else {
            None
        };

        let mut scratch = self.state.clone();
        let mut txs: Vec<Tx> = Vec::new();
        let mut dead: Vec<String> = Vec::new();
        for (txid, tx) in self.mempool.iter() {
            if txs.len() >= self.genesis.params.max_txs_per_block {
                break;
            }
            if scratch.apply_tx(tx, &self.verifier, height, now as i64).is_ok() {
                txs.push(tx.clone());
            } else {
                // eviction: a tx that cannot apply at the next height
                // must not sit armed in the mempool forever
                dead.push(txid.clone());
            }
        }
        for txid in dead {
            self.mempool.remove(&txid);
        }
        // deterministic post-block hooks (ladder cascade, upgrade
        // activation) — MUST match what validate_block runs at this
        // height, or the peers reject the block's state root
        crate::chain::post_block_hooks(&mut scratch, height);
        let core = BlockCore {
            chain: self.genesis.chain_id.clone(),
            height,
            prev: self.tip_hash.clone(),
            time: now,
            state_root: scratch.state_root(),
            proposer: val_id,
            txids: txs.iter().map(|t| t.txid()).collect(),
            round,
            timeout_qc,
        };
        let hash = chain::block_hash(&core);
        let ctx = chain::block_sign_context(&hash);
        let my_sig = {
            let (_, signer) = self.signer.as_ref().unwrap();
            SigJson::sign(signer, &ctx).expect("sign block")
        };
        self.signed_heights.insert((height, round), hash);
        let block = Block {
            core,
            txs,
            sigs: vec![chain::CommitteeSig { val_id, sig: my_sig }],
        };
        Some(Prepared {
            block,
            peers: self.peers.clone(),
            quorum: self.genesis.params.quorum,
        })
    }

    /// Deterministic view timeout: the current round expires when
    /// `now > tip_time + interval + (round+1) * view_timeout` and the
    /// height has not advanced. Called from the spin loop.
    pub fn view_timed_out(&self) -> bool {
        let now = unix_now() as u64;
        let deadline = self.tip_time
            + self.genesis.params.block_interval
            + (self.cur_round as u64 + 1) * self.view_timeout_s;
        // PURELY CLOCK-DRIVEN (the R7 liveness fix): a co-signature for a
        // block whose proposer later died must NOT pin the view — the
        // survivors may have already co-signed at this (h, r) and the
        // dead proposer will never seal. Safety against equivocation is
        // enforced by the per-(h, r) signature lock in co_sign/
        // prepare_proposal, NOT by suppressing the timeout: the clock
        // advances rounds, the lock bounds what may be signed per round.
        now > deadline
    }

    /// Sign and lock a TIMEOUT message for the CURRENT (height, round)
    /// view — at most once per view per validator (anti-equivocation).
    /// Returns the vote for gossip, or an error explaining the refusal.
    pub fn sign_timeout(&mut self) -> Result<chain::TimeoutVote, String> {
        let Some((val_id, _)) = &self.signer else {
            return Err("not a validator".into());
        };
        let val_id = *val_id;
        let height = self.tip_height + 1;
        let round = self.cur_round;
        if self.signed_view_msgs.contains(&(height, round)) {
            return Err(format!(
                "already signed timeout for (h{height}, r{round}) — equivocation locked"
            ));
        }
        let ctx = chain::timeout_sign_context(height, round);
        let sig = {
            let (_, signer) = self.signer.as_ref().unwrap();
            SigJson::sign(signer, &ctx)?
        };
        self.signed_view_msgs.insert((height, round));
        Ok(chain::TimeoutVote { val_id, sig })
    }

    /// Accept a gossiped timeout vote for (height, round): signature
    /// checked against the REGISTERED key, one vote per validator, and
    /// the view must be the current one (a late vote for an abandoned
    /// round is dropped, not counted).
    pub fn accept_timeout_vote(&mut self, vote: &chain::TimeoutVote) -> Result<(), String> {
        let height = self.tip_height + 1;
        let round = self.cur_round;
        let rec = self
            .genesis
            .validators
            .get(vote.val_id as usize)
            .ok_or("vote from unregistered validator")?;
        let Some(pk) = vote.sig.pk_rows() else {
            return Err("malformed vote rows".into());
        };
        if !chain::rows_equal(&pk, &rec.pk) {
            return Err("vote pk mismatch".into());
        }
        let ctx = chain::timeout_sign_context(height, round);
        if !self.verifier.verify_sig(&vote.sig, &ctx) {
            return Err("invalid timeout vote signature".into());
        }
        let slot = self
            .timeout_votes
            .entry((height, round))
            .or_default();
        if slot.iter().any(|v| v.val_id == vote.val_id) {
            return Err("duplicate timeout vote".into());
        }
        slot.push(vote.clone());
        // advance as soon as the certificate is live
        if self
            .assemble_timeout_qc(height, round)
            .is_some()
        {
            self.cur_round = round + 1;
        }
        Ok(())
    }

    /// Assemble a quorum certificate from accumulated votes, if the
    /// quorum is met (consensus quorum, distinct validators).
    fn assemble_timeout_qc(&self, height: u64, round: u32) -> Option<chain::TimeoutQc> {
        let votes = self.timeout_votes.get(&(height, round))?;
        if votes.len() < self.genesis.params.quorum {
            return None;
        }
        // full validation (signature + distinctness + quorum)
        let qc = chain::TimeoutQc {
            height,
            round,
            votes: votes.clone(),
        };
        chain::validate_timeout_qc(&qc, &self.genesis, &self.verifier, self.genesis.params.quorum)
            .ok()?;
        Some(qc)
    }

    /// Phase 3 (locked): seal + import; returns relay jobs for the
    /// (unlocked) broadcast phase.
    pub fn finish_proposal(
        &mut self,
        mut block: Block,
        extra: Vec<chain::CommitteeSig>,
    ) -> Result<Option<Vec<(String, String)>>, String> {
        block.sigs.extend(extra);
        if block.sigs.len() < self.genesis.params.quorum {
            return Err(format!(
                "only {}/{} committee signatures collected",
                block.sigs.len(),
                self.genesis.params.quorum
            ));
        }
        if block.core.height != self.tip_height + 1 {
            return Ok(None); // a peer's block landed first — drop ours
        }
        self.add_sealed_block(&block)?;
        let payload = json!({"method": "push_block", "params": {"block": block, "relayed": false}})
            .to_string();
        Ok(Some(
            self.peers.iter().map(|p| (p.clone(), payload.clone())).collect(),
        ))
    }

    /// Validator-side: co-sign a proposed block (once per height).
    pub fn co_sign(&mut self, block: &Block) -> Result<Value, String> {
        let Some((val_id, _)) = &self.signer else {
            return Err("not a validator".into());
        };
        let val_id = *val_id;
        if block.core.height != self.tip_height + 1 {
            return Err(format!(
                "proposal height {} != tip+1 {}",
                block.core.height, self.tip_height
            ));
        }
        let expected = chain::view_proposer(&self.genesis, block.core.height, block.core.round);
        if block.core.proposer != expected {
            return Err("will not co-sign off-slot proposals".into());
        }
        // R7: never co-sign a view-changed block whose justifying
        // certificate is absent or invalid (validate_block re-checks
        // the full timeout_qc; this early refusal keeps the lock
        // unused while the block is still partial).
        if block.core.round > 0 && block.core.timeout_qc.is_none() {
            return Err("round > 0 proposal without a timeout qc".into());
        }
        let lock_key = (block.core.height, block.core.round);
        if let Some(prev) = self.signed_heights.get(&lock_key) {
            if prev != &block.hash() {
                return Err("already co-signed a different block at this height/round".into());
            }
        }
        chain::validate_block(
            block,
            &self.state,
            &self.tip_hash,
            self.tip_time,
            &self.genesis,
            &self.verifier,
            unix_now(),
            1,
        )?;
        let hash = block.hash();
        let ctx = chain::block_sign_context(&hash);
        let sig = {
            let (_, signer) = self.signer.as_ref().unwrap();
            SigJson::sign(signer, &ctx)?
        };
        self.signed_heights.insert(lock_key, hash);
        self.metrics.cosigns_signed += 1;
        Ok(json!({"ok": true, "val_id": val_id, "sig": sig.to_value()}))
    }

    /// L2 committee attestation signing.
    pub fn sign_batch(
        &mut self,
        seq: u64,
        prev_root: &str,
        new_root: &str,
        ops_digest: &str,
        ops_count: usize,
    ) -> Result<Value, String> {
        let Some((val_id, _)) = &self.signer else {
            return Err("not a validator".into());
        };
        if seq != self.state.l2.seq + 1 {
            return Err(format!("l2 seq {seq} != {}+1", self.state.l2.seq));
        }
        if prev_root != self.state.l2.root_hex {
            return Err("prev_root != current L2 root".into());
        }
        if ops_count > 4096 {
            return Err("ops_count too large".into());
        }
        // NOTE: no in-memory digest lock. The OBJECTIVE safety rule is
        // `seq == l2.seq + 1` above: two different digests can collect
        // quorum sigs, but only ONE settle_l2 tx can land on L1 per seq
        // (the second violates the seq check), so a stale attestation is
        // worthless — and crash recovery stays unbricked.
        let val_id = *val_id;
        let ctx = l2_context(seq, prev_root, new_root, ops_digest);
        let sig = {
            let (_, signer) = self.signer.as_ref().unwrap();
            SigJson::sign(signer, &ctx)?
        };
        self.metrics.batches_signed += 1;
        Ok(json!({"ok": true, "val_id": val_id, "sig": sig.to_value()}))
    }

    pub fn status(&self) -> Value {
        json!({
            "chain": self.genesis.chain_id,
            "genesis_hash": self.genesis.genesis_hash(),
            "height": self.tip_height,
            "tip": self.tip_hash,
            "finalized_height": self.finalized_height(),
            "tip_time": self.tip_time,
            "interval": self.genesis.params.block_interval,
            "quorum": self.genesis.params.quorum,
            "validators": self.genesis.validators.iter().map(|v| json!({
                "id": v.id, "addr": v.addr, "rpc": v.rpc_url,
            })).collect::<Vec<_>>(),
            "btc_anchor": {"height": self.state.btc_tip_height, "hash": self.state.btc_tip_hash},
            "l2": {"seq": self.state.l2.seq, "root": self.state.l2.root_hex},
            "l2_merkle": self.state.l2.merkle.get(&self.state.l2.seq).cloned().unwrap_or_default(),
            "l2_supply": self.state.l2.supply.get(&self.state.l2.seq).copied().unwrap_or(0),
            "safe_mode": self.state.challenge.safe_mode,
            "safe_mode_reason": self.state.challenge.safe_mode_reason,
            "locks": self.state.challenge.locks.keys().cloned().collect::<Vec<_>>(),
            "upgrade": &self.state.challenge.upgrade,
            "mempool": self.mempool.len(),
            "cur_round": self.cur_round,
            "view_timeout_s": self.view_timeout_s,
            "go_live_unix": self.genesis.params.go_live_unix,
            "strict_go_live": self.genesis.params.strict_go_live,
            "uptime_s": unix_now() - self.metrics.started_at,
            "blocks_imported": self.metrics.blocks_imported,
            "tx_accepted": self.metrics.tx_accepted,
        })
    }

    pub fn finalized_pegouts(&self) -> Vec<PegOutIntent> {
        let fin = self.finalized_height();
        self.state
            .pegouts
            .values()
            .filter(|p| !p.executed && p.l1_height <= fin)
            .cloned()
            .collect()
    }
}

/// Periodic catch-up: pull any blocks a peer has that we are missing
/// (a missed push relay must never wedge a replica behind forever).
pub fn catch_up(node: &std::sync::Arc<Mutex<Node>>) {
    let (mut mine, peers) = {
        let n = node.lock().unwrap();
        (n.tip_height, n.peers.clone())
    };
    'peers: for peer in &peers {
        let status_payload = json!({"method": "status", "params": {}}).to_string();
        let Some(resp) = crate::p2p::post_json(peer, "/rpc", &status_payload, 2000) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(&resp) else {
            continue;
        };
        let their = v
            .get("result")
            .and_then(|r| r.get("height"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if their <= mine {
            continue;
        }
        for h in (mine + 1)..=their {
            let payload = json!({"method": "get_block", "params": {"height": h}}).to_string();
            let Some(resp) = crate::p2p::post_json(peer, "/rpc", &payload, 2500) else {
                continue 'peers;
            };
            let Ok(v) = serde_json::from_str::<Value>(&resp) else {
                continue 'peers;
            };
            if v.get("ok") != Some(&Value::Bool(true)) {
                continue 'peers;
            }
            let Ok(block) = serde_json::from_value::<Block>(v.get("result").cloned().unwrap_or(Value::Null)) else {
                continue 'peers;
            };
            let mut n = node.lock().unwrap();
            match n.add_sealed_block(&block) {
                Ok(()) => {
                    mine = n.tip_height;
                }
                Err(e) => {
                    eprintln!("[sync] block h{} from {peer}: {e}", h);
                    break 'peers;
                }
            }
        }
        break;
    }
}

/// The proposer loop: three phases so the node mutex is NEVER held
/// across peer HTTP calls (assembly locked -> co-sign unlocked ->
/// seal locked -> broadcast unlocked).
pub fn spin(node: std::sync::Arc<Mutex<Node>>, stop: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    let mut tick: u32 = 0;
    loop {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
        if tick % 8 == 0 {
            catch_up(&node);
        }
        tick += 1;
        // R7 view-change timeout: when the current round expires without
        // a sealed block, sign ONE timeout message (per-(h,r) locked) and
        // gossip it; the accumulated quorum advances cur_round on every
        // node, handing the next proposer slot to (height+round) mod N.
        {
            let (timed_out, vote, peers) = {
                let mut n = node.lock().unwrap();
                if n.view_timed_out() {
                    match n.sign_timeout() {
                        Ok(v) => {
                            // the signer counts its OWN vote too (a
                            // quorum needs 3-of-3 survivors here; with
                            // the local vote missing the assembly can
                            // never reach quorum)
                            let _ = n.accept_timeout_vote(&v);
                            (true, Some(v), n.peers.clone())
                        }
                        Err(_) => (true, None, n.peers.clone()), // already signed: gossip only
                    }
                } else {
                    (false, None, Vec::new())
                }
            };
            if timed_out {
                if let Some(v) = vote {
                    let payload = json!({"method": "timeout_vote", "params": {"vote": v}}).to_string();
                    for peer in &peers {
                        let _ = crate::p2p::post_json(peer, "/rpc", &payload, 2000);
                    }
                }
            }
        }
        let prepared = {
            let mut n = node.lock().unwrap();
            n.prepare_proposal()
        };
        let Some(p) = prepared else {
            continue;
        };
        let height = p.block.core.height;
        let first_round = p.block.core.round;
        // gather co-signatures WITHOUT the lock (skip validators that
        // already signed — notably our own echo via the peer list)
        let have: std::collections::BTreeSet<u64> =
            p.block.sigs.iter().map(|s| s.val_id).collect();
        let mut sigs: Vec<chain::CommitteeSig> = Vec::new();
        if p.quorum > 1 {
            let payload = json!({"method": "co_sign", "params": {"block": p.block, "relayed": false}}).to_string();
            for peer in &p.peers {
                if sigs.len() + 1 >= p.quorum {
                    break;
                }
                match crate::p2p::post_json(peer, "/rpc", &payload, 2000) {
                    None => eprintln!("[propose h{height}] peer {peer}: no response"),
                    Some(resp) if serde_json::from_str::<Value>(&resp).map(|v| v.get("result").cloned().unwrap_or(Value::Null).get("ok") != Some(&Value::Bool(true))).unwrap_or(true) => {
                        let msg = serde_json::from_str::<Value>(&resp).ok()
                            .and_then(|v| v.get("result").or_else(|| v.get("error")).cloned()
                                .and_then(|r| r.get("error").and_then(Value::as_str).map(|s| s.to_string())
                                    .or_else(|| serde_json::to_string(&r).ok())));
                        eprintln!("[propose h{height}] peer {peer}: refused: {}", msg.unwrap_or_default());
                    }
                    Some(resp) => {
                        let v = serde_json::from_str::<Value>(&resp).expect("json");
                        let result = v.get("result").cloned().unwrap_or(Value::Null);
                        if result.get("ok") == Some(&Value::Bool(true)) {
                            let val = result.get("val_id").and_then(Value::as_u64).unwrap_or(u64::MAX);
                            if let Some(sig) = result.get("sig").and_then(|s| SigJson::from_value(s)) {
                                if !have.contains(&val) {
                                    sigs.push(chain::CommitteeSig { val_id: val, sig });
                                }
                            }
                        }
                    }
                }
            }
        }
        // seal + import under the lock, then broadcast unlocked
        let outcome = {
            let mut n = node.lock().unwrap();
            n.finish_proposal(p.block, sigs)
        };
        match outcome {
            Ok(Some(relays)) => {
                for (peer, body) in relays {
                    let _ = crate::p2p::post_json(&peer, "/rpc", &body, 2500);
                }
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("[propose h{height}] not sealed: {e}");
                // unmark so the deterministic retry can proceed (same
                // core -> same hash -> co-signers accept the re-sign)
                node.lock().unwrap().signed_heights.remove(&(height, first_round));
            }
        }
    }
}
