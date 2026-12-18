//! Minimal std-only HTTP/1.1 server (POST /rpc, GET /health,
//! GET /metrics). No async runtime — one thread per connection.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::node::Node;
use crate::tx::Tx;

pub fn serve(
    listener: TcpListener,
    node: Arc<Mutex<Node>>,
    stop: Arc<AtomicBool>,
) -> ! {
    for stream in listener.incoming() {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let Ok(stream) = stream else { continue };
        let node = node.clone();
        std::thread::spawn(move || {
            let _ = handle_conn(stream, node, Duration::from_secs(30));
        });
    }
    unreachable!("listener.incoming() never ends")
}

/// One parsed HTTP request — framing only (dispatch is `handle_conn`'s
/// job). `body` is raw bytes: the JSON RPC path parses it as UTF-8
/// later; `/metrics` and `/health` never look at it.
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

/// Framing errors. Each variant maps 1:1 onto the response the server
/// has always sent (see `handle_conn`); splitting them out keeps the
/// socket code honest while letting the fuzzer drive the same code.
pub enum HttpError {
    /// 400 `{"error":...}` — malformed request line.
    BadRequest(&'static str),
    /// 400 — a single header line exceeded 64 KiB.
    HeaderFlood,
    /// 413 — declared Content-Length above the 64 MiB cap.
    TooLarge,
    /// Peer dropped mid-read; the connection is closed without a
    /// response (identical to the previous `?` behavior).
    Io(std::io::Error),
}

pub const MAX_HEADER_LINE: usize = 65536;
pub const MAX_BODY: usize = 64 * 1024 * 1024;

/// Read and frame ONE HTTP/1.1 request from any `BufRead`: request
/// line, headers (Content-Length is the only one this server honors),
/// then the body. Extracted verbatim from `handle_conn` — no socket,
/// no thread, no state — so the RPC framing parser can be fuzzed as a
/// pure function over arbitrary bytes (fuzz target `http_frame`).
pub fn read_request<R: BufRead>(r: &mut R) -> Result<HttpRequest, HttpError> {
    let mut line = String::new();
    r.read_line(&mut line).map_err(HttpError::Io)?;
    let parts: Vec<&str> = line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return Err(HttpError::BadRequest("bad request line"));
    }
    let method = parts[0].to_string();
    let path = parts[1].to_string();
    // headers
    let mut content_length = 0usize;
    loop {
        let mut h = String::new();
        r.read_line(&mut h).map_err(HttpError::Io)?;
        let t = h.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
        if h.len() > MAX_HEADER_LINE {
            return Err(HttpError::HeaderFlood);
        }
    }
    if content_length > MAX_BODY {
        return Err(HttpError::TooLarge);
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        r.read_exact(&mut body).map_err(HttpError::Io)?;
    }
    Ok(HttpRequest { method, path, body })
}

fn handle_conn(stream: TcpStream, node: Arc<Mutex<Node>>, io_timeout: Duration) -> std::io::Result<()> {
    stream.set_read_timeout(Some(io_timeout))?;
    stream.set_write_timeout(Some(io_timeout))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let req = match read_request(&mut reader) {
        Ok(r) => r,
        Err(HttpError::BadRequest(m)) => {
            return respond_with(&stream, 400, &format!("{{\"error\":\"{m}\"}}"))
        }
        Err(HttpError::HeaderFlood) => {
            return respond_with(&stream, 400, "{\"error\":\"header flood\"}")
        }
        Err(HttpError::TooLarge) => {
            return respond_with(&stream, 413, "{\"error\":\"body too large\"}")
        }
        Err(HttpError::Io(e)) => return Err(e),
    };
    let (method, path, body) = (req.method.as_str(), req.path.as_str(), req.body);

    match (method, path) {
        ("GET", "/health") => {
            let n = node.lock().unwrap();
            respond_with(&stream, 200, &n.status().to_string())
        }
        ("GET", "/metrics") => {
            let n = node.lock().unwrap();
            let cust_sats = if n.state.params.custody_addr.is_empty() {
                0
            } else {
                n.state.balance(&n.state.params.custody_addr)
            };
            let m = format!(
                "# TYPE ecycl1_height gauge\necycl1_height {}\n# TYPE ecycl1_mempool gauge\necycl1_mempool {}\n# TYPE ecycl1_blocks_total counter\necycl1_blocks_total {}\n# TYPE ecycl1_tx_total counter\necycl1_tx_total {}\n# TYPE ecycl1_btc_anchor_height gauge\necycl1_btc_anchor_height {}\n# TYPE ecycl1_l2_seq counter\necycl1_l2_seq {}\n# TYPE ecycl1_cosigns_total counter\necycl1_cosigns_total {}\n# TYPE ecycl1_l2_supply_sats gauge\necycl1_l2_supply_sats {}\n# TYPE ecycl1_custody_sats gauge\necycl1_custody_sats {}\n# TYPE ecycl1_reserve_ratio gauge\necycl1_reserve_ratio {}\n# TYPE ecycl1_safe_mode gauge\necycl1_safe_mode {}\n# TYPE ecycl1_locks gauge\necycl1_locks {}\n# TYPE ecycl1_ladder_claimed gauge\necycl1_ladder_claimed {}\n",
                n.tip_height,
                n.mempool.len(),
                n.metrics.blocks_imported,
                n.metrics.tx_accepted,
                n.state.btc_tip_height,
                n.state.l2.seq,
                n.metrics.cosigns_signed,
                n.state.l2.supply.get(&n.state.l2.seq).copied().unwrap_or(0),
                cust_sats,
                {
                    let supply = n.state.l2.supply.get(&n.state.l2.seq).copied().unwrap_or(0);
                    if supply > 0 { cust_sats / supply } else { 1 }
                },
                n.state.challenge.safe_mode as u8,
                n.state.challenge.locks.len(),
                n.state.challenge.vaults.values().filter(|v| v.claimed).count(),
            );
            respond_text(&stream, 200, &m)
        }
        ("POST", "/rpc") => {
            let req: Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => return respond_with(&stream, 400, &json!({"ok": false, "error": format!("bad json: {e}")}).to_string()),
            };
            let id = req.get("id").cloned().unwrap_or(Value::Null);
            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
            let params = req.get("params").cloned().unwrap_or(json!({}));
            let mut n = node.lock().unwrap();
            let mut relays: Vec<(String, String)> = Vec::new();
            let result = handle_rpc(&mut n, method, &params, &mut relays);
            let resp = match result {
                Ok(v) => json!({"ok": true, "result": v, "id": id}),
                Err(e) => json!({"ok": false, "error": e, "id": id}),
            };
            drop(n);
            for (peer, body) in relays {
                let _ = crate::p2p::post_json(&peer, "/rpc", &body, 2500);
            }
            respond_with(&stream, 200, &resp.to_string())
        }
        _ => respond_with(&stream, 404, "{\"error\":\"not found\"}"),
    }
}

/// RPC dispatch. External methods are stable; internal committee
/// methods (co_sign, push_block, sign_batch, relay flags) are how the
/// validators talk to each other.
pub fn handle_rpc(n: &mut Node, method: &str, params: &Value, relays: &mut Vec<(String, String)>) -> Result<Value, String> {
    match method {
        "status" => Ok(n.status()),
        "get_block" => {
            let h = params.get("height").and_then(Value::as_u64).ok_or("height required")?;
            let b = n.blocks.get(&h).ok_or(format!("no block at {h} (kept in RAM: recent blocks only)"))?;
            Ok(serde_json::to_value(b).map_err(|e| e.to_string())?)
        }
        "balance" => {
            let addr = params.get("addr").and_then(Value::as_str).ok_or("addr required")?;
            Ok(json!({"addr": addr, "balance": n.state.balance(addr)}))
        }
        "deposit_script" => {
            let addr = params.get("addr").and_then(Value::as_str).ok_or("addr required")?;
            Ok(json!({"addr": addr, "script": n.state.deposits.get(addr).cloned().unwrap_or_default()}))
        }
        "attests" => {
            Ok(serde_json::to_value(n.state.attests.clone()).map_err(|e| e.to_string())?)
        }
        "tx_applied" => {
            let txid = params.get("txid").and_then(Value::as_str).ok_or("txid required")?;
            Ok(json!({"txid": txid, "applied": n.state.applied_txids.contains(txid)}))
        }
        "finalized_pegouts" => {
            Ok(serde_json::to_value(n.finalized_pegouts()).map_err(|e| e.to_string())?)
        }
        "mark_pegout_executed" => {
            // NOTE: `executed` is a NODE-LOCAL cache of a Bitcoin-side
            // ops fact (the payout broadcast). It is NOT consensus
            // state: the state-root fold deliberately excludes it — a
            // local mark must never diverge the replica's root from
            // its peers (the regression test for this is
            // state::tests::pegout_exec_flag_is_not_consensus).
            let id = params.get("id").and_then(Value::as_str).ok_or("id required")?;
            let btc_txid = params
                .get("btc_txid")
                .and_then(Value::as_str)
                .ok_or("btc_txid required (the payout tx this mark refers to)")?;
            let approvals: Vec<crate::chain::PegoutApproval> = serde_json::from_value(
                params.get("approvals").cloned().unwrap_or(Value::Null),
            )
            .map_err(|e| format!("bad approvals: {e}"))?;
            let p = n.state.pegouts.get_mut(id).ok_or("unknown pegout")?;
            if p.executed {
                return Ok(json!({"id": id, "executed": true, "already": true}));
            }
            // 2-of-3 authority gate (consensus-verifier path, fail
            // closed when genesis carries no authority set)
            let intent = p.clone();
            let ok = crate::chain::verify_pegout_approvals(
                &n.genesis,
                &intent,
                btc_txid,
                &approvals,
                &n.verifier,
            )?;
            p.executed = true;
            Ok(json!({"id": id, "executed": true, "approvals": ok}))
        }
        "submit_tx" => {
            let txv = params.get("tx").ok_or("tx required")?;
            let tx = Tx::from_value(txv).ok_or("malformed tx")?;
            let txid = tx.txid();
            n.check_tx(&tx).map_err(|e| format!("{txid}: {e}"))?;
            if n.mempool.contains_key(&txid) {
                return Ok(json!({"txid": txid, "known": true}));
            }
            n.mempool.insert(txid.clone(), tx);
            n.metrics.tx_accepted += 1;
            let relayed = params.get("relayed") == Some(&Value::Bool(true));
            if !relayed {
                let payload = json!({"method": "submit_tx", "params": {"tx": n.mempool.get(&txid).cloned(), "relayed": true}}).to_string();
                for peer in n.peers.clone() {
                    relays.push((peer, payload.clone()));
                }
            }
            Ok(json!({"txid": txid, "accepted": true}))
        }
        "co_sign" => {
            let blockv = params.get("block").ok_or("block required")?;
            let block: crate::chain::Block =
                serde_json::from_value(blockv.clone()).map_err(|e| e.to_string())?;
            n.co_sign(&block)
        }
        "timeout_vote" => {
            // R7 view-change: a gossiped TIMEOUT message for the current
            // (height, round). Signature-checked against the registered
            // key; one vote per validator; quorum advances the round.
            let vv = params.get("vote").ok_or("vote required")?;
            let vote: crate::chain::TimeoutVote =
                serde_json::from_value(vv.clone()).map_err(|e| e.to_string())?;
            n.accept_timeout_vote(&vote)?;
            Ok(json!({"ok": true, "height": n.tip_height + 1, "round": n.cur_round}))
        }
        "view_state" => {
            // R7 view-change introspection for the acceptance battery
            // and the oracle: current round, timeout, and vote tally.
            let h = n.tip_height + 1;
            let r = n.cur_round;
            let votes = n.timeout_votes.get(&(h, r)).map(|v| v.len()).unwrap_or(0);
            Ok(json!({
                "height": h, "round": r,
                "view_timeout_s": n.view_timeout_s,
                "votes": votes,
                "quorum": n.genesis.params.quorum,
                "proposer": (h + r as u64) % n.genesis.validators.len() as u64,
            }))
        }
        "push_block" => {
            let blockv = params.get("block").ok_or("block required")?;
            let block: crate::chain::Block =
                serde_json::from_value(blockv.clone()).map_err(|e| e.to_string())?;
            let hash = block.hash();
            n.add_sealed_block(&block)?;
            let relayed = params.get("relayed") == Some(&Value::Bool(true));
            if !relayed {
                let payload = json!({"method": "push_block", "params": {"block": block, "relayed": true}}).to_string();
                for peer in n.peers.clone() {
                    relays.push((peer, payload.clone()));
                }
            }
            Ok(json!({"hash": hash, "height": block.core.height, "imported": true}))
        }
        "sign_batch" => {
            let seq = params.get("seq").and_then(Value::as_u64).ok_or("seq required")?;
            let prev_root = params.get("prev_root").and_then(Value::as_str).ok_or("prev_root required")?;
            let new_root = params.get("new_root").and_then(Value::as_str).ok_or("new_root required")?;
            let ops_digest = params.get("ops_digest").and_then(Value::as_str).ok_or("ops_digest required")?;
            let ops_count = params.get("ops_count").and_then(Value::as_u64).unwrap_or(0) as usize;
            n.sign_batch(seq, prev_root, new_root, ops_digest, ops_count)
        }
        "ping" => Ok(json!({"pong": true, "chain": n.genesis.chain_id})),
        "ladder" => Ok(json!({
            "vaults": n.state.challenge.vaults,
            "tiers": n.state.ladder,
            "nullifiers": n.state.challenge.nullifiers.len(),
            "safe_mode": n.state.challenge.safe_mode,
            "locks": n.state.challenge.locks,
            "upgrade": n.state.challenge.upgrade,
        })),
        other => Err(format!("unknown method '{other}'")),
    }
}

fn respond_with(stream: &TcpStream, code: u16, body: &str) -> std::io::Result<()> {
    respond_text(stream, code, body)
}

fn respond_text(stream: &TcpStream, code: u16, body: &str) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut s = stream.try_clone()?;
    s.write_all(resp.as_bytes())?;
    s.write_all(body.as_bytes())?;
    Ok(())
}
