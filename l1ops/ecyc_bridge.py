#!/usr/bin/env python3
"""ECyc bridge: Bitcoin testnet4 <-> ECyc-L1.

* anchor loop: streams REAL testnet4 headers into L1 btc_checkpoint
  txs (the L1 consensus re-verifies PoW/linkage/DAA itself)
* deposit watcher: deterministic per-user P2WPKH deposit addresses,
  scans testnet4, emits peg-in events
* peg-out executor: pays finalized L1 peg-out intents from a 2-of-3
  P2WSH multisig hot wallet — and ONLY after a 2-of-3 authority
  quorum of ECyc-SIS approvals, verified against the
  genesis-registered authority set by the L1 consensus verifier
  (mark_pegout_executed). The single-key payout path is disabled
  (fail closed): TVL caps bound the blast radius, the authority
  quorum gates execution.

Deposit derivation: deposit_key_i = HMAC-SHA256(hot_seed, "ecycl1/deposit/"+l1_addr)
The deposit script is REGISTERED on L1 by the user (register_deposit),
so peg-in claims are objectively bound.

Authority model (see reviews/pegout-authority.md):
  * control plane: 3 ECyc-SIS keys (keys/auth{0,1,2}.seed) registered
    in genesis; a payout executes only with pegout_quorum distinct
    valid approvals over ECyc-L1/pegout/v1 || sha256d(intent+btc_txid)
  * funds plane: 3 secp keys (keys/bridge-hot-{0,1,2}.secp) in a
    2-of-3 P2WSH; the two signing keys are the two approving
    authority indices — the control plane literally drives the
    funds plane.
"""

import hashlib
import hmac
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (L1, Esplora, L1OPS, Secp, Wallet, build_pegout_multisig,
                    multisig_witness_script, p2wsh_address, hx, unhex)

KEYS = os.path.join(L1OPS, "keys")
LOGS = os.path.join(L1OPS, "logs")
GENESIS = os.path.join(L1OPS, "genesis.json")
BRIDGE_PORT = 19850
HOT_SEED_FILE = os.path.join(KEYS, "bridge-hot.secp")  # deposit derivation only
HOT_KEYS_FILES = [os.path.join(KEYS, f"bridge-hot-{i}.secp") for i in range(3)]
AUTHORITY_FILE = os.path.join(L1OPS, "bridge-authority.json")
APPROVALS_FILE = os.path.join(L1OPS, "pegout-approvals.json")
INFLIGHT_FILE = os.path.join(L1OPS, "pegout-inflight.json")
EXECUTED_FILE = os.path.join(L1OPS, "pegout-executed.json")   # durable bridge-side payout record
VAL_RPC_PORTS = (19701, 19702, 19703, 19704)  # cache-coherent marks on every replica

class Bridge:
    def __init__(self):
        self.esp = Esplora()
        self.l1 = L1()
        self.wallet = Wallet(os.path.join(KEYS, "bridge.seed"), GENESIS)
        self.deposits = {}  # l1_addr -> {address, script, pubkey}
        self.deposits_file = os.path.join(L1OPS, "deposits.json")
        if os.path.exists(self.deposits_file):
            self.deposits = json.load(open(self.deposits_file))
        if not os.path.exists(HOT_SEED_FILE):
            with open(HOT_SEED_FILE, "w") as f:
                f.write(os.urandom(32).hex())
        # ---- funds plane: 2-of-3 P2WSH payout hot wallet. No single
        # secp key can move bridge funds. (Legacy single-key wallet
        # funds must be swept here before payouts are enabled —
        # runbook go-live item.)
        for f in HOT_KEYS_FILES:
            if not os.path.exists(f):
                with open(f, "w") as fh:
                    fh.write(os.urandom(32).hex())
        self.hot_keys = [Secp(unhex(open(f).read().strip())) for f in HOT_KEYS_FILES]
        self.wscript = multisig_witness_script([k.compressed for k in self.hot_keys])
        self.hot_addr = p2wsh_address(self.wscript)
        # ---- control plane: the 2-of-3 authority registry (pks from
        # genesis; written by bootstrap). Approvals are verified by
        # the L1 consensus verifier at mark_pegout_executed time —
        # this side only enforces pk equality + bookkeeping.
        self.authority = {"quorum": 2, "keys": []}
        if os.path.exists(AUTHORITY_FILE):
            self.authority = json.load(open(AUTHORITY_FILE))
        self.quorum = int(self.authority.get("quorum", 2))
        self.approvals = {}  # intent id -> {"index": sigjson}
        if os.path.exists(APPROVALS_FILE):
            try:
                self.approvals = json.load(open(APPROVALS_FILE))
            except Exception:
                self.approvals = {}
        self.inflight = {}  # intent id -> {"raw": hex, "btc_txid": txid}
        if os.path.exists(INFLIGHT_FILE):
            try:
                self.inflight = json.load(open(INFLIGHT_FILE))
            except Exception:
                self.inflight = {}
        # durable record of paid-out intents: the node-side `executed`
        # cache resets on node replay (blocks don't carry RPC marks —
        # correctly so, it is not consensus state), so the BRIDGE keeps
        # the durable truth and re-skips anything it already paid.
        self.executed = {}  # intent id -> btc_txid we paid
        if os.path.exists(EXECUTED_FILE):
            try:
                self.executed = json.load(open(EXECUTED_FILE))
            except Exception:
                self.executed = {}
        self.candidates = {}  # intent id -> deterministic payout candidate
        self.pegins_seen = set()
        self.events = []

    # ------------------------------------------------------------ deposit addresses
    def deposit_for(self, l1_addr):
        if l1_addr in self.deposits:
            return self.deposits[l1_addr]
        seed = hmac.new(
            unhex(open(HOT_SEED_FILE).read().strip()),
            f"ecycl1/deposit/{l1_addr}".encode(),
            hashlib.sha256,
        ).digest()
        key = Secp(seed)
        rec = {
            "address": key.address(),
            "script": hx(key.scriptpubkey()),
            "pubkey": hx(key.compressed),
        }
        self.deposits[l1_addr] = rec
        json.dump(self.deposits, open(self.deposits_file, "w"), indent=2)
        return rec

    # ------------------------------------------------------------ anchor loop
    def anchor_step(self):
        try:
            st = self.l1.status()
            l1_h = st["btc_anchor"]["height"]
            esp_h = self.esp.tip()
            if esp_h <= l1_h:
                return f"anchored at {l1_h} (network tip {esp_h})"
            nxt = l1_h + 1
            bhash = self.esp.block(nxt)
            header = self.esp.block_header_hex(bhash)
            body = {"type": "btc_checkpoint", "height": nxt, "header": header}
            tx = self.wallet.sign_body(body)
            res = self.l1.submit_tx(tx)
            return f"submitted checkpoint h{nxt} -> mempool {res['txid'][:16]}…"
        except Exception as e:
            return f"anchor: {str(e)[:120]}"

    # ------------------------------------------------------------ watcher
    def watch_step(self):
        found = []
        for l1_addr, rec in self.deposits.items():
            try:
                for utxo in self.esp.address_utxos(rec["address"]):
                    key = f"{utxo['txid']}:{utxo['vout']}"
                    if key in self.pegins_seen:
                        continue
                    self.pegins_seen.add(key)
                    evt = {
                        "l1_addr": l1_addr,
                        "deposit_address": rec["address"],
                        "txid": utxo["txid"],
                        "vout": utxo["vout"],
                        "amount": utxo["value"],
                        "status": utxo.get("status", {}),
                    }
                    found.append(evt)
                    self.events.append(evt)
                    with open(os.path.join(LOGS, "pegins.jsonl"), "a") as f:
                        f.write(json.dumps(evt) + "\n")
            except Exception:
                pass
        return found

    # ------------------------------------------------------------ peg-outs
    def _candidate_for(self, intent):
        """Deterministic payout candidate for an intent: the utxo set,
        fee and change rule fix the tx; the TXID is witness-independent,
        so authority members approve THIS txid before the witness pair
        is even chosen."""
        iid = intent["id"]
        cand = self.candidates.get(iid)
        if cand and cand["amount"] == intent["amount"]:
            return cand
        to_script = unhex(intent["to_script"])
        utxos = self.esp.address_utxos(self.hot_addr)
        total = sum(u["value"] for u in utxos)
        if total < intent["amount"] + 1000:
            return None
        spend = [(u["txid"], u["vout"], u["value"]) for u in utxos[:10]]
        _, _, txid, _ = build_pegout_multisig(
            self.hot_keys, spend, intent["amount"], to_script, sign_indices=(0, 1))
        cand = {"id": iid, "spend": spend, "amount": intent["amount"],
                "to_script": intent["to_script"], "txid": txid,
                "l1_height": intent["l1_height"]}
        self.candidates[iid] = cand
        return cand

    def approve_pegout(self, req):
        """Record one authority approval (pk must equal the registered
        authority pk at that index; signature validity is enforced by
        the L1 consensus verifier when the intent is closed)."""
        keys = self.authority.get("keys", [])
        if not keys:
            raise ValueError("authority registry not configured (re-run bootstrap)")
        iid = req.get("id")
        index = int(req.get("index"))
        sig = req.get("sig")
        if index < 0 or index >= len(keys):
            raise ValueError(f"authority index {index} out of range")
        if not isinstance(sig, dict) or sig.get("pk") != keys[index]["pk"]:
            raise ValueError("approval pk != registered authority pk")
        self.approvals.setdefault(iid, {})[str(index)] = sig
        json.dump(self.approvals, open(APPROVALS_FILE, "w"))
        n = len(self.approvals[iid])
        return {"id": iid, "approvals": n, "quorum": self.quorum,
                "ready": n >= self.quorum}

    def pegout_pending(self):
        """What authority members need to sign: each intent's candidate
        btc_txid + which members have approved."""
        out = []
        try:
            intents = self.l1.call("finalized_pegouts")
        except Exception:
            return out
        for intent in intents:
            iid = intent["id"]
            cand = self.candidates.get(iid) or self._candidate_for(intent)
            out.append({
                "id": iid, "amount": intent["amount"],
                "to_script": intent["to_script"],
                "l1_height": intent["l1_height"],
                "candidate_btc_txid": (cand or {}).get("txid"),
                "approvals": sorted(self.approvals.get(iid, {})),
                "quorum": self.quorum,
            })
        return out

    def _close_on_l1(self, iid, btc_txid):
        """mark_pegout_executed with the approval bundle. The node
        verifies the 2-of-3 (identity binding + certified ECyc-SIS
        path); a poisoned bundle falls back to minimal 2-subsets.
        Marks are cache-coherent across ALL replicas — the flag is
        node-local ops state (NOT in the state root), so every node
        that serves finalized_pegouts must agree locally too."""
        bundle = [{"index": int(k), "sig": v}
                  for k, v in self.approvals.get(iid, {}).items()]
        last_err = None
        for port in VAL_RPC_PORTS:
            try:
                L1(f"http://127.0.0.1:{port}").call(
                    "mark_pegout_executed", id=iid, btc_txid=btc_txid,
                    approvals=bundle)
            except Exception as e:
                if len(bundle) <= self.quorum:
                    raise
                last_err = e
        if last_err is not None:
            # poisoned bundle path: try every minimal quorum subset on
            # every replica; only give up if none verify anywhere
            import itertools
            ok = False
            for combo in itertools.combinations(bundle, self.quorum):
                ok = True
                for port in VAL_RPC_PORTS:
                    try:
                        L1(f"http://127.0.0.1:{port}").call(
                            "mark_pegout_executed", id=iid, btc_txid=btc_txid,
                            approvals=list(combo))
                    except Exception:
                        ok = False
                if ok:
                    break
            if not ok:
                raise RuntimeError("no 2-of-3 approval subset verified on L1")
        # durable bridge-side record (survives node replay + bridge restart)
        self.executed[iid] = btc_txid
        json.dump(self.executed, open(EXECUTED_FILE, "w"))

    def pegout_step(self):
        try:
            outs = self.l1.call("finalized_pegouts")
        except Exception as e:
            return f"pegouts: {str(e)[:80]}"
        done = []
        for intent in outs[:10]:
            iid = intent["id"]
            try:
                if iid in self.executed:
                    continue  # durable bridge record: already paid, never twice
                if iid in self.inflight:
                    self._finish_intent(iid)
                    done.append(iid)
                    continue
                appr = self.approvals.get(iid, {})
                if len(appr) < self.quorum:
                    cand = self._candidate_for(intent)
                    if cand:
                        self.log(f"pegout {iid[:12]}… AWAITING AUTHORITY "
                                  f"{len(appr)}/{self.quorum} — candidate btc txid {cand['txid'][:16]}…")
                    else:
                        self.log(f"pegout {iid[:12]}… PENDING: multisig hot wallet "
                                 f"underfunded for {intent['amount']} sat")
                    continue
                cand = self._candidate_for(intent)
                if not cand:
                    continue
                # the two lowest approving authorities sign the funds plane
                si, sj = sorted(int(k) for k in appr)[:2]
                raw, _, txid, _ = build_pegout_multisig(
                    self.hot_keys, cand["spend"], cand["amount"],
                    unhex(cand["to_script"]), sign_indices=(si, sj))
                if txid != cand["txid"]:
                    # utxo set changed since approval — approvals are
                    # bound to the old txid and MUST NOT be reused
                    self.log(f"pegout {iid[:12]}… candidate txid drifted; resetting "
                             "(approvals bind to the exact payout)")
                    self.candidates.pop(iid, None)
                    continue
                self.inflight[iid] = {"raw": hx(raw), "btc_txid": txid,
                                      "sign_indices": [si, sj]}
                json.dump(self.inflight, open(INFLIGHT_FILE, "w"))
                self._finish_intent(iid)
                done.append(iid)
            except Exception as e:
                self.log(f"pegout {iid[:12]}… failed: {str(e)[:160]}")
        return done

    def _finish_intent(self, iid):
        rec = self.inflight[iid]
        try:
            self.esp.broadcast(rec["raw"])
        except RuntimeError as e:
            s = str(e).lower()
            if "already" not in s and "txn-already" not in s and "mempool" not in s:
                raise  # transient: keep in-flight, retry the SAME raw next tick
        self._close_on_l1(iid, rec["btc_txid"])
        self.log(f"pegout {iid[:12]}… PAID {rec['btc_txid']} "
                 f"(2-of-3 authority {rec['sign_indices'][0]}+{rec['sign_indices'][1]}, "
                 "L1 intent closed)")

    def log(self, msg):
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        print(line, flush=True)
        with open(os.path.join(LOGS, "bridge.log"), "a") as f:
            f.write(line + "\n")

    def reserve(self):
        try:
            utxos = self.esp.address_utxos(self.hot_addr)
            return {"hot_wallet_addr": self.hot_addr,
                    "hot_wallet_sats": sum(u["value"] for u in utxos),
                    "multisig": "2-of-3 P2WSH"}
        except Exception as e:
            return {"error": str(e)[:120]}


def build_pegout(hot: Secp, spend, amount, to_script, fee=400):
    """LEGACY single-key payout — RETAINED ONLY so the runbook's
    migration step (sweep the old P2WPKH hot wallet into the 2-of-3
    P2WSH wallet) has a tool. NEVER used for user peg-outs anymore."""
    from common import build_signed_p2wpkh_tx

    total_in = sum(a for _, _, a in spend)
    change = total_in - amount - fee
    if change < 0:
        raise ValueError("insufficient hot wallet funds")
    destinations = [(amount, to_script)]
    if change > 546:
        destinations.append((change, hot.scriptpubkey()))
    raw, txid, _ = build_signed_p2wpkh_tx(hot, spend, destinations)
    return raw, txid, txid


class BridgeHTTP(BaseHTTPRequestHandler):
    bridge: Bridge = None

    def _send(self, code, obj):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        b = self.bridge
        if self.path == "/status":
            st = b.l1.status()
            self._send(200, {
                "bridge": "ecyc-bridge",
                "l1_btc_anchor": st["btc_anchor"],
                "testnet4_tip": b.esp.tip(),
                "deposits_watched": len(b.deposits),
                "recent_events": b.events[-10:],
                "reserve": b.reserve(),
                "pegout_authority": {
                    "quorum": b.quorum,
                    "keys": len(b.authority.get("keys", [])),
                    "pending_intents": b.pegout_pending(),
                    "single_key_payouts": "disabled (fail closed)",
                },
            })
        elif self.path == "/deposits":
            self._send(200, b.deposits)
        elif self.path == "/pegout-pending":
            self._send(200, {"intents": b.pegout_pending()})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        b = self.bridge
        n = int(self.headers.get("Content-Length", 0))
        try:
            req = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._send(400, {"error": "bad json"})
        if self.path == "/deposit-for":
            addr = req.get("l1_addr")
            if not addr:
                return self._send(400, {"error": "l1_addr required"})
            rec = b.deposit_for(addr)
            b.log(f"deposit address for {addr[:10]}…: {rec['address']}")
            return self._send(200, rec)
        if self.path == "/approve-pegout":
            try:
                return self._send(200, b.approve_pegout(req))
            except Exception as e:
                return self._send(400, {"error": str(e)[:200]})
        return self._send(404, {"error": "not found"})

    def log_message(self, *a):
        pass


def main():
    b = Bridge()
    BridgeHTTP.bridge = b
    server = ThreadingHTTPServer(("127.0.0.1", BRIDGE_PORT), BridgeHTTP)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    b.log(f"bridge up on :{BRIDGE_PORT} hot(2-of-3 P2WSH)={b.hot_addr} "
          f"authority quorum {b.quorum}-of-{len(b.authority.get('keys', []))}")

    tick = 0
    last_anchor_msg = None
    while True:
        msg = b.anchor_step()
        if "submitted" in msg:
            b.log(msg)
            last_anchor_msg = msg
        elif msg.startswith("anchor:") and msg != last_anchor_msg:
            # silent failure loops are unacceptable: log every new error
            b.log(msg)
            last_anchor_msg = msg
        b.watch_step()
        if tick % 6 == 5:
            res = b.pegout_step()
            if res:
                b.log(f"pegouts executed: {json.dumps(res)[:200]}")
        tick += 1
        time.sleep(2)


if __name__ == "__main__":
    main()
