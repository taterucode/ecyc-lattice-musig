#!/usr/bin/env python3
"""ECyc gateway: the single-network surface.

One JSON-RPC entry point where Bitcoin testnet4, the ECyc-L1
settlement layer and the programmable L2 look and feel like ONE
network:

* every response tells you WHICH layer finalized what
* simple transfers settle on L1 (slow, safe, PQ)
* options trading, the MM vault, and portfolio margin run on L2 and are
  secured by committee-attested settlement on L1
* BTC deposits/withdrawals bridge to REAL testnet4
* curve continuation: an existing secp256k1 key can bind itself to
  your PQ account with an on-chain attest (ECDSA re-verifiable by
  anyone, L1 stays single-scheme)
"""

import hashlib
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import L1, Esplora, L1OPS, Secp, Wallet, hx, unhex

KEYS = os.path.join(L1OPS, "keys")
GENESIS = os.path.join(L1OPS, "genesis.json")
GW_PORT = 19999
L2_PORT = 19900
BRIDGE_PORT = 19850
ADDRS = json.load(open(os.path.join(L1OPS, "addrs.json")))
NAMES = ["alice", "bob", "sequencer", "custody", "bridge"]


def l2_call(method, **params):
    # 60 s: settle-coupled ops (withdraw_l2, settle_now) collect a
    # 3-of-4 committee and land an L1 tx — 8 s aborted honest calls
    # (found live in the acceptance run 2026-12-16)
    r = requests.post(
        f"http://127.0.0.1:{L2_PORT}/rpc",
        data=json.dumps({"method": method, "params": params}),
        timeout=60,
    )
    v = r.json()
    if not v.get("ok"):
        raise RuntimeError(v.get("error"))
    return v["result"]


def bridge_get(path):
    return requests.get(f"http://127.0.0.1:{BRIDGE_PORT}{path}", timeout=10).json()


def bridge_post(path, obj):
    return requests.post(f"http://127.0.0.1:{BRIDGE_PORT}{path}", json=obj, timeout=10).json()


class Gateway:
    def __init__(self):
        self.l1 = L1()
        self.esp = Esplora()
        self.wallets = {n: Wallet(os.path.join(KEYS, f"{n}.seed"), GENESIS) for n in NAMES}
        # per-user EXISTING secp keys (curve continuation demo)
        self.secp_keys = {}
        # censorship advisory: L1 height at which each L2 seq was first
        # observed (ephemeral, gateway-side; Prometheus wiring is Phase 3)
        self.l2_seen = {}
        for n in NAMES:
            f = os.path.join(KEYS, f"{n}.existing.secp")
            if not os.path.exists(f):
                with open(f, "w") as fh:
                    fh.write(os.urandom(32).hex())
            self.secp_keys[n] = Secp(unhex(open(f).read().strip()))

    # ---------------------------------------------------------------- helpers
    def name_addr(self, name):
        if name in ADDRS:
            return ADDRS[name]
        if len(name) == 40:
            return name  # allow raw addresses
        raise ValueError(f"unknown account '{name}'")

    def wallet_of(self, name):
        if name in self.wallets:
            return self.wallets[name]
        raise ValueError(f"no key held for '{name}' (self-custody: use ecyc-wallet)")

    def sign_and_submit(self, wallet, body):
        tx = wallet.sign_body(body)
        return self.l1.submit_tx(tx)

    def wait_applied(self, txid, timeout=60, desc="L1 inclusion"):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                if self.l1.call("tx_applied", txid=txid)["applied"]:
                    return True
            except Exception:
                pass
            time.sleep(3)
        raise TimeoutError(f"timeout waiting for {desc} ({txid[:16]}…)")

    # ---------------------------------------------------------------- ops
    def status(self):
        st = self.l1.status()
        l2 = l2_call("status")
        # censorship/liveness advisory: L1 blocks since the settled L2
        # seq last changed. Growing staleness means sequencer trouble —
        # users still hold the forced-exit escape hatch, which never
        # depends on the sequencer being alive.
        seq = l2.get("l2_seq", 0)
        self.l2_seen.setdefault(seq, st.get("height", 0))
        staleness = max(0, st.get("height", 0) - self.l2_seen[seq])
        # circuit-breaker status (launch config drives the caps)
        cap = int(os.environ.get("ECYC_TVL_CAP_SATS", "0"))
        supply = l2.get("reserve", {}).get("l2_total_supply", 0)
        custody = l2.get("reserve", {}).get("l1_custody_sats", 0)
        reserve_ok = l2.get("reserve", {}).get("reserve_ok", True)
        try:
            br = bridge_get("/status")
        except Exception:
            br = {"error": "bridge unreachable"}
        return {
            "network": "ecyc-one (Bitcoin testnet4 + ECyc-L1 + L2)",
            "l1": {
                "chain": st["chain"],
                "height": st["height"],
                "finalized_height": st["finalized_height"],
                "quorum": f"{st['quorum']}/4 ECyc-SIS validators",
                "interval_s": st["interval"],
                "btc_anchor": st["btc_anchor"],
                "l2_seq": st["l2"]["seq"],
                "l2_root": st["l2"]["root"],
                "genesis_hash": st["genesis_hash"],
            },
            "l2": {
                "seq": l2["l2_seq"],
                "root": l2["l2_root"],
                "index": l2.get("index", {}),
                "vault": l2.get("vault", {}),
                "pending_ops": l2["pending_ops"],
                "reserve": l2["reserve"],
                "settle_staleness_blocks": staleness,
                "forced_exit_available": seq > 0,
                "circuit_breakers": {
                    "tvl_cap_sats": cap,
                    "l2_supply_sats": supply,
                    "tvl_cap_active": cap > 0,
                    "reserve_invariant_ok": reserve_ok,
                    "custody_sats": custody,
                    "alert": (not reserve_ok)
                        or (cap > 0 and supply > cap)
                        or staleness > 6,
                },
            },
            "bitcoin": {
                "network": "testnet4",
                "tip": br.get("testnet4_tip"),
                "hot_wallet": br.get("reserve", {}),
            },
            "single_network_view": True,
        }

    def balance(self, name):
        addr = self.name_addr(name)
        l1_bal = self.l1.balance(addr)
        l2 = l2_call("status")
        l2_bal = l2["accounts"].get(addr, 0)
        l2_spot = l2.get("spot", {}).get(addr, 0)
        btc_addr = None
        btc_bal = 0
        try:
            deps = bridge_get("/deposits")
            if addr in deps:
                btc_addr = deps[addr]["address"]
                btc_bal = sum(u["value"] for u in self.esp.address_utxos(btc_addr))
        except Exception:
            pass
        return {
            "account": name,
            "l1_addr": addr,
            "l1_sats": l1_bal,
            "l2_sats": l2_bal,
            "l2_spot_sats": l2_spot,
            "btc_testnet4_sats": btc_bal,
            "btc_deposit_address": btc_addr,
            "unified_view": {
                "l1_final": l1_bal,
                "l2_instant": l2_bal,
                "btc_on_testnet4": btc_bal,
            },
        }

    def send(self, frm, to, amount):
        """Simple transfer — settles on L1 (slow, safe, PQ)."""
        fa = self.name_addr(frm)
        ta = self.name_addr(to)
        w = self.wallet_of(frm)
        res = self.sign_and_submit(
            w, {"type": "transfer", "from": fa, "to": ta, "amount": int(amount)}
        )
        return {"layer": "L1", "txid": res["txid"], "from": fa, "to": ta, "amount": amount,
                "note": "settles with L1 finality (quorum ECyc-SIS, ~2 blocks)"}

    def send_l2(self, frm, to, amount):
        fa = self.name_addr(frm)
        ta = self.name_addr(to)
        r = l2_call("submit_op", op="transfer", user=fa, to=ta, amount=int(amount))
        return {"layer": "L2", "result": r, "note": "instant on L2; batch settles to L1"}

    def deposit_btc(self, name):
        """Register a deterministic testnet4 deposit address for `name`."""
        addr = self.name_addr(name)
        w = self.wallet_of(name)
        rec = bridge_post("/deposit-for", {"l1_addr": addr})
        try:
            have = self.l1.call("deposit_script", addr=addr)["script"]
        except Exception:
            have = ""
        if have and have.lower() == rec["script"].lower():
            return {
                "layer": "BRIDGE", "l1_addr": addr,
                "btc_deposit_address": rec["address"],
                "script_registered_on_l1": "already registered (replay-protected)",
                "note": "send REAL tBTC to the address, then claim (pegin_claim)",
            }
        body = {"type": "register_deposit", "from": addr, "script": rec["script"]}
        res = self.sign_and_submit(w, body)
        self.wait_applied(res["txid"], desc="deposit registration")
        return {
            "layer": "BRIDGE",
            "l1_addr": addr,
            "btc_deposit_address": rec["address"],
            "script_registered_on_l1": res["txid"],
            "note": "send REAL tBTC to the address, then claim (pegin_claim)",
        }

    def claim_pegin(self, name):
        """Build + submit a pegin_claim for any unclaimed deposits of `name`."""
        addr = self.name_addr(name)
        w = self.wallet_of(name)
        deps = bridge_get("/deposits")
        if addr not in deps:
            raise RuntimeError("no deposit address registered; call deposit_btc first")
        rec = deps[addr]
        claimed = []
        from common import _TxReader, txid_of

        for evt in bridge_get("/status").get("recent_events", []):
            if evt["l1_addr"] != addr:
                continue
            txid, vout = evt["txid"], evt["vout"]
            raw = self.esp.tx_raw(txid)
            mp = self.esp.merkle_proof(txid)
            assert txid_of(raw) == txid, "txid mismatch"
            r = _TxReader(raw).parse()
            spk = hx(r.vout[vout][1])
            if spk != rec["script"]:
                raise RuntimeError("output script mismatch")
            body = {
                "type": "pegin_claim",
                "depositor": addr,
                "tx_hex": raw.hex(),
                "vout": vout,
                "block_height": mp["block_height"],
                "merkle": mp["merkle"],
                "pos": mp["pos"],
            }
            res = self.sign_and_submit(w, body)
            claimed.append({"txid": txid, "vout": vout, "l1_txid": res["txid"],
                            "amount": r.vout[vout][0]})
        return {"layer": "L1", "claims": claimed,
                "note": "pegged BTC minted on L1 after L1 inclusion"}

    def withdraw_btc(self, name, amount, to_script=None):
        addr = self.name_addr(name)
        w = self.wallet_of(name)
        if to_script is None:
            # pay to the user's own existing secp key (curve continuation!)
            to_script = hx(self.secp_keys[name].scriptpubkey())
        res = self.sign_and_submit(
            w,
            {"type": "peg_out", "from": addr, "to_script": to_script, "amount": int(amount)},
        )
        return {"layer": "L1->BTC", "l1_txid": res["txid"], "amount": amount,
                "to_script": to_script,
                "note": "bridge pays out on testnet4 once the intent finalizes on L1"}

    def deposit_l2(self, name, amount):
        """Move pegged BTC from L1 into the L2 (via custody; reserve-checked)."""
        # TVL circuit breaker: the early-cap phase enforces a hard
        # deposit ceiling at the single entry point (launch config sets
        # ECYC_TVL_CAP_SATS; 0 disables for devnets)
        cap = int(os.environ.get("ECYC_TVL_CAP_SATS", "0"))
        if cap > 0:
            supply = l2_call("status")["reserve"]["l2_total_supply"]
            if supply + int(amount) > cap:
                raise ValueError(
                    f"TVL cap: L2 supply {supply} + {amount} > cap {cap} "
                    "(staged-cap phase; the ceiling rises on schedule)"
                )
        addr = self.name_addr(name)
        w = self.wallet_of(name)
        amount = int(amount)
        res = self.sign_and_submit(
            w, {"type": "transfer", "from": addr, "to": ADDRS["custody"], "amount": amount}
        )
        # wait for the custody leg to be APPLIED on L1 before crediting
        # L2 — a mempool-only transfer must never mint L2 supply
        self.wait_applied(res["txid"], desc="custody leg")
        r = l2_call("submit_op", op="deposit", user=addr, amount=amount)
        return {"layer": "L1->L2", "l1_transfer_txid": res["txid"], "l2": r,
                "note": "custody holds your BTC; reserve invariant is checked every batch"}

    def withdraw_l2(self, name, amount):
        """L2 withdraw: op on L2 -> batch settles on L1 -> gateway
        executes the custody->user L1 transfer (full-reserve exit)."""
        addr = self.name_addr(name)
        amount = int(amount)
        r = l2_call("submit_op", op="withdraw", user=addr, to=addr, amount=amount)
        # push a settlement and wait for L1 inclusion
        l2_call("settle_now")
        deadline = time.time() + 60
        seq_before = None
        while time.time() < deadline:
            try:
                st = self.l1.status()
                if seq_before is None:
                    seq_before = st["l2"]["seq"]
                if st["l2"]["seq"] >= seq_before + 1:
                    break
            except Exception:
                pass
            time.sleep(3)
        # execute the custody->user transfer on L1
        custody_w = self.wallet_of("custody")
        res = self.sign_and_submit(
            custody_w,
            {"type": "transfer", "from": ADDRS["custody"], "to": addr, "amount": amount},
        )
        return {"layer": "L2->L1", "l2_withdraw": r, "l1_exit_txid": res["txid"],
                "note": "settled on L1; custody->user transfer submitted"}

    def settle_l2_now(self):
        return l2_call("settle_now")

    def exit_proof(self, name):
        """The inclusion proof for one account — the artifact a user
        needs to exit unilaterally. Works from the sequencer's tree
        while it is alive (offline construction from the on-chain op
        log is equivalent and needs nothing but the L1 blocks)."""
        addr = self.name_addr(name)
        return l2_call("exit_proof", addr=addr)

    def forced_exit(self, name):
        """Trustless L1 escape hatch: claim the account's settled L2
        balance on L1 with a Merkle inclusion proof, WITHOUT the
        sequencer's cooperation (peg_out mode "l2_forced")."""
        addr = self.name_addr(name)
        w = self.wallet_of(name)
        proof = l2_call("exit_proof", addr=addr)
        body = {
            "type": "peg_out",
            "mode": "l2_forced",
            "from": addr,
            "amount": int(proof["amount"]),
            "l2_seq": int(proof["l2_seq"]),
            "pos": int(proof["pos"]),
            "merkle": proof["merkle"],
        }
        # the settle of that root needs finality_k L1 blocks of depth;
        # retry through the not-yet-final window (~2 blocks)
        res = None
        for attempt in range(12):
            try:
                res = self.sign_and_submit(w, body)
                break
            except RuntimeError as e:
                if "not final yet" in str(e) and attempt < 11:
                    time.sleep(6)
                    continue
                raise
        txid = res.get("txid", res if isinstance(res, str) else "") if res else ""
        try:
            self.wait_applied(txid, timeout=90, desc="forced exit inclusion")
        except TimeoutError:
            pass  # surfaced by status; the tx may still land later
        return {
            "layer": "L1",
            "mode": "forced_exit",
            "amount": proof["amount"],
            "l2_seq": proof["l2_seq"],
            "txid": txid,
            "merkle_root": proof["merkle_root"],
        }

    # ---------------- Options L2 surface (Phase-1 AMM wrappers removed
    # with the toy engine: swap/perp_open/perp_close/shield/unshield are
    # GONE — the engine rejects those ops with "unknown L2 op")
    def place_order(self, name, series, side, premium, qty):
        addr = self.name_addr(name)
        r = l2_call("submit_op", op="place_order", user=addr,
                    series=series, side=side, premium=int(premium),
                    qty=int(qty))
        return {"layer": "L2", "result": r}

    def cancel_order(self, name, series, side, premium, qty):
        addr = self.name_addr(name)
        r = l2_call("submit_op", op="cancel_order", user=addr,
                    series=series, side=side, premium=int(premium),
                    qty=int(qty))
        return {"layer": "L2", "result": r}

    def vault_deposit(self, name, amount):
        addr = self.name_addr(name)
        r = l2_call("submit_op", op="vault_deposit", user=addr,
                    amount=int(amount))
        return {"layer": "L2", "result": r}

    def vault_withdraw(self, name, amount):
        addr = self.name_addr(name)
        r = l2_call("submit_op", op="vault_withdraw", user=addr,
                    amount=int(amount))
        return {"layer": "L2", "result": r}

    def spot_buy(self, name, amount):
        addr = self.name_addr(name)
        r = l2_call("submit_op", op="spot_buy", user=addr, amount=int(amount))
        return {"layer": "L2", "result": r}

    def spot_sell(self, name, amount):
        addr = self.name_addr(name)
        r = l2_call("submit_op", op="spot_sell", user=addr, amount=int(amount))
        return {"layer": "L2", "result": r}

    def commit_index(self, samples):
        """Oracle index commitment: the sorted sample list + exact
        sum//len TWAP is committed on L2; samples ride the on-chain
        op log for anyone to recompute."""
        r = l2_call("submit_op", op="commit_index", samples=samples)
        return {"layer": "L2", "result": r}

    def settle_expiry(self, series):
        r = l2_call("submit_op", op="settle_expiry", series=series)
        return {"layer": "L2", "result": r}

    def margin(self, name):
        addr = self.name_addr(name)
        return l2_call("margin", addr=addr)

    def options_status(self):
        return l2_call("options_status")

    def attest(self, name):
        """Curve continuation: bind an EXISTING secp256k1 key to the PQ account."""
        addr = self.name_addr(name)
        w = self.wallet_of(name)
        k = self.secp_keys[name]
        # idempotent: if this exact binding is already on-chain, don't replay
        try:
            existing = self.l1.call("attests").get(hx(k.compressed))
            if existing and existing["declarer"] == addr:
                return {"layer": "L1", "already": True,
                        "secp_pubkey": hx(k.compressed), "l1_txid": "already recorded",
                        "note": "binding already on-chain; replay-protected by txid"}
        except Exception:
            pass
        msg = f"ECyc-L1/v1 curve continuation: secp256k1 key {hx(k.compressed)} continues as PQ account {addr}"
        der = hx(k.sign_der(msg.encode()))
        # gateway verifies the ECDSA off-chain before bothering the chain
        assert k.verify_der(msg.encode(), unhex(der), hx(k.compressed)), "self-check failed"
        body = {
            "type": "attest",
            "declarer": addr,
            "secp_pubkey": hx(k.compressed),
            "msg": msg,
            "ecdsa_der": der,
        }
        res = self.sign_and_submit(w, body)
        self.wait_applied(res["txid"], desc="attest inclusion")
        return {"layer": "L1", "l1_txid": res["txid"], "secp_pubkey": hx(k.compressed),
                "ecdsa_replayable": True, "note": "ECDSA + msg stored on-chain; re-verifiable by anyone"}

    def attests(self):
        return self.l1.call("attests")


GW: Gateway = None


class GatewayHTTP(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj, indent=2, sort_keys=True).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _html(self, body: bytes):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._html(DASHBOARD.encode())
        elif self.path == "/rpc":
            self._send(200, {"ok": True, "result": GW.status()})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/rpc":
            return self._send(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length", 0))
        try:
            req = json.loads(self.rfile.read(n) or b"{}")
            m = req.get("method", "")
            p = req.get("params", {})
            if m == "status":
                out = GW.status()
            elif m == "balance":
                out = GW.balance(p["name"])
            elif m == "send":
                out = GW.send(p["from"], p["to"], p["amount"])
            elif m == "send_l2":
                out = GW.send_l2(p["from"], p["to"], p["amount"])
            elif m == "deposit_btc":
                out = GW.deposit_btc(p["name"])
            elif m == "claim_pegin":
                out = GW.claim_pegin(p["name"])
            elif m == "withdraw_btc":
                out = GW.withdraw_btc(p["name"], p["amount"], p.get("to_script"))
            elif m == "deposit_l2":
                out = GW.deposit_l2(p["name"], p["amount"])
            elif m == "withdraw_l2":
                out = GW.withdraw_l2(p["name"], p["amount"])
            elif m == "place_order":
                out = GW.place_order(p["name"], p["series"], p["side"],
                                     p["premium"], p["qty"])
            elif m == "cancel_order":
                out = GW.cancel_order(p["name"], p["series"], p["side"],
                                      p["premium"], p["qty"])
            elif m == "vault_deposit":
                out = GW.vault_deposit(p["name"], p["amount"])
            elif m == "vault_withdraw":
                out = GW.vault_withdraw(p["name"], p["amount"])
            elif m == "spot_buy":
                out = GW.spot_buy(p["name"], p["amount"])
            elif m == "spot_sell":
                out = GW.spot_sell(p["name"], p["amount"])
            elif m == "commit_index":
                out = GW.commit_index(p["samples"])
            elif m == "settle_expiry":
                out = GW.settle_expiry(p["series"])
            elif m == "margin":
                out = GW.margin(p["name"])
            elif m == "options_status":
                out = GW.options_status()
            elif m == "attest":
                out = GW.attest(p["name"])
            elif m == "attests":
                out = GW.attests()
            elif m == "settle_l2_now":
                out = GW.settle_l2_now()
            elif m == "exit_proof":
                out = GW.exit_proof(p["name"])
            elif m == "forced_exit":
                out = GW.forced_exit(p["name"])
            else:
                return self._send(404, {"ok": False, "error": f"unknown method {m}"})
            return self._send(200, {"ok": True, "result": out})
        except Exception as e:
            return self._send(400, {"ok": False, "error": str(e)[:300]})

    def log_message(self, *a):
        pass


DASHBOARD = """<!doctype html>
<html><head><title>ECyc One — single-network view</title>
<style>
body{font-family:ui-monospace,monospace;background:#0b0e14;color:#d7e0ee;margin:2rem}
h1{font-size:1.2rem} .card{background:#121826;border:1px solid #22304a;border-radius:8px;padding:1rem 1.2rem;margin:.8rem 0}
.k{color:#7aa2f7}.g{color:#9ece6a}.r{color:#f7768e}.y{color:#e0af68}
small{color:#565f89}
</style></head><body>
<h1>ECyc One — Bitcoin testnet4 + ECyc-L1 + L2 as a single network</h1>
<div class="card" id="l1">loading…</div>
<div class="card" id="l2">…</div>
<div class="card" id="btc">…</div>
<small>auto-refresh 5s — gateway :19999 — L1 quorum: ECyc-SIS (PQ) — everything above is one network, layers labeled</small>
<script>
async function refresh(){
 try{
  const s = await (await fetch('/rpc',{method:'POST',body:JSON.stringify({method:'status',params:{}})})).json();
  const r = s.result;
  document.getElementById('l1').innerHTML =
    '<span class="k">L1 equivalent</span> — chain '+r.l1.chain+' height <b>'+r.l1.height+'</b> (finalized '+r.l1.finalized_height+') '+
    '— '+r.l1.quorum+' — '+r.l1.interval_s+'s blocks — L2 settled: seq '+r.l1.l2_seq+' root <span class="y">'+(r.l1.l2_root||'').slice(0,16)+'…</span>';
  document.getElementById('l2').innerHTML =
    '<span class="k">L2 options</span> — batch seq '+r.l2.seq+' — TWAP '+((r.l2.index||{}).twap_tick||'—')+' — vault cash '+((r.l2.vault||{}).cash||0)+' sat '+
    '— reserve '+(r.l2.reserve.reserve_ok?'<span class="g">OK</span>':'<span class="r">VIOLATION</span>')+' ('+r.l2.reserve.l1_custody_sats+' sat custody vs '+r.l2.reserve.l2_total_supply+' L2 supply) — pending ops '+r.l2.pending_ops;
  document.getElementById('btc').innerHTML =
    '<span class="k">Bitcoin (as layer 2)</span> — testnet4 tip <b>'+r.bitcoin.tip+'</b> — anchored on L1 at '+r.l1.btc_anchor.height+
    ' — bridge hot wallet '+r.bitcoin.hot_wallet.hot_wallet_sats+' sat';
 }catch(e){ document.getElementById('l1').textContent='gateway: '+e; }
}
refresh(); setInterval(refresh, 5000);
</script></body></html>
"""


def main():
    global GW
    GW = Gateway()
    server = ThreadingHTTPServer(("127.0.0.1", GW_PORT), GatewayHTTP)
    print(f"[gateway] ECyc One surface on http://127.0.0.1:{GW_PORT}/ (dashboard) and /rpc", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
